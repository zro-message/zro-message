use std::fmt;
use std::str::FromStr;

#[cfg(feature = "uuidv7-gen")]
use std::cell::RefCell;
#[cfg(feature = "uuidv7-gen")]
use std::collections::hash_map::RandomState;
#[cfg(feature = "uuidv7-gen")]
use std::hash::{BuildHasher, Hasher};
#[cfg(feature = "uuidv7-gen")]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "uuidv7-gen")]
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ProtoError;

/// Maximum valid 48-bit Unix epoch millisecond timestamp for RFC 9562 UUIDv7.
const MAX_TS_MS: u64 = 0xFFFF_FFFF_FFFF;

#[cfg(feature = "uuidv7-gen")]
static LAST_TS_AND_SEQ: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "uuidv7-gen")]
static SEED_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// RFC 9562 UUIDv7 (128-bit time-ordered unique identifier).
///
/// Generated exclusively on the **Client / SDK** side (`uuidv7-gen` feature or any external
/// RFC 9562 generator in Go/TS/Python/Rust). The broker (`zrod`) only performs zero-allocation
/// validation — zero clock/PRNG overhead on the broker hot path, full retry idempotency,
/// and immediate client ownership of `msg_uuid` for `CANCEL` and `UPDATE`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct UuidV7([u8; 16]);

impl UuidV7 {
    /// All-zero sentinel permitted **only** on control frames (`PING`, `PONG`, `CREDIT`, etc.).
    /// Rejected on every message opcode (`PUB`, `DELIVER`, `CANCEL`, `UPDATE`, `ACK`, `NACK`, `TERM`).
    pub const NIL: Self = Self([0u8; 16]);

    /// SDK-only strictly monotonic RFC 9562 UUIDv7 generator.
    /// Not compiled into broker builds (`zrod`) where `uuidv7-gen` is disabled.
    #[cfg(feature = "uuidv7-gen")]
    #[inline]
    pub fn now() -> Self {
        let now_ms = current_unix_ms().clamp(1, MAX_TS_MS);
        let packed = loop {
            let prev = LAST_TS_AND_SEQ.load(Ordering::Relaxed);
            let prev_ts = (prev >> 12) & MAX_TS_MS;
            let prev_seq = prev & 0x0FFF;

            let next = if now_ms > prev_ts {
                (now_ms << 12) | (csprng_u64() & 0x03FF)
            } else if prev_seq < 0x0FFF {
                (prev_ts << 12) | (prev_seq + 1)
            } else if prev_ts < MAX_TS_MS {
                (prev_ts + 1) << 12
            } else {
                // Saturated at max 48-bit timestamp; hold max ts and max seq
                (MAX_TS_MS << 12) | 0x0FFF
            };

            if LAST_TS_AND_SEQ
                .compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                break next;
            }
        };

        let ts_ms = (packed >> 12) & MAX_TS_MS;
        let seq_12 = (packed & 0x0FFF) as u16;
        let rand_b = csprng_u64();

        Self::from_parts_unchecked(ts_ms, seq_12, rand_b)
    }

    /// Construct a validated UUIDv7 from raw 16 wire bytes.
    #[inline]
    pub fn from_bytes(bytes: [u8; 16]) -> Result<Self, ProtoError> {
        let candidate = Self(bytes);
        if !candidate.is_valid_v7() {
            return Err(ProtoError::InvalidUuidV7);
        }
        Ok(candidate)
    }

    /// Construct without validating (internal/control frames such as [`Self::NIL`]).
    #[inline]
    pub const fn from_raw_unchecked(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Construct a validated UUIDv7 from explicit `(ts_ms, seq_12bit, rand_62bit)` parts.
    #[inline]
    pub fn from_parts(ts_ms: u64, seq_12: u16, rand_b: u64) -> Result<Self, ProtoError> {
        if ts_ms == 0 || ts_ms > MAX_TS_MS {
            return Err(ProtoError::InvalidUuidV7);
        }
        Ok(Self::from_parts_unchecked(ts_ms, seq_12, rand_b))
    }

    #[inline]
    fn from_parts_unchecked(ts_ms: u64, seq_12: u16, rand_b: u64) -> Self {
        let mut b = [0u8; 16];
        let ts_be = ts_ms.to_be_bytes();
        b[0..6].copy_from_slice(&ts_be[2..8]);
        b[6] = 0x70 | (((seq_12 >> 8) as u8) & 0x0F);
        b[7] = (seq_12 & 0xFF) as u8;
        let rb = rand_b.to_be_bytes();
        b[8] = 0x80 | (rb[0] & 0x3F);
        b[9..16].copy_from_slice(&rb[1..8]);
        Self(b)
    }

    /// Returns `true` if `self` conforms strictly to RFC 9562 UUIDv7 with non-zero timestamp.
    #[inline]
    pub const fn is_valid_v7(&self) -> bool {
        let hi = u64::from_be_bytes([
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]);
        let ts_non_zero = (hi >> 16) != 0;
        let version_ok = ((hi >> 12) & 0x0F) == 0x07;
        let variant_ok = (self.0[8] >> 6) == 0b10;
        ts_non_zero && version_ok && variant_ok
    }

    #[inline]
    pub const fn is_nil(&self) -> bool {
        u128::from_be_bytes(self.0) == 0
    }

    /// Raw 16-byte representation (wire order).
    #[inline]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Extract the embedded 48-bit Unix epoch timestamp in milliseconds.
    #[inline]
    pub const fn timestamp_ms(&self) -> u64 {
        u64::from_be_bytes([
            0, 0, self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5],
        ])
    }
}

/// Current Unix epoch time in milliseconds (SDK helper), clamped to valid 48-bit UUIDv7 range.
#[cfg(feature = "uuidv7-gen")]
#[inline]
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .map(|ms| ms.clamp(1, MAX_TS_MS))
        .unwrap_or(1)
}

/// Thread-local CSPRNG-seeded ChaCha20 generator producing non-invertible random `u64`s
/// with zero heap allocation on the hot path (refills 64 bytes = 8 `u64`s per block).
#[cfg(feature = "uuidv7-gen")]
struct ChaCha20Rng {
    key: [u32; 8],
    nonce: [u32; 3],
    counter: u32,
    buf: [u64; 8],
    idx: usize,
}

#[cfg(feature = "uuidv7-gen")]
impl ChaCha20Rng {
    fn from_os_entropy() -> Self {
        let mut seed = [0u8; 44]; // 32B key + 12B nonce
        fill_os_random(&mut seed);
        let mut key = [0u32; 8];
        for (i, word) in key.iter_mut().enumerate() {
            let off = i * 4;
            *word = u32::from_le_bytes([seed[off], seed[off + 1], seed[off + 2], seed[off + 3]]);
        }
        let mut nonce = [0u32; 3];
        for (i, word) in nonce.iter_mut().enumerate() {
            let off = 32 + i * 4;
            *word = u32::from_le_bytes([seed[off], seed[off + 1], seed[off + 2], seed[off + 3]]);
        }
        let mut rng = Self {
            key,
            nonce,
            counter: 0,
            buf: [0u64; 8],
            idx: 8,
        };
        rng.refill();
        rng
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        if self.idx >= 8 {
            self.refill();
        }
        let v = self.buf[self.idx];
        self.idx += 1;
        v
    }

    fn refill(&mut self) {
        if self.counter == u32::MAX {
            // Re-seed from OS entropy before 32-bit block counter wraps (~256 GiB output).
            *self = Self::from_os_entropy();
            return;
        }
        let init: [u32; 16] = [
            0x6170_7865,
            0x3320_646e,
            0x7962_2d32,
            0x6b20_6574,
            self.key[0],
            self.key[1],
            self.key[2],
            self.key[3],
            self.key[4],
            self.key[5],
            self.key[6],
            self.key[7],
            self.counter,
            self.nonce[0],
            self.nonce[1],
            self.nonce[2],
        ];
        self.counter = self.counter.wrapping_add(1);

        let mut x = init;
        for _ in 0..10 {
            // Column rounds
            quarter_round(&mut x, 0, 4, 8, 12);
            quarter_round(&mut x, 1, 5, 9, 13);
            quarter_round(&mut x, 2, 6, 10, 14);
            quarter_round(&mut x, 3, 7, 11, 15);
            // Diagonal rounds
            quarter_round(&mut x, 0, 5, 10, 15);
            quarter_round(&mut x, 1, 6, 11, 12);
            quarter_round(&mut x, 2, 7, 8, 13);
            quarter_round(&mut x, 3, 4, 9, 14);
        }
        for i in 0..16 {
            x[i] = x[i].wrapping_add(init[i]);
        }
        for i in 0..8 {
            self.buf[i] = (x[2 * i] as u64) | ((x[2 * i + 1] as u64) << 32);
        }
        self.idx = 0;
    }
}

#[cfg(feature = "uuidv7-gen")]
#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

#[cfg(feature = "uuidv7-gen")]
fn fill_os_random(dst: &mut [u8]) {
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(dst).is_ok()
        {
            return;
        }
    }
    // Fallback if /dev/urandom is unavailable (e.g., restricted sandbox / non-Unix):
    // mix multiple independent OS-seeded RandomState hashers + PID + time + counter.
    let pid = std::process::id() as u64;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    for chunk in dst.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(SEED_COUNTER.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed));
        h.write_u64(pid);
        h.write_u64(nanos);
        let v = h.finish().to_le_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}

#[cfg(feature = "uuidv7-gen")]
#[inline]
fn csprng_u64() -> u64 {
    thread_local! {
        static RNG: RefCell<ChaCha20Rng> = RefCell::new(ChaCha20Rng::from_os_entropy());
    }
    RNG.with(|cell| cell.borrow_mut().next_u64())
}

impl fmt::Display for UuidV7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl fmt::Debug for UuidV7 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UuidV7({self})")
    }
}

impl FromStr for UuidV7 {
    type Err = ProtoError;

    /// Parse a strict RFC 9562 UUIDv7 string in either canonical hyphenated form
    /// (`8-4-4-4-12`, 36 bytes) or unhyphenated hex form (32 bytes).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = s.as_bytes();
        let mut bytes = [0u8; 16];

        match raw.len() {
            36 => {
                if raw[8] != b'-' || raw[13] != b'-' || raw[18] != b'-' || raw[23] != b'-' {
                    return Err(ProtoError::InvalidUuidV7);
                }
                // Map each of the 16 byte positions to its offset in the 36-byte canonical string.
                const OFFSETS: [usize; 16] =
                    [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
                for (idx, &off) in OFFSETS.iter().enumerate() {
                    let hi = hex_nibble(raw[off]).ok_or(ProtoError::InvalidUuidV7)?;
                    let lo = hex_nibble(raw[off + 1]).ok_or(ProtoError::InvalidUuidV7)?;
                    bytes[idx] = (hi << 4) | lo;
                }
            }
            32 => {
                for (idx, slot) in bytes.iter_mut().enumerate() {
                    let off = idx * 2;
                    let hi = hex_nibble(raw[off]).ok_or(ProtoError::InvalidUuidV7)?;
                    let lo = hex_nibble(raw[off + 1]).ok_or(ProtoError::InvalidUuidV7)?;
                    *slot = (hi << 4) | lo;
                }
            }
            _ => return Err(ProtoError::InvalidUuidV7),
        }

        Self::from_bytes(bytes)
    }
}

#[inline]
const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuidv7_validation_ordering_and_parse_roundtrip() {
        let a = UuidV7::from_parts(1_760_000_000_000, 1, 0x1234_5678).unwrap();
        let b = UuidV7::from_parts(1_760_000_000_001, 0, 0x0000_0001).unwrap();
        assert!(a.is_valid_v7());
        assert!(b.is_valid_v7());
        assert!(b > a);
        assert_eq!(a.timestamp_ms(), 1_760_000_000_000);

        let text = a.to_string();
        assert_eq!(text.len(), 36);
        assert_eq!(&text[14..15], "7");
        let parsed: UuidV7 = text.parse().unwrap();
        assert_eq!(parsed, a);
    }

    #[test]
    fn uuidv7_rejects_v4_and_nil() {
        assert!(!UuidV7::NIL.is_valid_v7());
        assert!(UuidV7::from_bytes([0u8; 16]).is_err());

        let mut v4 = *UuidV7::from_parts(1_760_000_000_000, 1, 99)
            .unwrap()
            .as_bytes();
        v4[6] = (v4[6] & 0x0F) | 0x40;
        assert!(UuidV7::from_bytes(v4).is_err());
    }

    #[cfg(feature = "uuidv7-gen")]
    #[test]
    fn uuidv7_now_is_valid_and_strictly_monotonic() {
        let mut prev = UuidV7::now();
        assert!(prev.is_valid_v7());
        assert!(prev.timestamp_ms() > 1_700_000_000_000);

        for _ in 0..10_000 {
            let cur = UuidV7::now();
            assert!(cur.is_valid_v7());
            assert!(cur > prev, "UUIDv7 must be strictly monotonic");
            prev = cur;
        }
    }

    #[test]
    fn uuidv7_from_str_enforces_strict_canonical_hyphens() {
        let u = UuidV7::from_parts(1_760_000_000_000, 7, 0xDEAD_BEEF_CAFE_BABE).unwrap();
        let canonical = u.to_string();
        assert_eq!(canonical.parse::<UuidV7>().unwrap(), u);

        // 32-char unhyphenated hex is accepted.
        let unhyphenated: String = canonical.chars().filter(|&c| c != '-').collect();
        assert_eq!(unhyphenated.len(), 32);
        assert_eq!(unhyphenated.parse::<UuidV7>().unwrap(), u);

        // Arbitrary/misplaced/extra hyphens MUST be rejected (core#32).
        let leading = format!("--{unhyphenated}");
        assert_eq!(leading.parse::<UuidV7>(), Err(ProtoError::InvalidUuidV7));
        let trailing = format!("{canonical}----");
        assert_eq!(trailing.parse::<UuidV7>(), Err(ProtoError::InvalidUuidV7));
        let shifted = format!(
            "{}-{}-{}-{}-{}",
            &unhyphenated[0..7],
            &unhyphenated[7..12],
            &unhyphenated[12..16],
            &unhyphenated[16..20],
            &unhyphenated[20..32]
        );
        assert_eq!(shifted.parse::<UuidV7>(), Err(ProtoError::InvalidUuidV7));
    }

    #[test]
    fn uuidv7_from_parts_enforces_48bit_timestamp_bounds() {
        assert!(UuidV7::from_parts(0, 0, 1).is_err());
        assert!(UuidV7::from_parts(MAX_TS_MS, 0, 1).is_ok());
        assert!(UuidV7::from_parts(MAX_TS_MS + 1, 0, 1).is_err());
    }

    #[cfg(feature = "uuidv7-gen")]
    #[test]
    fn uuidv7_csprng_produces_distinct_non_trivial_tails() {
        use std::collections::HashSet;
        let mut tails = HashSet::new();
        for _ in 0..1024 {
            let u = UuidV7::now();
            assert!(u.is_valid_v7());
            let tail = u64::from_be_bytes(u.as_bytes()[8..16].try_into().unwrap());
            tails.insert(tail);
        }
        // With 62-bit ChaCha20 tails, 1024 samples must all be distinct.
        assert_eq!(tails.len(), 1024);
    }
}
