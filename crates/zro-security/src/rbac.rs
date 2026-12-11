use std::collections::HashSet;
use std::fmt;
use std::hint::black_box;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rustc_hash::FxHashMap;

/// Globally unique tenant identifier (`0` = unauthenticated / anonymous).
pub type TenantId = u32;

/// Action checked by [`SecurityPolicy::authorize`] across every broker opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthAction {
    Publish,
    Subscribe,
    Cancel,
    Update,
    RegSubject,
    Ack,
}

/// Errors returned when constructing or loading a [`SecurityPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityConfigError {
    DuplicateTenantId(TenantId),
    ReservedTenantIdZero,
    EmptyToken {
        tenant_id: TenantId,
    },
    InvalidPattern {
        tenant_id: TenantId,
        pattern: String,
    },
    EmptyPolicy,
    ParseError {
        line: usize,
        message: String,
    },
    IoError(String),
}

impl fmt::Display for SecurityConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateTenantId(id) => write!(f, "duplicate tenant_id: {id}"),
            Self::ReservedTenantIdZero => {
                write!(f, "tenant_id 0 is reserved for unauthenticated connections")
            }
            Self::EmptyToken { tenant_id } => {
                write!(f, "tenant {tenant_id} has an empty authentication token")
            }
            Self::InvalidPattern { tenant_id, pattern } => {
                write!(
                    f,
                    "tenant {tenant_id} has invalid subject pattern: {pattern:?}"
                )
            }
            Self::EmptyPolicy => write!(f, "security policy config defines no tenants"),
            Self::ParseError { line, message } => {
                write!(f, "security config parse error on line {line}: {message}")
            }
            Self::IoError(msg) => write!(f, "security config I/O error: {msg}"),
        }
    }
}

impl std::error::Error for SecurityConfigError {}

/// Validate a subject wildcard pattern (tokens separated by `.`).
///
/// Rules:
/// - Must be non-empty.
/// - No empty tokens (rejects `""`, `".a"`, `"a."`, `"a..b"`).
/// - Multi-level wildcard `">"` is ONLY permitted as the final (terminal) token.
/// - No token may mix wildcard characters with literals (e.g. `"a*"` is treated as literal,
///   but `">"` is only a wildcard when it is the entire token; non-terminal `">"` is rejected).
pub fn validate_pattern(pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let mut iter = pattern.split('.').peekable();
    while let Some(tok) = iter.next() {
        if tok.is_empty() {
            return false;
        }
        if tok == ">" && iter.peek().is_some() {
            return false;
        }
    }
    true
}

/// Validate a concrete (non-wildcard) subject name.
///
/// Rejects empty subjects, empty tokens, and wildcard tokens (`*`, `>`).
pub fn validate_subject(subject: &str) -> bool {
    if subject.is_empty() {
        return false;
    }
    for tok in subject.split('.') {
        if tok.is_empty() || tok == "*" || tok == ">" {
            return false;
        }
    }
    true
}

/// Strict token-level wildcard pattern subsumption: returns `true` iff every concrete
/// subject matched by `requested` is also matched by `allowed`.
///
/// Semantics:
/// - Rejects any invalid pattern (empty, empty tokens, or non-terminal `>`).
/// - A `*` in `requested` is only permitted where `allowed` has `*` or terminal `>` at or before
///   that position.
/// - A terminal `>` in `requested` is only permitted where `allowed` has a terminal `>` at the
///   same or earlier position.
/// - A literal token in `requested` is permitted where `allowed` has the exact same literal,
///   `*`, or a terminal `>` at or before that position.
pub fn pattern_subsumes(allowed: &str, requested: &str) -> bool {
    if !validate_pattern(allowed) || !validate_pattern(requested) {
        return false;
    }

    let mut a_iter = allowed.split('.');
    let mut r_iter = requested.split('.');

    loop {
        match (a_iter.next(), r_iter.next()) {
            (Some(">"), Some(_)) => {
                // `>` is guaranteed terminal in `allowed` (validated above) and matches 1+ tokens.
                // `requested` has at least one token at this position (literal, `*`, or terminal `>`),
                // every concrete match of which has >= 1 token starting here.
                return true;
            }
            (Some(">"), None) => {
                // `allowed` requires at least one more token, `requested` ended earlier.
                return false;
            }
            (None, None) => return true,
            (None, Some(_)) | (Some(_), None) => return false,
            (Some("*"), Some(">")) => {
                // Single-level `*` cannot subsume multi-level `>`.
                return false;
            }
            (Some("*"), Some(_)) => {
                // `*` subsumes any single literal token or `*`.
                continue;
            }
            (Some(a_tok), Some(r_tok)) => {
                // Literal token in `allowed` only subsumes the exact same literal token.
                // If `r_tok` is `*` or `>`, `a_tok` is neither (handled above), so `a_tok == r_tok` is false.
                if a_tok != r_tok {
                    return false;
                }
            }
        }
    }
}

/// Declarative per-tenant authentication, wildcard RBAC, and resource quota policy.
#[derive(Debug, Clone)]
pub struct TenantPolicy {
    pub tenant_id: TenantId,
    pub name: String,
    pub token: String,
    /// Allowed publish subject wildcard patterns (e.g. `["tenant_a.>"]`).
    pub allow_pub: Vec<String>,
    /// Allowed subscribe patterns (e.g. `["tenant_a.>", "public.*"]`).
    pub allow_sub: Vec<String>,
    /// Maximum messages/second allowed for this tenant (`0` = unlimited).
    pub max_msgs_per_sec: u64,
    /// Maximum payload bytes/second allowed for this tenant (`0` = unlimited).
    pub max_bytes_per_sec: u64,
}

impl TenantPolicy {
    /// Full-access admin tenant with a single bearer token and optional rate limits.
    pub fn admin(token: impl Into<String>) -> Self {
        Self {
            tenant_id: 1,
            name: "admin".into(),
            token: token.into(),
            allow_pub: vec![">".into()],
            allow_sub: vec![">".into()],
            max_msgs_per_sec: 0,
            max_bytes_per_sec: 0,
        }
    }

    /// Check whether this tenant may publish to a concrete subject.
    pub fn can_publish(&self, subject: &str) -> bool {
        if !validate_subject(subject) {
            return false;
        }
        self.allow_pub
            .iter()
            .any(|allowed| pattern_subsumes(allowed, subject))
    }

    /// Check whether this tenant may subscribe to `requested_pattern` (strict subsumption).
    pub fn can_subscribe(&self, requested_pattern: &str) -> bool {
        self.allow_sub
            .iter()
            .any(|allowed| pattern_subsumes(allowed, requested_pattern))
    }

    /// Unified per-action RBAC check for this tenant.
    pub fn allows(&self, action: AuthAction, subject: &str) -> bool {
        match action {
            AuthAction::Publish | AuthAction::Cancel | AuthAction::Update => {
                self.can_publish(subject)
            }
            AuthAction::Subscribe => self.can_subscribe(subject),
            AuthAction::RegSubject => {
                validate_subject(subject)
                    && (self.can_publish(subject) || self.can_subscribe(subject))
            }
            AuthAction::Ack => validate_subject(subject) && self.can_subscribe(subject),
        }
    }
}

/// Pure-Rust SHA-256 (FIPS 180-4) used to hash tokens to fixed 32-byte digests so
/// token comparison never leaks stored secret length.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9 + 63) & !63);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let off = i * 4;
            *slot =
                u32::from_be_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Fixed-time 32-byte equality comparison hardened with `black_box` to prevent
/// compiler short-circuiting or timing side-channels.
#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

/// Shared immutable broker security policy.
#[derive(Debug, Clone, Default)]
pub struct SecurityPolicy {
    pub auth_required: bool,
    tenants: Vec<TenantPolicy>,
    token_hashes: Vec<[u8; 32]>,
    tenant_index: FxHashMap<TenantId, usize>,
}

impl SecurityPolicy {
    pub fn open() -> Self {
        Self {
            auth_required: false,
            tenants: Vec::new(),
            token_hashes: Vec::new(),
            tenant_index: FxHashMap::default(),
        }
    }

    /// Fallible constructor that validates uniqueness of `tenant_id`, rejects `tenant_id == 0`,
    /// rejects empty tokens, and validates all RBAC wildcard patterns.
    pub fn try_with_tenants(tenants: Vec<TenantPolicy>) -> Result<Self, SecurityConfigError> {
        let mut seen = HashSet::with_capacity(tenants.len());
        let mut token_hashes = Vec::with_capacity(tenants.len());
        let mut tenant_index = FxHashMap::default();

        for (idx, t) in tenants.iter().enumerate() {
            if t.tenant_id == 0 {
                return Err(SecurityConfigError::ReservedTenantIdZero);
            }
            if !seen.insert(t.tenant_id) {
                return Err(SecurityConfigError::DuplicateTenantId(t.tenant_id));
            }
            if t.token.is_empty() {
                return Err(SecurityConfigError::EmptyToken {
                    tenant_id: t.tenant_id,
                });
            }
            for pat in t.allow_pub.iter().chain(t.allow_sub.iter()) {
                if !validate_pattern(pat) {
                    return Err(SecurityConfigError::InvalidPattern {
                        tenant_id: t.tenant_id,
                        pattern: pat.clone(),
                    });
                }
            }
            token_hashes.push(sha256(t.token.as_bytes()));
            tenant_index.insert(t.tenant_id, idx);
        }

        Ok(Self {
            auth_required: true,
            tenants,
            token_hashes,
            tenant_index,
        })
    }

    /// Construct a security policy from tenants. Panics if validation fails
    /// (duplicate `tenant_id`, `tenant_id == 0`, empty token, or invalid wildcard pattern).
    /// Prefer [`Self::try_with_tenants`] for fallible construction.
    pub fn with_tenants(tenants: Vec<TenantPolicy>) -> Self {
        Self::try_with_tenants(tenants).expect("invalid SecurityPolicy configuration")
    }

    pub fn single_token(token: impl Into<String>) -> Self {
        Self::with_tenants(vec![TenantPolicy::admin(token)])
    }

    /// Return all configured tenants.
    pub fn tenants(&self) -> &[TenantPolicy] {
        &self.tenants
    }

    /// Authenticate bearer token in constant time without leaking stored token lengths
    /// or tenant ordering. Scans all tenants without early exit.
    pub fn authenticate(&self, token: &str) -> Option<&TenantPolicy> {
        if token.is_empty() || self.tenants.is_empty() {
            return None;
        }
        let input_hash = sha256(token.as_bytes());
        let mut matched = false;
        let mut matched_idx = 0usize;

        for (idx, stored_hash) in self.token_hashes.iter().enumerate() {
            let eq = ct_eq_32(stored_hash, &input_hash);
            let mask = (eq as usize).wrapping_neg();
            matched_idx = (matched_idx & !mask) | (idx & mask);
            matched |= eq;
        }

        if black_box(matched) {
            Some(&self.tenants[matched_idx])
        } else {
            None
        }
    }

    pub fn tenant(&self, tenant_id: TenantId) -> Option<&TenantPolicy> {
        self.tenant_index
            .get(&tenant_id)
            .and_then(|&idx| self.tenants.get(idx))
    }

    /// Unified authorization check covering every broker opcode (`Publish`, `Subscribe`,
    /// `Cancel`, `Update`, `RegSubject`, `Ack`).
    ///
    /// When `auth_required` is `false`, returns `true`.
    /// When `auth_required` is `true`, looks up `tenant_id` and enforces strict RBAC.
    pub fn authorize(&self, tenant_id: TenantId, action: AuthAction, subject: &str) -> bool {
        if !self.auth_required {
            return true;
        }
        let Some(tenant) = self.tenant(tenant_id) else {
            return false;
        };
        tenant.allows(action, subject)
    }
}

/// Configuration for [`AuthRateLimiter`].
#[derive(Debug, Clone)]
pub struct AuthRateLimiterConfig {
    /// Number of consecutive failures allowed before exponential backoff kicks in.
    pub max_failures_before_backoff: u32,
    /// Number of consecutive failures after which the caller should disconnect the client.
    pub max_failures_before_disconnect: u32,
    /// Initial backoff duration once `max_failures_before_backoff` is reached.
    pub base_backoff: Duration,
    /// Maximum backoff duration cap.
    pub max_backoff: Duration,
    /// Idle window after which failure state resets.
    pub reset_window: Duration,
    /// Maximum number of distinct keys tracked to bound memory under spoofed-IP floods.
    pub max_tracked_keys: usize,
}

impl Default for AuthRateLimiterConfig {
    fn default() -> Self {
        Self {
            max_failures_before_backoff: 3,
            max_failures_before_disconnect: 10,
            base_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(30),
            reset_window: Duration::from_secs(60),
            max_tracked_keys: 65_536,
        }
    }
}

/// Result of recording a failed authentication attempt in [`AuthRateLimiter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthThrottleAction {
    pub consecutive_failures: u32,
    pub retry_after: Duration,
    pub should_disconnect: bool,
}

struct AuthFailureState {
    failures: u32,
    last_failure: Instant,
    blocked_until: Instant,
}

/// Thread-safe authentication failure rate limiter and exponential backoff tracker.
///
/// Designed to be shared across all broker shards via `Arc<AuthRateLimiter>` to
/// prevent high-speed online brute-force attacks against `Opcode::Auth`.
pub struct AuthRateLimiter {
    cfg: AuthRateLimiterConfig,
    entries: Mutex<FxHashMap<String, AuthFailureState>>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(AuthRateLimiterConfig::default())
    }
}

impl AuthRateLimiter {
    pub fn new(cfg: AuthRateLimiterConfig) -> Self {
        Self {
            cfg,
            entries: Mutex::new(FxHashMap::default()),
        }
    }

    /// Check whether an auth attempt for `key` (e.g. client IP address) is currently allowed.
    /// Returns `Ok(())` if allowed, or `Err(remaining_backoff)` if throttled.
    pub fn check_allowed(&self, key: &str) -> Result<(), Duration> {
        self.check_allowed_at(key, Instant::now())
    }

    pub fn check_allowed_at(&self, key: &str, now: Instant) -> Result<(), Duration> {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let Some(state) = map.get(key) else {
            return Ok(());
        };
        if now.saturating_duration_since(state.last_failure) >= self.cfg.reset_window {
            map.remove(key);
            return Ok(());
        }
        if state.blocked_until > now {
            return Err(state.blocked_until.saturating_duration_since(now));
        }
        Ok(())
    }

    /// Record a failed authentication attempt for `key`.
    pub fn record_failure(&self, key: &str) -> AuthThrottleAction {
        self.record_failure_at(key, Instant::now())
    }

    pub fn record_failure_at(&self, key: &str, now: Instant) -> AuthThrottleAction {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());

        // Bound memory if table is full: evict expired entries first, then oldest entry if still full.
        if !map.contains_key(key) && map.len() >= self.cfg.max_tracked_keys {
            let window = self.cfg.reset_window;
            map.retain(|_, st| now.saturating_duration_since(st.last_failure) < window);
            if map.len() >= self.cfg.max_tracked_keys
                && let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, st)| st.last_failure)
                    .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }

        let state = map.entry(key.to_owned()).or_insert(AuthFailureState {
            failures: 0,
            last_failure: now,
            blocked_until: now,
        });

        if now.saturating_duration_since(state.last_failure) >= self.cfg.reset_window {
            state.failures = 0;
        }
        state.failures = state.failures.saturating_add(1);
        state.last_failure = now;

        let retry_after = if state.failures >= self.cfg.max_failures_before_backoff {
            let exp = state
                .failures
                .saturating_sub(self.cfg.max_failures_before_backoff)
                .min(20);
            let factor = 1u32 << exp;
            self.cfg
                .base_backoff
                .saturating_mul(factor)
                .min(self.cfg.max_backoff)
        } else {
            Duration::ZERO
        };

        state.blocked_until = now + retry_after;
        let should_disconnect = state.failures >= self.cfg.max_failures_before_disconnect;

        AuthThrottleAction {
            consecutive_failures: state.failures,
            retry_after,
            should_disconnect,
        }
    }

    /// Clear failure history for `key` after a successful authentication.
    pub fn record_success(&self, key: &str) {
        let mut map = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(key);
    }
}

const NANOS_PER_SEC: u128 = 1_000_000_000;

struct TokenBucket {
    last_refill: Instant,
    /// Scaled by `NANOS_PER_SEC` for exact integer refill without floating-point drift.
    msg_tokens: u128,
    /// Scaled by `NANOS_PER_SEC`.
    byte_tokens: u128,
    /// Cached limits so capacity updates take effect immediately if policy changes.
    last_max_msgs: u64,
    last_max_bytes: u64,
}

impl TokenBucket {
    fn new(now: Instant, max_msgs_per_sec: u64, max_bytes_per_sec: u64) -> Self {
        Self {
            last_refill: now,
            msg_tokens: (max_msgs_per_sec as u128).saturating_mul(NANOS_PER_SEC),
            byte_tokens: (max_bytes_per_sec as u128).saturating_mul(NANOS_PER_SEC),
            last_max_msgs: max_msgs_per_sec,
            last_max_bytes: max_bytes_per_sec,
        }
    }

    fn try_consume(
        &mut self,
        max_msgs_per_sec: u64,
        max_bytes_per_sec: u64,
        msg_count: u64,
        payload_bytes: u64,
        now: Instant,
    ) -> bool {
        let max_msg_cap = (max_msgs_per_sec as u128).saturating_mul(NANOS_PER_SEC);
        let max_byte_cap = (max_bytes_per_sec as u128).saturating_mul(NANOS_PER_SEC);

        if self.last_max_msgs != max_msgs_per_sec {
            self.msg_tokens = self.msg_tokens.min(max_msg_cap);
            self.last_max_msgs = max_msgs_per_sec;
        }
        if self.last_max_bytes != max_bytes_per_sec {
            self.byte_tokens = self.byte_tokens.min(max_byte_cap);
            self.last_max_bytes = max_bytes_per_sec;
        }

        let elapsed_ns = now.saturating_duration_since(self.last_refill).as_nanos();
        if elapsed_ns > 0 {
            if max_msgs_per_sec > 0 {
                let refill = elapsed_ns.saturating_mul(max_msgs_per_sec as u128);
                self.msg_tokens = self.msg_tokens.saturating_add(refill).min(max_msg_cap);
            }
            if max_bytes_per_sec > 0 {
                let refill = elapsed_ns.saturating_mul(max_bytes_per_sec as u128);
                self.byte_tokens = self.byte_tokens.saturating_add(refill).min(max_byte_cap);
            }
            self.last_refill = now;
        }

        let Some(msg_cost) = (msg_count as u128).checked_mul(NANOS_PER_SEC) else {
            return false;
        };
        let Some(byte_cost) = (payload_bytes as u128).checked_mul(NANOS_PER_SEC) else {
            return false;
        };

        if max_msgs_per_sec > 0 && self.msg_tokens < msg_cost {
            return false;
        }
        if max_bytes_per_sec > 0 && self.byte_tokens < byte_cost {
            return false;
        }

        if max_msgs_per_sec > 0 {
            self.msg_tokens -= msg_cost;
        }
        if max_bytes_per_sec > 0 {
            self.byte_tokens -= byte_cost;
        }
        true
    }
}

/// Thread-safe multi-tenant token-bucket rate quota tracker shareable across all broker
/// shards via `Arc<TenantQuotaTracker>`.
///
/// Uses a monotonic clock (`Instant`), per-tenant locking (so noisy tenants never block
/// other tenants), and checked/saturating `u128` arithmetic.
#[derive(Default)]
pub struct TenantQuotaTracker {
    buckets: RwLock<FxHashMap<TenantId, Arc<Mutex<TokenBucket>>>>,
}

impl TenantQuotaTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn get_or_create_bucket(
        &self,
        tenant_id: TenantId,
        max_msgs_per_sec: u64,
        max_bytes_per_sec: u64,
        now: Instant,
    ) -> Arc<Mutex<TokenBucket>> {
        {
            let map = self.buckets.read().unwrap_or_else(|e| e.into_inner());
            if let Some(b) = map.get(&tenant_id) {
                return Arc::clone(b);
            }
        }
        let mut map = self.buckets.write().unwrap_or_else(|e| e.into_inner());
        Arc::clone(map.entry(tenant_id).or_insert_with(|| {
            Arc::new(Mutex::new(TokenBucket::new(
                now,
                max_msgs_per_sec,
                max_bytes_per_sec,
            )))
        }))
    }

    /// Backward-compatible single-message quota check.
    ///
    /// Ignores the non-monotonic wall-clock `_now_ms` parameter and uses `Instant::now()`
    /// so NTP adjustments cannot reset tenant quotas.
    #[inline]
    pub fn check_and_consume(
        &self,
        policy: &TenantPolicy,
        payload_bytes: u64,
        _now_ms: u64,
    ) -> bool {
        self.check_and_consume_at(policy, 1, payload_bytes, Instant::now())
    }

    /// Single-message quota check using the monotonic clock.
    #[inline]
    pub fn check_and_consume_now(&self, policy: &TenantPolicy, payload_bytes: u64) -> bool {
        self.check_and_consume_at(policy, 1, payload_bytes, Instant::now())
    }

    /// Batch quota check (e.g. for `Opcode::PubBatch`) using the monotonic clock.
    #[inline]
    pub fn check_and_consume_batch(
        &self,
        policy: &TenantPolicy,
        msg_count: u64,
        total_payload_bytes: u64,
    ) -> bool {
        self.check_and_consume_at(policy, msg_count, total_payload_bytes, Instant::now())
    }

    /// Deterministic quota check at an explicit monotonic [`Instant`].
    pub fn check_and_consume_at(
        &self,
        policy: &TenantPolicy,
        msg_count: u64,
        payload_bytes: u64,
        now: Instant,
    ) -> bool {
        if policy.max_msgs_per_sec == 0 && policy.max_bytes_per_sec == 0 {
            return true;
        }
        let bucket = self.get_or_create_bucket(
            policy.tenant_id,
            policy.max_msgs_per_sec,
            policy.max_bytes_per_sec,
            now,
        );
        let mut guard = bucket.lock().unwrap_or_else(|e| e.into_inner());
        guard.try_consume(
            policy.max_msgs_per_sec,
            policy.max_bytes_per_sec,
            msg_count,
            payload_bytes,
            now,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn pattern_subsumption_blocks_sec1_escalations() {
        // Audit sec#1 concrete exploit scenarios:
        assert!(!pattern_subsumes("shared.*", "shared.>"));
        assert!(!pattern_subsumes("*.public", ">.public"));
        assert!(!pattern_subsumes("a.*.c", "a.>.c"));

        // Non-terminal `>` must always be rejected on either side
        assert!(!pattern_subsumes(">.public", "a.public"));
        assert!(!pattern_subsumes("a.>.c", "a.b.c"));
        assert!(!pattern_subsumes(">", ">.a"));
        assert!(!pattern_subsumes(">", "a.>.b"));
        assert!(!pattern_subsumes(">", ">.*"));
        assert!(!pattern_subsumes(">", ">.>"));

        // Empty patterns & empty tokens rejected
        assert!(!pattern_subsumes("", ""));
        assert!(!pattern_subsumes(">", ""));
        assert!(!pattern_subsumes("a..b", "a..b"));
        assert!(!pattern_subsumes(".a", ".a"));
        assert!(!pattern_subsumes("a.", "a."));
        assert!(!pattern_subsumes(">", "a..b"));
        assert!(!pattern_subsumes(">", ".a"));
        assert!(!pattern_subsumes(">", "a."));

        // Valid subsumptions
        assert!(pattern_subsumes(">", ">"));
        assert!(pattern_subsumes(">", "*"));
        assert!(pattern_subsumes(">", "a"));
        assert!(pattern_subsumes(">", "a.b.c"));
        assert!(pattern_subsumes(">", "a.*.c"));
        assert!(pattern_subsumes(">", "a.b.>"));

        assert!(pattern_subsumes("shared.*", "shared.news"));
        assert!(pattern_subsumes("shared.*", "shared.*"));
        assert!(!pattern_subsumes("shared.*", "shared.news.extra"));
        assert!(!pattern_subsumes("shared.*", "shared"));

        assert!(pattern_subsumes("acme.>", "acme.orders"));
        assert!(pattern_subsumes("acme.>", "acme.orders.*"));
        assert!(pattern_subsumes("acme.>", "acme.orders.>"));
        assert!(pattern_subsumes("acme.>", "acme.>"));
        assert!(pattern_subsumes("acme.>", "acme.*"));
        assert!(!pattern_subsumes("acme.>", "acme"));
        assert!(!pattern_subsumes("acme.orders.>", "acme.>"));

        assert!(pattern_subsumes("a.*.c", "a.b.c"));
        assert!(pattern_subsumes("a.*.c", "a.*.c"));
        assert!(!pattern_subsumes("a.b.c", "a.*.c"));
        assert!(!pattern_subsumes("a.b.c", "a.b.>"));
    }

    #[test]
    fn unified_authorize_covers_all_opcodes() {
        let pol = SecurityPolicy::try_with_tenants(vec![
            TenantPolicy {
                tenant_id: 10,
                name: "pub_only".into(),
                token: "tok-pub".into(),
                allow_pub: vec!["orders.>".into()],
                allow_sub: vec![],
                max_msgs_per_sec: 0,
                max_bytes_per_sec: 0,
            },
            TenantPolicy {
                tenant_id: 20,
                name: "sub_only".into(),
                token: "tok-sub".into(),
                allow_pub: vec![],
                allow_sub: vec!["orders.*".into()],
                max_msgs_per_sec: 0,
                max_bytes_per_sec: 0,
            },
        ])
        .unwrap();

        // pub_only can Publish, Cancel, Update, RegSubject on concrete orders.*, but not Subscribe or Ack
        assert!(pol.authorize(10, AuthAction::Publish, "orders.created"));
        assert!(pol.authorize(10, AuthAction::Cancel, "orders.created"));
        assert!(pol.authorize(10, AuthAction::Update, "orders.created"));
        assert!(pol.authorize(10, AuthAction::RegSubject, "orders.created"));
        assert!(!pol.authorize(10, AuthAction::Subscribe, "orders.created"));
        assert!(!pol.authorize(10, AuthAction::Ack, "orders.created"));
        // Cannot publish/cancel/update/reg wildcard or foreign subjects
        assert!(!pol.authorize(10, AuthAction::Publish, "orders.*"));
        assert!(!pol.authorize(10, AuthAction::Publish, "other.created"));
        assert!(!pol.authorize(10, AuthAction::RegSubject, "orders.>"));

        // sub_only can Subscribe, Ack, RegSubject on orders.created, but not Publish/Cancel/Update or escalate to orders.>
        assert!(pol.authorize(20, AuthAction::Subscribe, "orders.*"));
        assert!(!pol.authorize(20, AuthAction::Subscribe, "orders.>"));
        assert!(pol.authorize(20, AuthAction::Ack, "orders.created"));
        assert!(pol.authorize(20, AuthAction::RegSubject, "orders.created"));
        assert!(!pol.authorize(20, AuthAction::Publish, "orders.created"));
        assert!(!pol.authorize(20, AuthAction::Cancel, "orders.created"));
        assert!(!pol.authorize(20, AuthAction::Update, "orders.created"));

        // Unknown / anonymous tenant 0 denied when auth_required
        assert!(!pol.authorize(0, AuthAction::Publish, "orders.created"));
        assert!(!pol.authorize(999, AuthAction::Subscribe, "orders.created"));

        // Open policy allows all
        let open = SecurityPolicy::open();
        assert!(open.authorize(0, AuthAction::Publish, "anything"));
    }

    #[test]
    fn duplicate_tenant_id_and_invalid_policies_rejected() {
        let dup = SecurityPolicy::try_with_tenants(vec![
            TenantPolicy::admin("tok-1"),
            TenantPolicy::admin("tok-2"),
        ]);
        assert_eq!(dup.unwrap_err(), SecurityConfigError::DuplicateTenantId(1));

        let zero = SecurityPolicy::try_with_tenants(vec![TenantPolicy {
            tenant_id: 0,
            name: "anon".into(),
            token: "tok".into(),
            allow_pub: vec![">".into()],
            allow_sub: vec![">".into()],
            max_msgs_per_sec: 0,
            max_bytes_per_sec: 0,
        }]);
        assert_eq!(zero.unwrap_err(), SecurityConfigError::ReservedTenantIdZero);

        let empty_tok = SecurityPolicy::try_with_tenants(vec![TenantPolicy::admin("")]);
        assert_eq!(
            empty_tok.unwrap_err(),
            SecurityConfigError::EmptyToken { tenant_id: 1 }
        );

        let bad_pat = SecurityPolicy::try_with_tenants(vec![TenantPolicy {
            tenant_id: 2,
            name: "bad".into(),
            token: "tok".into(),
            allow_pub: vec![">.invalid".into()],
            allow_sub: vec![],
            max_msgs_per_sec: 0,
            max_bytes_per_sec: 0,
        }]);
        assert!(matches!(
            bad_pat.unwrap_err(),
            SecurityConfigError::InvalidPattern { tenant_id: 2, .. }
        ));
    }

    #[test]
    fn sha256_known_vector_and_constant_time_auth() {
        // FIPS 180-4 test vector: sha256("abc")
        let digest = sha256(b"abc");
        let expected: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected);

        let pol = SecurityPolicy::try_with_tenants(vec![
            TenantPolicy {
                tenant_id: 1,
                name: "a".into(),
                token: "short".into(),
                allow_pub: vec!["a.>".into()],
                allow_sub: vec!["a.>".into()],
                max_msgs_per_sec: 0,
                max_bytes_per_sec: 0,
            },
            TenantPolicy {
                tenant_id: 2,
                name: "b".into(),
                token: "a-much-longer-secret-bearer-token-value".into(),
                allow_pub: vec!["b.>".into()],
                allow_sub: vec!["b.>".into()],
                max_msgs_per_sec: 0,
                max_bytes_per_sec: 0,
            },
        ])
        .unwrap();

        assert_eq!(pol.authenticate("short").unwrap().tenant_id, 1);
        assert_eq!(
            pol.authenticate("a-much-longer-secret-bearer-token-value")
                .unwrap()
                .tenant_id,
            2
        );
        assert!(pol.authenticate("").is_none());
        assert!(pol.authenticate("shortx").is_none());
        assert!(pol.authenticate("shor").is_none());
    }

    #[test]
    fn auth_rate_limiter_backoff_and_disconnect() {
        let rl = AuthRateLimiter::new(AuthRateLimiterConfig {
            max_failures_before_backoff: 2,
            max_failures_before_disconnect: 4,
            base_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_secs(1),
            reset_window: Duration::from_secs(10),
            max_tracked_keys: 2,
        });

        let t0 = Instant::now();
        assert!(rl.check_allowed_at("1.2.3.4", t0).is_ok());

        let a1 = rl.record_failure_at("1.2.3.4", t0);
        assert_eq!(a1.consecutive_failures, 1);
        assert_eq!(a1.retry_after, Duration::ZERO);
        assert!(!a1.should_disconnect);

        let a2 = rl.record_failure_at("1.2.3.4", t0);
        assert_eq!(a2.consecutive_failures, 2);
        assert_eq!(a2.retry_after, Duration::from_millis(100));
        assert!(!a2.should_disconnect);
        assert!(
            rl.check_allowed_at("1.2.3.4", t0 + Duration::from_millis(50))
                .is_err()
        );
        assert!(
            rl.check_allowed_at("1.2.3.4", t0 + Duration::from_millis(100))
                .is_ok()
        );

        let a3 = rl.record_failure_at("1.2.3.4", t0 + Duration::from_millis(100));
        assert_eq!(a3.retry_after, Duration::from_millis(200));

        let a4 = rl.record_failure_at("1.2.3.4", t0 + Duration::from_millis(300));
        assert!(a4.should_disconnect);

        // Reset after window elapses
        assert!(
            rl.check_allowed_at("1.2.3.4", t0 + Duration::from_secs(12))
                .is_ok()
        );

        // Bounded map eviction under key flood
        rl.record_failure_at("k1", t0);
        rl.record_failure_at("k2", t0 + Duration::from_millis(1));
        rl.record_failure_at("k3", t0 + Duration::from_millis(2));
        assert!(rl.entries.lock().unwrap().len() <= 2);
    }

    #[test]
    fn rbac_and_tenant_quota_isolation_monotonic_and_shared() {
        let pol = SecurityPolicy::with_tenants(vec![TenantPolicy {
            tenant_id: 10,
            name: "acme".into(),
            token: "secret-acme-token".into(),
            allow_pub: vec!["acme.>".into()],
            allow_sub: vec!["acme.>".into(), "shared.*".into()],
            max_msgs_per_sec: 3,
            max_bytes_per_sec: 200,
        }]);

        let acme = pol.authenticate("secret-acme-token").unwrap();
        assert!(acme.can_publish("acme.orders.created"));
        assert!(!acme.can_publish("other.orders"));
        assert!(acme.can_subscribe("acme.orders.*"));
        assert!(acme.can_subscribe("shared.news"));
        assert!(!acme.can_subscribe("shared.>"));
        assert!(!acme.can_subscribe("private.secret"));

        let tracker = Arc::new(TenantQuotaTracker::new());
        let t0 = Instant::now();
        assert!(tracker.check_and_consume_at(acme, 1, 64, t0));
        assert!(tracker.check_and_consume_at(acme, 1, 64, t0 + Duration::from_millis(10)));
        assert!(tracker.check_and_consume_at(acme, 1, 64, t0 + Duration::from_millis(20)));
        // 4th message within burst -> throttled!
        assert!(!tracker.check_and_consume_at(acme, 1, 64, t0 + Duration::from_millis(30)));
        // Extreme payload bytes must not overflow or panic
        assert!(!tracker.check_and_consume_at(acme, 1, u64::MAX, t0 + Duration::from_secs(5)));
        // After 1s full refill, 3 messages allowed again
        assert!(tracker.check_and_consume_at(acme, 3, 192, t0 + Duration::from_secs(2)));
        assert!(!tracker.check_and_consume_at(acme, 1, 1, t0 + Duration::from_secs(2)));

        // Multi-threaded shared quota enforcement across 4 simulated shards
        let global_tracker = Arc::new(TenantQuotaTracker::new());
        let tenant = Arc::new(TenantPolicy {
            tenant_id: 42,
            name: "multi".into(),
            token: "tok".into(),
            allow_pub: vec![">".into()],
            allow_sub: vec![">".into()],
            max_msgs_per_sec: 20,
            max_bytes_per_sec: 0,
        });
        let fixed_now = Instant::now();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let tr = Arc::clone(&global_tracker);
                let te = Arc::clone(&tenant);
                thread::spawn(move || {
                    let mut allowed = 0usize;
                    for _ in 0..50 {
                        if tr.check_and_consume_at(&te, 1, 10, fixed_now) {
                            allowed += 1;
                        }
                    }
                    allowed
                })
            })
            .collect();
        let total_allowed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(
            total_allowed, 20,
            "global quota must not multiply by shard count"
        );
    }
}
