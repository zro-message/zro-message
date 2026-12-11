use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use zro_proto::{
    DeliveryCategory, DeliveryTier, ExtHeader, FrameFlags, FrameHeader, FrameView, UuidV7,
    encode_frame,
};

fn bench_proto(c: &mut Criterion) {
    let mut group = c.benchmark_group("zro_proto");
    let payload = [0x42u8; 128];
    let mut buf = [0u8; 512];

    let hdr_fast = FrameHeader::publish_new(42, DeliveryCategory::Broadcast)
        .with_flags(FrameFlags::EMPTY.with_tier(DeliveryTier::Ephemeral));
    let fast_len = encode_frame(hdr_fast, &[], &payload, &mut buf).unwrap();

    group.throughput(Throughput::Elements(1));

    group.bench_function("uuidv7_now", |b| b.iter(|| black_box(UuidV7::now())));

    group.bench_function("encode_ephemeral_128b", |b| {
        b.iter(|| {
            let n = encode_frame(
                black_box(hdr_fast),
                &[],
                black_box(&payload),
                black_box(&mut buf),
            )
            .unwrap();
            black_box(n)
        })
    });

    group.bench_function("decode_ephemeral_128b", |b| {
        b.iter(|| {
            let (view, n) = FrameView::decode(black_box(&buf[..fast_len])).unwrap();
            black_box((
                view.header.subject_id,
                view.header.max_consumers,
                view.payload.len(),
                n,
            ))
        })
    });

    let hdr_crc = FrameHeader::publish_new(42, DeliveryCategory::MaxConsumers(3))
        .with_deliver_at_ms(1_900_000_000_000)
        .with_flags(
            FrameFlags::EMPTY
                .with_tier(DeliveryTier::LocalWal)
                .with_crc(true),
        );
    let exts = [ExtHeader::TtlMs(60_000)];
    let mut crc_buf = [0u8; 512];
    let crc_len = encode_frame(hdr_crc, &exts, &payload, &mut crc_buf).unwrap();

    group.bench_function("decode_durable_crc_scheduled_128b", |b| {
        b.iter(|| {
            let (view, n) = FrameView::decode(black_box(&crc_buf[..crc_len])).unwrap();
            black_box((view.header.msg_uuid, view.header.deliver_at_ms, n))
        })
    });

    group.finish();
}

criterion_group!(benches, bench_proto);
criterion_main!(benches);
