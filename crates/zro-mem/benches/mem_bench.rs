use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use zro_mem::{SlabClass, SlabPool, spsc_ring};

fn bench_mem(c: &mut Criterion) {
    let mut group = c.benchmark_group("zro_mem");
    group.throughput(Throughput::Elements(1));

    let pool = SlabPool::new(SlabClass::B4K, 1024);
    group.bench_function("slab_acquire_and_drop_4k", |b| {
        b.iter(|| {
            let mut buf = pool.acquire().unwrap();
            buf.set_len(128);
            black_box(buf.len());
        })
    });

    let (mut tx, mut rx) = spsc_ring::<u64>(4096);
    group.bench_function("spsc_push_pop_single_thread", |b| {
        let mut seq = 0u64;
        b.iter(|| {
            seq = seq.wrapping_add(1);
            tx.try_push(black_box(seq)).unwrap();
            black_box(rx.try_pop().unwrap())
        })
    });

    group.finish();
}

criterion_group!(benches, bench_mem);
criterion_main!(benches);
