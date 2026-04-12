// SPDX-License-Identifier: MIT | Copyright (c) 2026 Khashayar Fereidani

//! Benchmarks comparing ip4sum against internet-checksum (Fuchsia/Google).

use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use ip4sum::{Checksum, checksum};

/// Generate a buffer with a simple deterministic pattern.
fn make_buffer(len: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(len);
    for i in 0..len {
        buf.push(((i as u64).wrapping_mul(0x9E3779B97F4A7C15) >> 24) as u8);
    }
    buf
}

const DUR_100MS: std::time::Duration = std::time::Duration::from_millis(100);

/// One-shot checksum comparison across varying input sizes.
fn bench_checksum_sizes(c: &mut Criterion) {
    let mut group = c.benchmark_group("checksum");
    group.warm_up_time(DUR_100MS);
    group.measurement_time(DUR_100MS);
    for &size in &[0, 1, 2, 4, 8, 20, 40, 64, 128, 256, 512, 1000, 1500] {
        let buf = make_buffer(size);
        group.bench_with_input(BenchmarkId::new("ip4sum", size), &buf, |b, data| {
            b.iter(|| checksum(black_box(data)));
        });
        group.bench_with_input(
            BenchmarkId::new("internet-checksum", size),
            &buf,
            |b, data| {
                b.iter(|| internet_checksum::checksum(black_box(data)));
            },
        );
    }
    group.finish();
}

/// Incremental (struct-based) checksum comparison.
fn bench_checksum_struct(c: &mut Criterion) {
    let mut group = c.benchmark_group("Checksum");
    group.warm_up_time(DUR_100MS);
    group.measurement_time(DUR_100MS);
    for &size in &[20, 64, 256, 1500] {
        let buf = make_buffer(size);
        group.bench_with_input(BenchmarkId::new("ip4sum", size), &buf, |b, data| {
            b.iter(|| {
                let mut hasher = Checksum::new();
                hasher.update(black_box(data));
                hasher.finalize()
            });
        });
        group.bench_with_input(
            BenchmarkId::new("internet-checksum", size),
            &buf,
            |b, data| {
                b.iter(|| {
                    let mut hasher = internet_checksum::Checksum::new();
                    hasher.add_bytes(black_box(data));
                    hasher.checksum()
                });
            },
        );
    }
    group.finish();
}

/// Incremental multi-feed comparison: header + payload.
fn bench_incremental(c: &mut Criterion) {
    let mut group = c.benchmark_group("incremental");
    group.warm_up_time(DUR_100MS);
    group.measurement_time(DUR_100MS);
    let header = make_buffer(20);
    let payload = make_buffer(1480);

    group.bench_function("ip4sum", |b| {
        b.iter(|| {
            let mut hasher = Checksum::new();
            hasher.update(black_box(&header));
            hasher.update(black_box(&payload));
            hasher.finalize()
        });
    });

    group.bench_function("internet-checksum", |b| {
        b.iter(|| {
            let mut hasher = internet_checksum::Checksum::new();
            hasher.add_bytes(black_box(&header));
            hasher.add_bytes(black_box(&payload));
            hasher.checksum()
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_checksum_sizes,
    bench_checksum_struct,
    bench_incremental,
);
criterion_main!(benches);
