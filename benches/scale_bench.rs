use criterion::{criterion_group, criterion_main, Criterion};
use pushup::storage::cas::{CasStore, ZSTD_LEVEL};

fn bench_cas_dedup(c: &mut Criterion) {
    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).unwrap();
    let payload = br#"{"status":"not_found","code":404}"#;

    c.bench_function("cas_store_dedup_33b", |b| {
        b.iter(|| {
            let _ = cas.store_bytes(payload).unwrap();
        })
    });
}

fn bench_cas_breakdown_4k(c: &mut Criterion) {
    let mut payload = vec![0u8; 4096];
    blake3::Hasher::new()
        .update(b"profile-4k")
        .finalize_xof()
        .fill(&mut payload);

    c.bench_function("blake3_4k", |b| {
        b.iter(|| blake3::hash(&payload).to_hex().to_string())
    });

    c.bench_function("zstd_stream_encode_all_4k", |b| {
        b.iter(|| zstd::stream::encode_all(payload.as_slice(), ZSTD_LEVEL).unwrap())
    });

    let mut compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL).unwrap();
    let bound = zstd::zstd_safe::compress_bound(payload.len());
    let mut out_buf = vec![0u8; bound];
    c.bench_function("zstd_bulk_reusable_4k", |b| {
        b.iter(|| {
            compressor
                .compress_to_buffer(&payload, &mut out_buf)
                .unwrap()
        })
    });

    let dir = tempfile::tempdir().unwrap();
    let cas = CasStore::open(dir.path()).unwrap();
    let mut counter = 0u64;
    c.bench_function("cas_store_unique_4k", |b| {
        b.iter(|| {
            counter += 1;
            payload[..8].copy_from_slice(&counter.to_le_bytes());
            let _ = cas.store_bytes(&payload).unwrap();
        })
    });
}

criterion_group!(benches, bench_cas_dedup, bench_cas_breakdown_4k);
criterion_main!(benches);
