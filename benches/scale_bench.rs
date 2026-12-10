use std::time::Instant;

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
    // Bounded-disk measurement: store a batch of unique blobs, time it, then
    // delete the batch files. The naive per-iteration store grows the temp
    // CAS without bound (100k+ files) and fills small/tmpfs disks.
    c.bench_function("cas_store_unique_4k", |b| {
        b.iter_custom(|iters| {
            let start = Instant::now();
            // Criterion times this whole call; work in chunks of 100 unique
            // stores and delete each chunk before the next, so on-disk peak
            // stays bounded no matter how many iterations criterion requests.
            let mut remaining = iters;
            while remaining > 0 {
                let chunk = remaining.min(100);
                let mut hashes = Vec::with_capacity(chunk as usize);
                for _ in 0..chunk {
                    counter += 1;
                    payload[..8].copy_from_slice(&counter.to_le_bytes());
                    let (h, _) = cas.store_bytes(&payload).unwrap();
                    hashes.push(h);
                }
                for h in &hashes {
                    if let Ok(p) = cas.blob_path(h) {
                        let _ = std::fs::remove_file(p);
                    }
                }
                remaining -= chunk;
            }
            start.elapsed()
        });
    });
}

criterion_group!(benches, bench_cas_dedup, bench_cas_breakdown_4k);
criterion_main!(benches);
