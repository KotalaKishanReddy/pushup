use criterion::{criterion_group, criterion_main, Criterion};
use pushup::storage::cas::CasStore;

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

criterion_group!(benches, bench_cas_dedup);
criterion_main!(benches);
