use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use falcon_multisig::{KeyPair, verify_partial};

fn bench_verify_partial(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify/partial");

    let kp = KeyPair::generate();
    let message = b"verification benchmark payload";
    let signature = kp.sign(message);

    group.throughput(Throughput::Elements(1));
    group.bench_function("falcon512_single", |b| {
        b.iter(|| {
            verify_partial(message, &signature, kp.public_key().as_bytes(), 0).unwrap()
        });
    });

    group.finish();
}

fn bench_verify_batch(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify/batch");

    let message = b"batch verification benchmark payload";
    let batch_sizes = [10usize, 50, 100, 500];

    for &n in &batch_sizes {
        let kps: Vec<KeyPair> = (0..n).map(|_| KeyPair::generate()).collect();
        let sigs: Vec<Vec<u8>> = kps.iter().map(|kp| kp.sign(message)).collect();

        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(BenchmarkId::new("sequential", n), &n, |b, _| {
            b.iter(|| {
                for (i, (kp, sig)) in kps.iter().zip(sigs.iter()).enumerate() {
                    verify_partial(message, sig, kp.public_key().as_bytes(), i).unwrap();
                }
            });
        });
    }

    group.finish();
}

criterion_group!(benches, bench_verify_partial, bench_verify_batch);
criterion_main!(benches);
