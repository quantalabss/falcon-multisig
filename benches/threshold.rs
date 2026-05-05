use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use falcon_multisig::{KeyPair, SigningSession, ThresholdConfig};

fn bench_threshold_sign_and_collect(c: &mut Criterion) {
    let configs: &[(usize, usize)] = &[(2, 3), (3, 5), (4, 7), (5, 9)];

    let mut group = c.benchmark_group("threshold/sign_and_collect");

    for &(required, total) in configs {
        let keypairs: Vec<KeyPair> = (0..total).map(|_| KeyPair::generate()).collect();
        let pks = keypairs.iter().map(|kp| kp.public_key().clone()).collect();
        let config = ThresholdConfig::new(required, pks).unwrap();
        let message = b"benchmark payload for threshold signing";

        group.throughput(Throughput::Elements(required as u64));
        group.bench_with_input(
            BenchmarkId::new("m-of-n", format!("{required}-of-{total}")),
            &(required, total),
            |b, _| {
                b.iter(|| {
                    let mut session = SigningSession::new(&config, message);
                    for i in 0..required {
                        session
                            .add_signature(i, keypairs[i].sign(message))
                            .unwrap();
                    }
                    assert!(session.is_complete());
                });
            },
        );
    }

    group.finish();
}

fn bench_keygen(c: &mut Criterion) {
    c.bench_function("keygen/falcon512", |b| {
        b.iter(KeyPair::generate);
    });
}

criterion_group!(benches, bench_threshold_sign_and_collect, bench_keygen);
criterion_main!(benches);
