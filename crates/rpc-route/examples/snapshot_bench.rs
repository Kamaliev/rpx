//! Connection-admission snapshot cost, with bounded concurrent compilation/publication.
use rpc_route::{Live, RouteContext, Router};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

fn measure(mut classify: impl FnMut()) -> (u128, u128) {
    let mut samples = vec![0u128; 32768];
    for sample in &mut samples {
        let started = Instant::now();
        classify();
        *sample = started.elapsed().as_nanos();
    }
    samples.sort_unstable();
    (
        samples[samples.len() / 2],
        samples[samples.len() * 99 / 100],
    )
}

fn main() {
    let count = std::env::args()
        .nth(1)
        .map_or(10_000, |value| value.parse::<usize>().expect("rule count"));
    assert!((1..=100_000).contains(&count));
    let text = Arc::new(
        (0..count)
            .map(|index| format!("DOMAIN,d{index}.example.test,proxy\n"))
            .collect::<String>(),
    );
    let live = Live::with_history(Router::parse(&text).unwrap(), 2);
    let pinned = live.get();
    let domain = format!("d{}.example.test", count - 1);
    let context = RouteContext {
        domain: Some(&domain),
        ..Default::default()
    };
    let direct = measure(|| {
        black_box(pinned.classify(black_box(&context)));
    });
    let snapshot = measure(|| {
        black_box(live.get().classify(black_box(&context)));
    });
    let done = Arc::new(AtomicBool::new(false));
    let publications = Arc::new(AtomicUsize::new(0));
    let (writer, stopped, published) = (live.clone(), done.clone(), publications.clone());
    let compiler = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            for _ in 0..128 {
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                let next = Router::parse(&text).unwrap();
                writer.set(next);
                published.fetch_add(1, Ordering::Relaxed);
            }
        })
        .unwrap();
    let concurrent = measure(|| {
        black_box(live.get().classify(black_box(&context)));
    });
    let writes = publications.load(Ordering::Relaxed);
    done.store(true, Ordering::Relaxed);
    compiler.join().unwrap();
    println!("mode,rules,p50_ns,p99_ns,publications");
    for (mode, sample, writes) in [
        ("pinned", direct, 0),
        ("rwlock_snapshot", snapshot, 0),
        ("rwlock_during_compilation", concurrent, writes),
    ] {
        println!("{mode},{count},{},{},{writes}", sample.0, sample.1);
    }
}
