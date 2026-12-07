//! Process-wide, bounded counters. Explain/classify do not mutate traffic metrics.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

static DECISIONS: AtomicUsize = AtomicUsize::new(0);
static STRICT_BLOCKS: AtomicUsize = AtomicUsize::new(0);
static RELOAD_FAILURES: AtomicUsize = AtomicUsize::new(0);
static LATENCY: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];
pub const LATENCY_BOUNDS_NS: [u64; 8] = [100, 500, 1000, 5000, 10000, 50000, 500000, u64::MAX];

pub struct Snapshot {
    pub decisions: usize,
    pub strict_blocks: usize,
    pub reload_failures: usize,
    pub latency_buckets: [usize; 8],
}

pub fn snapshot() -> Snapshot {
    Snapshot {
        decisions: DECISIONS.load(Ordering::Relaxed),
        strict_blocks: STRICT_BLOCKS.load(Ordering::Relaxed),
        reload_failures: RELOAD_FAILURES.load(Ordering::Relaxed),
        latency_buckets: std::array::from_fn(|index| LATENCY[index].load(Ordering::Relaxed)),
    }
}

pub fn reload_failed() {
    RELOAD_FAILURES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn begin() -> Option<Instant> {
    (DECISIONS.fetch_add(1, Ordering::Relaxed) & 1023 == 0).then(Instant::now)
}

pub(crate) fn finish(started: Option<Instant>, strict_block: bool) {
    if strict_block {
        STRICT_BLOCKS.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(started) = started {
        let elapsed = started.elapsed().as_nanos();
        let bucket = LATENCY_BOUNDS_NS
            .iter()
            .position(|bound| elapsed <= u128::from(*bound))
            .unwrap_or(7);
        LATENCY[bucket].fetch_add(1, Ordering::Relaxed);
    }
}
