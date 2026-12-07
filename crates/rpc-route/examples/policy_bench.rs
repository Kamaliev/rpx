//! Reproducible routing baseline: cargo run -p rpc-route --release --example policy_bench.
use rpc_route::{RouteContext, Router};
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

struct Allocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            let live = LIVE_BYTES.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static GLOBAL: Allocator = Allocator;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let counts = if args.is_empty() {
        vec![100, 1_000, 10_000, 100_000]
    } else {
        args.iter()
            .map(|argument| {
                argument
                    .parse::<usize>()
                    .ok()
                    .filter(|count| (1..=100_000).contains(count))
                    .expect("rule counts must be integers from 1 to 100000")
            })
            .collect()
    };
    eprintln!(
        "platform={}/{}; samples=4096; debug_assertions={}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(debug_assertions)
    );
    println!(
        "dataset,rules,compile_us,snapshot_heap_bytes,compile_peak_heap_bytes,match_p50_ns,match_p99_ns,allocations_per_match"
    );
    for count in counts {
        for dataset in [
            "exact", "suffix", "keyword", "ipv4", "ipv6", "logic", "ports",
        ] {
            let mut text = String::new();
            for index in 0..count {
                let line = match dataset {
                    "exact" => format!("DOMAIN,d{index}.example.test,proxy\n"),
                    "suffix" => format!("DOMAIN-SUFFIX,d{index}.example.test,proxy\n"),
                    "keyword" => format!("DOMAIN-KEYWORD,k{index:06},proxy\n"),
                    "ipv4" => format!(
                        "IP-CIDR,{}/32,proxy\n",
                        Ipv4Addr::from(0x0a00_0000 + index as u32)
                    ),
                    "ipv6" => format!(
                        "IP-CIDR6,{}/128,proxy\n",
                        Ipv6Addr::from((0x20010db8u128 << 96) + index as u128)
                    ),
                    "ports" => format!("DST-PORT,{},proxy\n", index % 65536),
                    _ => format!("AND,((DOMAIN,d{index}.example.test),(NETWORK,tcp)),proxy\n"),
                };
                text.push_str(&line);
            }
            text.push_str("MATCH,DIRECT\n");
            let before = LIVE_BYTES.load(Ordering::Relaxed);
            PEAK_BYTES.store(before, Ordering::Relaxed);
            let started = Instant::now();
            let router = Router::parse(&text).expect("generated rules compile");
            let compile_us = started.elapsed().as_micros();
            let snapshot_bytes = LIVE_BYTES.load(Ordering::Relaxed) - before;
            let peak_bytes = PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(before);
            let domain = match dataset {
                "keyword" => format!("k{:06}.example.test", count - 1),
                "suffix" => format!("cdn.d{}.example.test", count - 1),
                _ => format!("d{}.example.test", count - 1),
            };
            let ip = match dataset {
                "ipv6" => IpAddr::V6(Ipv6Addr::from((0x20010db8u128 << 96) + (count - 1) as u128)),
                _ => IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + (count - 1) as u32)),
            };
            let context = RouteContext {
                domain: Some(&domain),
                destination_ip: Some(ip),
                destination_port: Some(if dataset == "ports" {
                    ((count - 1) % 65536) as u16
                } else {
                    443
                }),
                network: Some("tcp"),
                ..RouteContext::default()
            };
            for _ in 0..256 {
                black_box(router.classify(black_box(&context)));
            }
            let mut samples = vec![0u128; 4096];
            let allocations = ALLOCATIONS.load(Ordering::Relaxed);
            for sample in &mut samples {
                let started = Instant::now();
                black_box(router.classify(black_box(&context)));
                *sample = started.elapsed().as_nanos();
            }
            let allocations = ALLOCATIONS.load(Ordering::Relaxed) - allocations;
            samples.sort_unstable();
            println!(
                "{dataset},{count},{compile_us},{snapshot_bytes},{peak_bytes},{},{},{:.3}",
                samples[2048],
                samples[4055],
                allocations as f64 / samples.len() as f64
            );
        }
    }
}
