//! Host and process metrics for the dashboard. Linux values come from procfs/sysfs; on other platforms
//! the fields that cannot be read are `null`, so the dashboard simply hides them.

use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
struct CpuSample {
    at: Instant,
    total: u64,
    idle: u64,
    process: u64,
}

struct CpuState {
    previous: CpuSample,
    usage: Option<(f64, f64)>,
}

static CPU: Mutex<Option<CpuState>> = Mutex::new(None);

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// (total, idle) jiffies summed over all CPUs from the first line of `/proc/stat`.
fn parse_stat(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().next()?.strip_prefix("cpu ")?;
    let values: Vec<u64> = line
        .split_whitespace()
        .filter_map(|value| value.parse().ok())
        .collect();
    if values.len() < 4 {
        return None;
    }
    // guest time is already part of user time, so only the first eight fields are summed.
    let total = values.iter().take(8).sum();
    let idle = values[3] + values.get(4).copied().unwrap_or(0);
    Some((total, idle))
}

/// utime + stime of this process, in jiffies, from `/proc/self/stat`.
fn parse_process_stat(text: &str) -> Option<(u64, u64)> {
    let rest = &text[text.rfind(')')? + 1..];
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let threads: u64 = fields.get(17)?.parse().ok()?;
    Some((utime + stime, threads))
}

fn sample() -> Option<CpuSample> {
    let (total, idle) = parse_stat(&read("/proc/stat")?)?;
    let process = read("/proc/self/stat")
        .and_then(|text| parse_process_stat(&text))
        .map_or(0, |(jiffies, _)| jiffies);
    Some(CpuSample {
        at: Instant::now(),
        total,
        idle,
        process,
    })
}

fn usage(from: CpuSample, to: CpuSample) -> Option<(f64, f64)> {
    let total = to.total.checked_sub(from.total).filter(|&t| t > 0)? as f64;
    let busy = total - to.idle.saturating_sub(from.idle) as f64;
    let process = to.process.saturating_sub(from.process) as f64;
    let round = |value: f64| (value.clamp(0.0, 100.0) * 10.0).round() / 10.0;
    Some((round(busy / total * 100.0), round(process / total * 100.0)))
}

/// Host CPU and rpx CPU in percent of the whole machine. Measured between calls; the first call
/// takes a short extra sample so the dashboard never starts with an empty gauge.
fn cpu_usage() -> Option<(f64, f64)> {
    let mut state = CPU.lock().unwrap_or_else(|poison| poison.into_inner());
    let now = sample()?;
    match state.as_mut() {
        Some(cpu) if now.at.duration_since(cpu.previous.at) < Duration::from_millis(900) => {
            cpu.usage
        }
        Some(cpu) => {
            if let Some(value) = usage(cpu.previous, now) {
                cpu.usage = Some(value);
            }
            cpu.previous = now;
            cpu.usage
        }
        None => {
            std::thread::sleep(Duration::from_millis(250));
            let next = sample()?;
            let value = usage(now, next);
            *state = Some(CpuState {
                previous: next,
                usage: value,
            });
            value
        }
    }
}

fn meminfo(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|value| value.split_whitespace().next()?.parse::<u64>().ok())
        .map(|kib| kib * 1024)
}

fn interfaces(text: &str) -> Vec<Value> {
    text.lines()
        .skip(2)
        .filter_map(|line| {
            let (name, values) = line.split_once(':')?;
            let name = name.trim();
            let values: Vec<u64> = values
                .split_whitespace()
                .filter_map(|value| value.parse().ok())
                .collect();
            (name != "lo" && values.len() >= 9)
                .then(|| json!({"name": name, "rx_bytes": values[0], "tx_bytes": values[8]}))
        })
        .collect()
}

fn temperature() -> Option<f64> {
    std::fs::read_dir("/sys/class/thermal")
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("thermal_zone")
        })
        .filter_map(|entry| read(&entry.path().join("temp").to_string_lossy()))
        .filter_map(|text| text.trim().parse::<f64>().ok())
        .map(|milli| milli / 1000.0)
        .filter(|celsius| (-40.0..=150.0).contains(celsius))
        .reduce(f64::max)
}

fn number(path: &str) -> Option<u64> {
    read(path)?.trim().parse().ok()
}

pub(super) fn snapshot() -> Value {
    let cpu = cpu_usage();
    let meminfo_text = read("/proc/meminfo");
    let memory = meminfo_text.as_deref().and_then(|text| {
        let total = meminfo(text, "MemTotal")?;
        let available = meminfo(text, "MemAvailable").or_else(|| meminfo(text, "MemFree"))?;
        Some(json!({"total": total, "available": available, "used": total.saturating_sub(available)}))
    });
    let load = read("/proc/loadavg").and_then(|text| {
        let values: Vec<f64> = text
            .split_whitespace()
            .take(3)
            .filter_map(|value| value.parse().ok())
            .collect();
        (values.len() == 3).then_some(values)
    });
    let process = read("/proc/self/stat").and_then(|text| parse_process_stat(&text));
    let fds = std::fs::read_dir("/proc/self/fd")
        .ok()
        .map(|dir| dir.count());
    let conntrack = number("/proc/sys/net/netfilter/nf_conntrack_count").map(
        |count| json!({"count": count, "max": number("/proc/sys/net/netfilter/nf_conntrack_max")}),
    );
    json!({
        "hostname": read("/proc/sys/kernel/hostname").map(|name| name.trim().to_owned()),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpus": std::thread::available_parallelism().map_or(1, |n| n.get()),
        "cpu_percent": cpu.map(|(host, _)| host),
        "load": load,
        "memory": memory,
        "uptime_seconds": read("/proc/uptime")
            .and_then(|text| text.split_whitespace().next()?.parse::<f64>().ok())
            .map(|seconds| seconds as u64),
        "temperature_c": temperature(),
        "conntrack": conntrack,
        "interfaces": read("/proc/net/dev").map_or_else(Vec::new, |text| interfaces(&text)),
        "process": {
            "rss": super::rss_bytes(),
            "cpu_percent": cpu.map(|(_, process)| process),
            "threads": process.map(|(_, threads)| threads),
            "fds": fds,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_procfs_formats() {
        assert_eq!(
            parse_stat("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n"),
            Some((1000, 850))
        );
        let stat = "42 (rpx (main)) S 1 42 42 0 -1 4194560 10 0 0 0 30 12 0 0 20 0 7 0 100";
        assert_eq!(parse_process_stat(stat), Some((42, 7)));
        let before = CpuSample {
            at: Instant::now(),
            total: 1000,
            idle: 850,
            process: 42,
        };
        let after = CpuSample {
            total: 1200,
            idle: 950,
            process: 52,
            ..before
        };
        assert_eq!(usage(before, after), Some((50.0, 5.0)));
        let mem = "MemTotal:        2048 kB\nMemFree:  100 kB\nMemAvailable:    1024 kB\n";
        assert_eq!(meminfo(mem, "MemTotal"), Some(2048 * 1024));
        assert_eq!(meminfo(mem, "MemAvailable"), Some(1024 * 1024));
        let dev = "Inter-|   Receive\n face |bytes\n    lo: 5 1 0 0 0 0 0 0 5 1 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n";
        assert_eq!(
            interfaces(dev),
            vec![json!({"name": "eth0", "rx_bytes": 1000, "tx_bytes": 2000})]
        );
    }
}
