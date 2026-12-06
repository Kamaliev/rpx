//! Fake-IP store: domain <-> address in a fixed range, one copy of each name,
//! clock eviction (an entry touched since the hand last passed survives one more round).

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NIL: u32 = u32::MAX;
/// 198.18.0.0/16 (RFC 2544 benchmarking range).
pub const DEFAULT_BASE: u32 = 0xC612_0000;
pub const DEFAULT_CAPACITY: u32 = 65_534;
const CLIENT_LIMIT: usize = 1024;
const ALLOCATIONS_PER_MINUTE: usize = 60;
const QUOTA_WINDOW: Duration = Duration::from_secs(60);

pub type SharedFakeIp = Arc<Mutex<FakeIp>>;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FakeIpStats {
    pub active_sessions: u64,
    pub exhausted: u64,
    pub quota_rejected: u64,
}

enum EvictionBlock {
    AllPinned,
    Until(Instant),
}

struct Slot {
    name: Box<str>,
    hash: u64,
    /// Next slot with the same hash.
    next: u32,
    used: bool,
    active: u32,
    protect_until: Instant,
}

/// The index key is already a hash, so hash it as identity.
#[derive(Default)]
struct IdentityHasher(u64);
impl Hasher for IdentityHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, _: &[u8]) {
        unreachable!("only u64 keys")
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

pub struct FakeIp {
    base: u32,
    cap: u32,
    slots: Vec<Slot>,
    index: HashMap<u64, u32, BuildHasherDefault<IdentityHasher>>,
    hand: u32,
    blocked: Option<EvictionBlock>,
    clients: HashMap<IpAddr, VecDeque<Instant>>,
    swept: Instant,
    stats: FakeIpStats,
    dirty: bool,
}

/// Keeps the mapping stable until its connection or UDP association ends.
pub struct FakeLease {
    store: SharedFakeIp,
    slot: u32,
}

impl Drop for FakeLease {
    fn drop(&mut self) {
        let mut store = self.store.lock().unwrap();
        let s = &mut store.slots[self.slot as usize];
        s.active -= 1;
        if s.active == 0 {
            store.blocked = None;
        }
        store.stats.active_sessions -= 1;
    }
}

fn hash_name(name: &str) -> u64 {
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    h.finish()
}

impl Default for FakeIp {
    fn default() -> Self {
        Self::new(DEFAULT_BASE, DEFAULT_CAPACITY)
    }
}

impl FakeIp {
    pub fn new(base: u32, cap: u32) -> Self {
        assert!(cap > 0 && cap < NIL && base.checked_add(cap).is_some());
        Self {
            base,
            cap,
            slots: Vec::new(),
            index: HashMap::default(),
            hand: 0,
            blocked: None,
            clients: HashMap::new(),
            swept: Instant::now(),
            stats: FakeIpStats::default(),
            dirty: false,
        }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    fn ip(&self, i: u32) -> Ipv4Addr {
        Ipv4Addr::from(self.base + 1 + i)
    }

    fn find(&self, hash: u64, name: &str) -> Option<u32> {
        let mut i = *self.index.get(&hash)?;
        while i != NIL {
            let s = &self.slots[i as usize];
            if &*s.name == name {
                return Some(i);
            }
            i = s.next;
        }
        None
    }

    fn unlink(&mut self, i: u32) {
        let (hash, next) = {
            let s = &self.slots[i as usize];
            (s.hash, s.next)
        };
        let head = self.index[&hash];
        if head == i {
            if next == NIL {
                self.index.remove(&hash);
            } else {
                self.index.insert(hash, next);
            }
            return;
        }
        let mut cur = head;
        while self.slots[cur as usize].next != i {
            cur = self.slots[cur as usize].next;
        }
        self.slots[cur as usize].next = next;
    }

    fn link(&mut self, i: u32, hash: u64) {
        let head = self.index.insert(hash, i).unwrap_or(NIL);
        self.slots[i as usize].next = head;
    }

    pub fn stats(&self) -> FakeIpStats {
        self.stats
    }

    /// Allocates an address without a DNS lease or client quota, for benchmark and local use.
    pub fn alloc(&mut self, name: &str) -> Option<Ipv4Addr> {
        self.allocate(name, None, Duration::ZERO, Instant::now())
    }

    /// Publishes an address for DNS TTL plus a grace period of twice that TTL.
    pub fn issue(&mut self, name: &str, client: IpAddr, ttl: u32) -> Option<Ipv4Addr> {
        self.allocate(
            name,
            Some(client),
            Duration::from_secs(u64::from(ttl) * 3),
            Instant::now(),
        )
    }

    fn allocate(
        &mut self,
        name: &str,
        client: Option<IpAddr>,
        retention: Duration,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        let client = client.map(|ip| ip.to_canonical());
        let hash = hash_name(name);
        let protect_until = now + retention;
        if let Some(i) = self.find(hash, name) {
            let slot = &mut self.slots[i as usize];
            slot.used = true;
            slot.protect_until = slot.protect_until.max(protect_until);
            return Some(self.ip(i));
        }
        if let Some(client) = client
            && !self.quota_available(client, now)
        {
            self.stats.quota_rejected += 1;
            return None;
        }
        let new_slot = || Slot {
            name: name.into(),
            hash,
            next: NIL,
            used: true,
            active: 0,
            protect_until,
        };
        let i = if (self.slots.len() as u32) < self.cap {
            self.slots.push(new_slot());
            self.dirty = true;
            self.slots.len() as u32 - 1
        } else {
            let Some(i) = self.eviction_candidate(now) else {
                self.stats.exhausted += 1;
                return None;
            };
            self.unlink(i);
            self.slots[i as usize] = new_slot();
            self.dirty = true;
            i
        };
        if let Some(client) = client {
            self.clients.entry(client).or_default().push_back(now);
        }
        self.link(i, hash);
        Some(self.ip(i))
    }

    fn quota_available(&mut self, client: IpAddr, now: Instant) -> bool {
        let expired = |at| now.saturating_duration_since(at) >= QUOTA_WINDOW;
        if now.saturating_duration_since(self.swept) >= Duration::from_secs(10) {
            self.clients
                .retain(|_, offers| offers.back().is_some_and(|&at| !expired(at)));
            self.swept = now;
        }
        if let Some(offers) = self.clients.get_mut(&client) {
            while offers.front().is_some_and(|&at| expired(at)) {
                offers.pop_front();
            }
            offers.len() < ALLOCATIONS_PER_MINUTE
        } else {
            self.clients.len() < CLIENT_LIMIT
        }
    }

    fn eviction_candidate(&mut self, now: Instant) -> Option<u32> {
        match self.blocked {
            Some(EvictionBlock::AllPinned) => return None,
            Some(EvictionBlock::Until(at)) if at > now => return None,
            _ => self.blocked = None,
        }
        let mut earliest = None;
        for _ in 0..2 {
            let mut cleared = false;
            for _ in 0..self.cap {
                let i = self.hand;
                self.hand = (self.hand + 1) % self.cap;
                let slot = &mut self.slots[i as usize];
                if slot.active != 0 {
                    continue;
                }
                if slot.protect_until > now {
                    earliest = Some(
                        earliest
                            .map_or(slot.protect_until, |at: Instant| at.min(slot.protect_until)),
                    );
                } else if slot.used {
                    slot.used = false;
                    cleared = true;
                } else {
                    return Some(i);
                }
            }
            if !cleared {
                break;
            }
        }
        self.blocked = Some(earliest.map_or(EvictionBlock::AllPinned, EvictionBlock::Until));
        None
    }

    pub fn acquire(store: &SharedFakeIp, ip: Ipv4Addr) -> Option<(String, FakeLease)> {
        let mut map = store.lock().unwrap();
        let slot = u32::from(ip).checked_sub(map.base + 1)?;
        let s = map.slots.get_mut(slot as usize)?;
        s.active = s.active.checked_add(1)?;
        s.used = true;
        let name = s.name.to_string();
        map.stats.active_sessions += 1;
        Some((
            name,
            FakeLease {
                store: store.clone(),
                slot,
            },
        ))
    }

    /// Domain for a previously allocated address. Marks the entry as used.
    pub fn lookup(&mut self, ip: Ipv4Addr) -> Option<&str> {
        let i = u32::from(ip).checked_sub(self.base + 1)?;
        let s = self.slots.get_mut(i as usize)?;
        s.used = true;
        Some(&s.name)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        v > self.base && v <= self.base + self.cap
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_clean(&mut self) {
        self.dirty = false;
    }

    pub fn save_snapshot(&mut self, path: &Path) -> std::io::Result<()> {
        const MAGIC: &[u8; 8] = b"RPCFIP\x00\x01";
        let mut body = Vec::new();
        body.extend_from_slice(MAGIC);
        body.extend_from_slice(&12u32.to_le_bytes());
        body.extend_from_slice(&self.base.to_le_bytes());
        body.extend_from_slice(&self.cap.to_le_bytes());
        body.extend_from_slice(
            &self
                .slots
                .iter()
                .filter(|slot| slot.used)
                .count()
                .try_into()
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );

        for (index, slot) in self.slots.iter().enumerate() {
            if !slot.used {
                continue;
            }
            body.extend_from_slice(&(index as u32).to_le_bytes());
            let domain = slot.name.as_bytes();
            let len: u16 = domain.len().try_into().map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "domain name too long")
            })?;
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(domain);
        }
        let crc = crc32c(&body);
        body.extend_from_slice(&crc.to_le_bytes());

        let tmp = format!("{}.tmp", path.display());
        let tmp = Path::new(&tmp);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::create(tmp)?;
        file.write_all(&body)?;
        file.sync_all()?;
        std::fs::rename(tmp, path)?;
        if let Some(parent) = path.parent()
            && let Ok(dir) = std::fs::File::open(parent)
        {
            let _ = dir.sync_all();
        }
        self.dirty = false;
        Ok(())
    }

    pub fn load_snapshot(path: &Path, base: u32, cap: u32) -> std::io::Result<(Self, usize)> {
        let mut bytes = Vec::new();
        match std::fs::File::open(path) {
            Ok(mut file) => {
                file.read_to_end(&mut bytes)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((FakeIp::new(base, cap), 0));
            }
            Err(e) => return Err(e),
        }
        let expected_len = bytes.len().saturating_sub(4);
        let parsed = (|| {
            if bytes.len() < 24 {
                return Err("snapshot too short".to_string());
            }
            if &bytes[..8] != b"RPCFIP\x00\x01" {
                return Err("bad snapshot magic or unsupported version".to_string());
            }
            let header_len = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
            if header_len != 12 || bytes.len() < 12 + header_len + 4 {
                return Err("bad snapshot header".to_string());
            }
            let snapshot_base = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
            let snapshot_cap = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
            let entries = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
            if snapshot_base != base || snapshot_cap != cap {
                return Err("snapshot pool does not match current configuration".to_string());
            }
            let stored_crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
            if crc32c(&bytes[..bytes.len() - 4]) != stored_crc {
                return Err("snapshot CRC mismatch".to_string());
            }

            let mut store = FakeIp::new(base, cap);
            store.slots = Vec::with_capacity(entries.min(cap as usize));
            let mut pos = 12 + header_len;
            let mut restored = 0usize;
            while pos < expected_len {
                if pos + 6 > expected_len {
                    return Err("truncated snapshot record".to_string());
                }
                let index = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                let len = u16::from_le_bytes(bytes[pos + 4..pos + 6].try_into().unwrap()) as usize;
                pos += 6;
                if pos + len > expected_len || index >= cap as usize {
                    return Err("invalid snapshot record".to_string());
                }
                if index >= store.slots.len() {
                    for _ in store.slots.len()..=index {
                        store.slots.push(Slot {
                            name: String::new().into_boxed_str(),
                            hash: 0,
                            next: NIL,
                            used: false,
                            active: 0,
                            protect_until: Instant::now(),
                        });
                    }
                }
                let name = std::str::from_utf8(&bytes[pos..pos + len])
                    .map_err(|_| "snapshot domain is not UTF-8".to_string())?;
                let hash = hash_name(name);
                store.slots[index] = Slot {
                    name: name.to_string().into_boxed_str(),
                    hash,
                    next: NIL,
                    used: true,
                    active: 0,
                    protect_until: Instant::now(),
                };
                store.link(index as u32, hash);
                pos += len;
                restored += 1;
            }
            if restored != entries {
                return Err("snapshot entry count mismatch".to_string());
            }
            Ok((store, restored))
        })();
        match parsed {
            Ok(value) => Ok(value),
            Err(reason) => {
                let corrupt = format!("{}.corrupt", path.display());
                let _ = std::fs::rename(path, Path::new(&corrupt));
                eprintln!(
                    "warning: invalid Fake-IP snapshot {}: {}; moved to {}",
                    path.display(),
                    reason,
                    corrupt
                );
                Ok((FakeIp::new(base, cap), 0))
            }
        }
    }
}

fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_63b7 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_address_cannot_be_reused_until_last_session_ends() {
        let now = Instant::now();
        let store = Arc::new(Mutex::new(FakeIp::new(DEFAULT_BASE, 1)));
        let ip = store.lock().unwrap().alloc("original").unwrap();
        let (name, first) = FakeIp::acquire(&store, ip).unwrap();
        let (_, second) = FakeIp::acquire(&store, ip).unwrap();
        assert_eq!(name, "original");
        let later = now + Duration::from_secs(60);
        assert!(
            store
                .lock()
                .unwrap()
                .allocate("new", None, Duration::ZERO, later)
                .is_none()
        );
        drop(first);
        assert!(
            store
                .lock()
                .unwrap()
                .allocate("new", None, Duration::ZERO, later)
                .is_none()
        );
        drop(second);
        assert_eq!(
            store
                .lock()
                .unwrap()
                .allocate("new", None, Duration::ZERO, later),
            Some(ip)
        );
    }

    #[test]
    fn renewed_dns_answer_extends_protection_through_grace() {
        let mut f = FakeIp::new(DEFAULT_BASE, 1);
        let now = Instant::now();
        let retention = Duration::from_secs(3);
        let ip = f.allocate("original", None, retention, now).unwrap();
        assert!(f.allocate("new", None, retention, now).is_none());
        assert_eq!(
            f.allocate("original", None, retention, now + Duration::from_secs(2)),
            Some(ip)
        );
        assert!(
            f.allocate("new", None, retention, now + Duration::from_secs(3))
                .is_none()
        );
        assert_eq!(
            f.allocate("new", None, retention, now + Duration::from_secs(5)),
            Some(ip)
        );
        assert_eq!(f.stats().exhausted, 2);
    }

    #[test]
    fn allocation_quota_counts_only_new_names_in_the_last_minute() {
        let mut f = FakeIp::default();
        let now = Instant::now();
        let client = "192.0.2.2".parse().unwrap();
        let mapped = "::ffff:192.0.2.2".parse().unwrap();
        let peer = "192.0.2.3".parse().unwrap();
        let mut issue = |name: &str, client, elapsed| {
            f.allocate(name, Some(client), Duration::from_secs(3), now + elapsed)
        };
        let first = issue("q0", client, Duration::ZERO).unwrap();
        for i in 1..ALLOCATIONS_PER_MINUTE {
            assert!(issue(&format!("q{i}"), client, Duration::from_secs(30)).is_some());
        }
        assert!(issue("extra", mapped, Duration::from_secs(59)).is_none());
        assert_eq!(issue("q0", mapped, Duration::from_secs(59)), Some(first));
        assert!(issue("other", peer, Duration::from_secs(59)).is_some());
        assert!(issue("extra", client, Duration::from_secs(60)).is_some());
        assert!(issue("excess", client, Duration::from_secs(61)).is_none());
        assert_eq!(f.stats().quota_rejected, 2);
    }

    #[test]
    fn snapshot_round_trip_and_corrupt_snapshot_recovery() {
        let dir = std::env::temp_dir().join(format!("rpx-fakeip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.snap");

        let mut f = FakeIp::new(DEFAULT_BASE, 100);
        let a = f.alloc("a.example").unwrap();
        let b = f.alloc("b.example").unwrap();
        f.save_snapshot(&path).unwrap();

        let (mut restored, entries) = FakeIp::load_snapshot(&path, DEFAULT_BASE, 100).unwrap();
        assert_eq!(entries, 2);
        assert_eq!(restored.lookup(a), Some("a.example"));
        assert_eq!(restored.lookup(b), Some("b.example"));

        std::fs::write(&path, b"broken snapshot").unwrap();
        let (empty, entries) = FakeIp::load_snapshot(&path, DEFAULT_BASE, 100).unwrap();
        assert_eq!(entries, 0);
        assert_eq!(empty.len(), 0);
        assert!(dir.join("fakeip.snap.corrupt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_crc_rejects_partial_write_and_keeps_previous_snapshot() {
        let dir = std::env::temp_dir().join(format!("rpx-fakeip-crc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("fakeip.snap");
        let tmp = dir.join("fakeip.snap.tmp");

        let mut f = FakeIp::new(DEFAULT_BASE, 10);
        f.alloc("previous.example").unwrap();
        f.save_snapshot(&path).unwrap();
        std::fs::write(&tmp, b"partial temporary file").unwrap();

        let (_restored, entries) = FakeIp::load_snapshot(&tmp, DEFAULT_BASE, 10).unwrap();
        assert_eq!(entries, 0);
        assert!(dir.join("fakeip.snap.tmp.corrupt").exists());
        let (mut previous, entries) = FakeIp::load_snapshot(&path, DEFAULT_BASE, 10).unwrap();
        assert_eq!(entries, 1);
        assert_eq!(
            previous.lookup(Ipv4Addr::from(DEFAULT_BASE + 1)),
            Some("previous.example")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stable_allocation_and_reverse_lookup() {
        let mut f = FakeIp::default();
        let a = f.alloc("a.example.org").unwrap();
        let b = f.alloc("b.example.org").unwrap();
        assert_ne!(a, b);
        assert_eq!(f.alloc("a.example.org").unwrap(), a);
        assert_eq!(f.lookup(a), Some("a.example.org"));
        assert_eq!(f.lookup(b), Some("b.example.org"));
        assert_eq!(f.lookup(Ipv4Addr::new(198, 18, 5, 5)), None);
        assert_eq!(f.len(), 2);
        assert!(f.contains(a) && !f.contains(Ipv4Addr::new(8, 8, 8, 8)));
    }

    #[test]
    fn clock_eviction_keeps_recently_used_and_reuses_addresses() {
        let mut f = FakeIp::new(DEFAULT_BASE, 3);
        let a = f.alloc("a").unwrap();
        f.alloc("b").unwrap();
        f.alloc("c").unwrap();
        // All three are marked used, so the first eviction sweeps and reclaims slot 0 ("a").
        let d = f.alloc("d").unwrap();
        assert_eq!(d, a);
        assert_eq!(f.lookup(d), Some("d"));
        assert_eq!(f.len(), 3);
        // "b" was touched again, so after the hand moves on "c" goes first.
        f.alloc("b").unwrap();
        let e = f.alloc("e").unwrap();
        assert_eq!(f.lookup(e), Some("e"));
        let b2 = f.alloc("b").unwrap();
        assert_eq!(f.lookup(b2), Some("b"));
        // Evicted names are really gone from the index and can be allocated again.
        let a2 = f.alloc("a").unwrap();
        assert_eq!(f.lookup(a2), Some("a"));
    }

    #[test]
    fn hash_collisions_chain_correctly() {
        let mut f = FakeIp::new(DEFAULT_BASE, 1000);
        let ips: Vec<_> = (0..1000)
            .map(|i| f.alloc(&format!("h{i}.test")).unwrap())
            .collect();
        for (i, ip) in ips.iter().enumerate() {
            assert_eq!(f.lookup(*ip), Some(format!("h{i}.test").as_str()));
            assert_eq!(f.alloc(&format!("h{i}.test")).unwrap(), *ip);
        }
        // Churn through a full table many times: index and slots must stay consistent.
        for i in 0..5000 {
            let name = format!("churn{i}.test");
            let ip = f.alloc(&name).unwrap();
            assert_eq!(f.lookup(ip), Some(name.as_str()));
        }
        assert_eq!(f.len(), 1000);
    }
}
