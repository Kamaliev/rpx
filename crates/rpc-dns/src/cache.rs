use crate::wire::{self, Question};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const ENTRIES: usize = 1024;
const MAX_CACHED_BYTES: usize = 4096;

pub(crate) struct Cache {
    entries: HashMap<Vec<u8>, Entry>,
}

struct Entry {
    response: Vec<u8>,
    ttls: Vec<(usize, u32)>,
    stored: Instant,
    expires: Instant,
    touched: Instant,
}

impl Cache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn get(&mut self, req: &[u8], q: &Question, now: Instant) -> Option<Vec<u8>> {
        let mut key = key(req, q, false)?;
        if let Some(reply) = self.lookup(&key, req, q, now) {
            return Some(reply);
        }
        key[q.end - 6..q.end - 4].fill(0);
        self.lookup(&key, req, q, now)
    }

    fn lookup(&mut self, key: &[u8], req: &[u8], q: &Question, now: Instant) -> Option<Vec<u8>> {
        let entry = self.entries.get_mut(key)?;
        if now >= entry.expires {
            self.entries.remove(key);
            return None;
        }
        let age = now.saturating_duration_since(entry.stored).as_secs() as u32;
        entry.touched = now;
        let mut reply = entry.response.clone();
        reply[..2].copy_from_slice(&req[..2]);
        reply[12..q.end].copy_from_slice(&req[12..q.end]);
        for &(offset, ttl) in &entry.ttls {
            reply[offset..offset + 4].copy_from_slice(&ttl.saturating_sub(age).to_be_bytes());
        }
        Some(reply)
    }

    /// Clamps the forwarded response too, including when a zero TTL prevents storage.
    pub fn insert(&mut self, req: &[u8], q: &Question, reply: &mut [u8], now: Instant) {
        let Some((lifetime, ttls)) = wire::cache_ttls(reply, q) else {
            return;
        };
        for &(offset, ttl) in &ttls {
            reply[offset..offset + 4].copy_from_slice(&ttl.to_be_bytes());
        }
        if lifetime == 0 || reply.len() > MAX_CACHED_BYTES {
            return;
        }
        // NXDOMAIN with an alias answer concerns the alias target, so keep that packet type-specific.
        let name_wide = reply[3] & 15 == 3 && reply[6..8] == [0, 0];
        let Some(mut key) = key(req, q, name_wide) else {
            return;
        };
        let type_offset = q.end - 6;
        if name_wide {
            // A name-wide denial supersedes older answers for other types in this query variant.
            self.entries.retain(|candidate, _| {
                candidate.get(..type_offset) != Some(&key[..type_offset])
                    || candidate.get(type_offset + 2..) != Some(&key[type_offset + 2..])
            });
        } else {
            let qtype = [key[type_offset], key[type_offset + 1]];
            key[type_offset..type_offset + 2].fill(0);
            self.entries.remove(&key);
            key[type_offset..type_offset + 2].copy_from_slice(&qtype);
        }
        if self.entries.len() >= ENTRIES && !self.entries.contains_key(&key) {
            self.entries.retain(|_, entry| entry.expires > now);
            if self.entries.len() >= ENTRIES
                && let Some(key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.touched)
                    .map(|(key, _)| key.clone())
            {
                self.entries.remove(&key);
            }
        }
        self.entries.insert(
            key,
            Entry {
                response: reply.to_vec(),
                ttls,
                stored: now,
                expires: now + Duration::from_secs(u64::from(lifetime)),
                touched: now,
            },
        );
    }
}

fn key(req: &[u8], q: &Question, name_wide: bool) -> Option<Vec<u8>> {
    if req.len() > MAX_CACHED_BYTES {
        return None;
    }
    let mut key = req[2..].to_vec();
    // Only the name is case-insensitive. Flags, EDNS options and record type remain in the key.
    key[10..q.end - 6].make_ascii_lowercase();
    if name_wide {
        // Type 0 is rejected in a client question, leaving it available for this entry.
        key[q.end - 6..q.end - 4].fill(0);
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn insert(cache: &mut Cache, name: &str, ttl: u32, at: Instant) -> (Vec<u8>, Question) {
        let req = wire::build_query(1, name, 1);
        let question = wire::parse_query(&req).unwrap();
        let mut reply = wire::synthetic_reply(&req, &question, Some(Ipv4Addr::LOCALHOST), ttl);
        cache.insert(&req, &question, &mut reply, at);
        (req, question)
    }

    #[test]
    fn zero_ttl_skips_cache_and_entries_expire() {
        let mut cache = Cache::new();
        let now = Instant::now();
        let (req, question) = insert(&mut cache, "test", 0, now);
        assert!(cache.get(&req, &question, now).is_none());
        insert(&mut cache, "test", 0x8000_0000, now);
        assert!(cache.get(&req, &question, now).is_none());
        insert(&mut cache, "test", 2, now);
        let reply = cache
            .get(&req, &question, now + Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            &reply[question.end + 6..question.end + 10],
            &1u32.to_be_bytes()
        );
        assert!(
            cache
                .get(&req, &question, now + Duration::from_secs(2))
                .is_none()
        );
    }

    #[test]
    fn capacity_is_bounded_and_least_recently_used_entry_is_evicted() {
        let mut cache = Cache::new();
        let base = Instant::now();
        let (kept, kept_q) = insert(&mut cache, "kept", 60, base);
        let (evicted, evicted_q) =
            insert(&mut cache, "evicted", 60, base + Duration::from_millis(1));
        for i in 2..ENTRIES {
            insert(
                &mut cache,
                &format!("q{i}"),
                60,
                base + Duration::from_millis(i as u64),
            );
        }
        let now = base + Duration::from_secs(2);
        assert!(cache.get(&kept, &kept_q, now).is_some());
        insert(&mut cache, "new", 60, now);
        assert_eq!(cache.entries.len(), ENTRIES);
        assert!(cache.get(&evicted, &evicted_q, now).is_none());
        assert!(cache.get(&kept, &kept_q, now).is_some());
    }

    #[test]
    fn name_wide_denial_replaces_stale_positive_answers() {
        let mut cache = Cache::new();
        let base = Instant::now();
        let (req, question) = insert(&mut cache, "test", 60, base);
        let aaaa = wire::build_query(2, "test", 28);
        let aaaa_question = wire::parse_query(&aaaa).unwrap();
        let mut denied = wire::error_reply(&aaaa, &aaaa_question, 3);
        denied[8..10].copy_from_slice(&[0, 1]);
        denied.extend_from_slice(&[0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 2, 0, 24]);
        denied.extend_from_slice(&[0xc0, 12, 0xc0, 12]);
        denied.extend_from_slice(&[0; 16]);
        denied.extend_from_slice(&2u32.to_be_bytes());
        cache.insert(&aaaa, &aaaa_question, &mut denied, base);
        let hit = cache.get(&req, &question, base).unwrap();
        assert_eq!(hit[3] & 15, 3);
        assert_eq!(&hit[12..question.end], &req[12..question.end]);
        assert!(
            cache
                .get(&req, &question, base + Duration::from_secs(2))
                .is_none()
        );
    }
}
