//! Knowledge base (E7-6): domain → service associations with import/export and retention.
//! Export format is one tab-separated record per line: `domain<TAB>service<TAB>confidence<TAB>last_seen`.
//! Import is strict: any malformed line rejects the whole file and nothing is changed.

use std::collections::HashMap;
use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    pub max_age_secs: u64,
    pub max_entries: usize,
}

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_age_secs: 90 * 86400,
            max_entries: 10_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub service: String,
    pub confidence: f32,
    /// Unix seconds.
    pub last_seen: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Line(usize, &'static str),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ImportError::Line(n, why) = self;
        write!(f, "line {n}: {why}")
    }
}

pub struct KnowledgeBase {
    retention: Retention,
    entries: HashMap<String, Entry>,
}

fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

impl KnowledgeBase {
    pub fn new(retention: Retention) -> Self {
        Self {
            retention,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, domain: &str) -> Option<&Entry> {
        self.entries.get(&domain.to_ascii_lowercase())
    }

    /// Longest-suffix lookup: `www.a.example` matches an entry for `a.example`.
    pub fn lookup(&self, domain: &str) -> Option<(&str, &Entry)> {
        self.lookup_matching(domain, |_| true)
    }

    /// Longest-suffix lookup among entries still within retention at `now` (Unix seconds).
    pub fn lookup_at(&self, domain: &str, now: u64) -> Option<(&str, &Entry)> {
        self.lookup_matching(domain, |e| self.is_current(e, now))
    }

    pub fn current_domains(&self, now: u64) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .filter(move |(_, entry)| self.is_current(entry, now) && entry.confidence > 0.0)
            .map(|(domain, _)| domain.as_str())
    }

    fn is_current(&self, entry: &Entry, now: u64) -> bool {
        now.saturating_sub(entry.last_seen) <= self.retention.max_age_secs
    }

    fn lookup_matching(
        &self,
        domain: &str,
        matches: impl Fn(&Entry) -> bool,
    ) -> Option<(&str, &Entry)> {
        let domain = domain.to_ascii_lowercase();
        let mut name = domain.as_str();
        loop {
            if let Some((key, e)) = self.entries.get_key_value(name).filter(|(_, e)| matches(e)) {
                return Some((key.as_str(), e));
            }
            name = name.split_once('.')?.1;
        }
    }

    /// Inserts or refreshes an entry; the higher confidence wins, `last_seen` never goes backwards.
    pub fn upsert(&mut self, domain: &str, service: &str, confidence: f32, now: u64) -> bool {
        if !valid_name(domain, 253)
            || !valid_name(service, 64)
            || !(0.0..=1.0).contains(&confidence)
        {
            return false;
        }
        let key = domain.to_ascii_lowercase();
        match self.entries.get_mut(&key) {
            Some(e) => {
                if confidence >= e.confidence {
                    e.service = service.to_owned();
                    e.confidence = confidence;
                }
                e.last_seen = e.last_seen.max(now);
            }
            None => {
                self.entries.insert(
                    key,
                    Entry {
                        service: service.to_owned(),
                        confidence,
                        last_seen: now,
                    },
                );
            }
        }
        self.prune(now);
        true
    }

    /// Drops entries older than the retention age, then the least recently seen above the size cap.
    pub fn prune(&mut self, now: u64) {
        let max_age = self.retention.max_age_secs;
        self.entries
            .retain(|_, e| now.saturating_sub(e.last_seen) <= max_age);
        let excess = self
            .entries
            .len()
            .saturating_sub(self.retention.max_entries);
        if excess > 0 {
            let mut order: Vec<_> = self
                .entries
                .iter()
                .map(|(k, e)| (e.last_seen, k.clone()))
                .collect();
            order.sort();
            for (_, key) in order.into_iter().take(excess) {
                self.entries.remove(&key);
            }
        }
    }

    pub fn export(&self) -> String {
        let mut keys: Vec<_> = self.entries.keys().collect();
        keys.sort();
        let mut out = String::new();
        for key in keys {
            let e = &self.entries[key];
            let _ = writeln!(
                out,
                "{key}\t{}\t{}\t{}",
                e.service, e.confidence, e.last_seen
            );
        }
        out
    }

    /// Merges an export into the base. Returns the number of records applied.
    pub fn import(&mut self, text: &str, now: u64) -> Result<usize, ImportError> {
        let mut parsed = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let mut f = line.split('\t');
            let (Some(domain), Some(service), Some(conf), Some(seen), None) =
                (f.next(), f.next(), f.next(), f.next(), f.next())
            else {
                return Err(ImportError::Line(n, "expected 4 tab-separated fields"));
            };
            if !valid_name(domain, 253) || !valid_name(service, 64) {
                return Err(ImportError::Line(n, "invalid domain or service"));
            }
            let conf: f32 = conf
                .parse()
                .map_err(|_| ImportError::Line(n, "invalid confidence"))?;
            if !(0.0..=1.0).contains(&conf) {
                return Err(ImportError::Line(n, "confidence out of range"));
            }
            let seen: u64 = seen
                .parse()
                .map_err(|_| ImportError::Line(n, "invalid last_seen"))?;
            parsed.push((domain, service, conf, seen.min(now)));
        }
        let count = parsed.len();
        for (d, s, c, seen) in parsed {
            self.upsert(d, s, c, seen);
        }
        self.prune(now);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_import_roundtrip() {
        let mut a = KnowledgeBase::new(Retention::default());
        assert!(a.upsert("Video.Example", "video", 0.8, 1000));
        assert!(a.upsert("cdn.example", "cdn", 0.5, 2000));
        let text = a.export();
        let mut b = KnowledgeBase::new(Retention::default());
        assert_eq!(b.import(&text, 3000), Ok(2));
        assert_eq!(b.export(), text);
        assert_eq!(b.lookup("www.video.example").unwrap().0, "video.example");
    }

    #[test]
    fn bad_import_changes_nothing() {
        let mut kb = KnowledgeBase::new(Retention::default());
        let err = kb
            .import("a.example\tsvc\t0.5\t10\nbroken line\n", 100)
            .unwrap_err();
        assert_eq!(err, ImportError::Line(2, "expected 4 tab-separated fields"));
        assert!(kb.is_empty());
        assert!(kb.import("a.example\tsvc\t1.5\t10\n", 100).is_err());
    }

    #[test]
    fn retention_by_age_and_size() {
        let mut kb = KnowledgeBase::new(Retention {
            max_age_secs: 100,
            max_entries: 2,
        });
        kb.upsert("old.example", "s", 0.5, 0);
        kb.upsert("a.example", "s", 0.5, 150);
        assert!(kb.get("old.example").is_none());
        kb.upsert("b.example", "s", 0.5, 160);
        kb.upsert("c.example", "s", 0.5, 170);
        assert_eq!(kb.len(), 2);
        assert!(kb.get("a.example").is_none());
    }

    #[test]
    fn higher_confidence_wins() {
        let mut kb = KnowledgeBase::new(Retention::default());
        kb.upsert("a.example", "x", 0.9, 10);
        kb.upsert("a.example", "y", 0.3, 20);
        let e = kb.get("a.example").unwrap();
        assert_eq!((e.service.as_str(), e.last_seen), ("x", 20));
    }
}
