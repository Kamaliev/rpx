//! Domain discovery (design §11): candidates from passive learning, local rules/providers and an external
//! active agent. The router never fetches or resolves anything for discovery; the agent only *reports*
//! domains. Reported names are validated hard so internal or malformed hosts cannot enter the result.

use crate::learning::Session;
use crate::scoring::etld1;
use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

pub const MAX_DISCOVERIES: usize = 8;
pub const MAX_DOMAINS: usize = 5000;
pub const MAX_BATCH: usize = 2000;
pub const MAX_RELATED: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Passive,
    Provider,
    Agent,
}

impl Source {
    pub fn as_str(self) -> &'static str {
        match self {
            Source::Passive => "passive",
            Source::Provider => "provider",
            Source::Agent => "agent",
        }
    }

    /// Prior that a domain seen via this source belongs to the service.
    fn confidence(self) -> f64 {
        match self {
            Source::Passive => 0.6,
            Source::Provider => 0.8,
            Source::Agent => 0.7,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Candidate {
    pub domain: String,
    pub sources: BTreeSet<Source>,
}

impl Candidate {
    /// Independent evidence combines as 1 - Π(1 - cᵢ): more distinct sources, higher confidence.
    pub fn confidence(&self) -> f64 {
        1.0 - self
            .sources
            .iter()
            .map(|s| 1.0 - s.confidence())
            .product::<f64>()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    NotFound,
    TooMany,
    Invalid(&'static str),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Error::NotFound => "discovery not found",
            Error::TooMany => "too many discoveries",
            Error::Invalid(message) => message,
        })
    }
}

/// Accepts a plain public-looking host name only; never an IP, URL, port or internal suffix.
pub fn normalize_domain(input: &str) -> Option<String> {
    let name = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.len() > 253 || name.is_empty() {
        return None;
    }
    let labels: Vec<&str> = name.split('.').collect();
    let valid_label = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    let tld = labels.last()?;
    const INTERNAL: &[&str] = &[
        "localhost",
        "local",
        "internal",
        "lan",
        "home",
        "localdomain",
        "intranet",
        "corp",
        "arpa",
        "invalid",
        "test",
        "example",
    ];
    let ok = labels.len() >= 2
        && labels.iter().all(valid_label)
        && !tld.bytes().all(|b| b.is_ascii_digit() || b == b'_')
        && !INTERNAL.contains(tld);
    ok.then_some(name)
}

fn related_to(domain: &str, related: &[String]) -> bool {
    related.is_empty()
        || related
            .iter()
            .any(|site| domain == site || domain.ends_with(&format!(".{site}")))
}

pub struct Discovery {
    pub id: u64,
    pub name: String,
    pub related: Vec<String>,
    /// Secret for the external agent; it can only submit observations to this discovery.
    pub agent_token: String,
    candidates: HashMap<String, BTreeSet<Source>>,
    pub dropped: u64,
}

impl Discovery {
    pub fn candidates(&self) -> Vec<Candidate> {
        let mut list: Vec<_> = self
            .candidates
            .iter()
            .map(|(domain, sources)| Candidate {
                domain: domain.clone(),
                sources: sources.clone(),
            })
            .collect();
        list.sort_by(|a, b| {
            b.confidence()
                .total_cmp(&a.confidence())
                .then_with(|| a.domain.cmp(&b.domain))
        });
        list
    }
}

#[derive(Default)]
struct Inner {
    next: u64,
    items: HashMap<u64, Discovery>,
}

#[derive(Default)]
pub struct Registry {
    inner: Mutex<Inner>,
}

/// Result of adding a batch: `accepted` valid names (new or merged), `rejected` invalid or filtered ones.
#[derive(Debug, PartialEq, Eq)]
pub struct Added {
    pub accepted: usize,
    pub rejected: usize,
}

impl Registry {
    pub fn create(&self, name: &str, related: &[String], token: String) -> Result<u64, Error> {
        if name.len() > 64 || related.len() > MAX_RELATED {
            return Err(Error::Invalid("name or related list is too long"));
        }
        let related: Result<Vec<_>, _> = related
            .iter()
            .map(|site| normalize_domain(site).ok_or(Error::Invalid("invalid related domain")))
            .collect();
        let related = related?;
        let mut inner = self.inner.lock().unwrap();
        if inner.items.len() >= MAX_DISCOVERIES {
            return Err(Error::TooMany);
        }
        inner.next += 1;
        let id = inner.next;
        inner.items.insert(
            id,
            Discovery {
                id,
                name: name.to_owned(),
                related,
                agent_token: token,
                candidates: HashMap::new(),
                dropped: 0,
            },
        );
        Ok(id)
    }

    pub fn remove(&self, id: u64) -> bool {
        self.inner.lock().unwrap().items.remove(&id).is_some()
    }

    pub fn with<T>(&self, id: u64, read: impl FnOnce(&Discovery) -> T) -> Option<T> {
        self.inner.lock().unwrap().items.get(&id).map(read)
    }

    pub fn list<T>(&self, read: impl Fn(&Discovery) -> T) -> Vec<T> {
        let inner = self.inner.lock().unwrap();
        let mut ids: Vec<_> = inner.items.keys().copied().collect();
        ids.sort_unstable();
        ids.iter().map(|id| read(&inner.items[id])).collect()
    }

    /// Finds the discovery whose agent token equals `token` (constant-time comparison per candidate).
    pub fn id_for_agent_token(&self, token: &str) -> Option<u64> {
        let inner = self.inner.lock().unwrap();
        inner
            .items
            .values()
            .find(|d| constant_time_eq(d.agent_token.as_bytes(), token.as_bytes()))
            .map(|d| d.id)
    }

    /// Adds domains from `source`. Passive and provider results are limited to the related sites; the
    /// agent reports everything a page loaded, so its batch is kept as is (after validation).
    pub fn add<I, S>(&self, id: u64, source: Source, domains: I) -> Result<Added, Error>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut inner = self.inner.lock().unwrap();
        let item = inner.items.get_mut(&id).ok_or(Error::NotFound)?;
        let mut added = Added {
            accepted: 0,
            rejected: 0,
        };
        for (index, domain) in domains.into_iter().enumerate() {
            if index >= MAX_BATCH {
                added.rejected += 1;
                continue;
            }
            let Some(domain) = normalize_domain(domain.as_ref()) else {
                added.rejected += 1;
                continue;
            };
            if source != Source::Agent && !related_to(&domain, &item.related) {
                added.rejected += 1;
                continue;
            }
            if !item.candidates.contains_key(&domain) && item.candidates.len() >= MAX_DOMAINS {
                item.dropped += 1;
                added.rejected += 1;
                continue;
            }
            item.candidates.entry(domain).or_default().insert(source);
            added.accepted += 1;
        }
        Ok(added)
    }

    /// Passive discovery: the same observations a learning session collected, filtered by related sites.
    pub fn add_passive(&self, id: u64, session: &Session) -> Result<Added, Error> {
        self.add(id, Source::Passive, session.observations.keys())
    }

    /// Sites worth querying in local rules (eTLD+1 of related domains).
    pub fn sites(&self, id: u64) -> Option<Vec<String>> {
        self.with(id, |d| {
            let mut sites: Vec<_> = d.related.iter().map(|r| etld1(r)).collect();
            sites.sort();
            sites.dedup();
            sites
        })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> (Registry, u64) {
        let registry = Registry::default();
        let id = registry
            .create("svc", &["video.io".to_string()], "tok".into())
            .unwrap();
        (registry, id)
    }

    #[test]
    fn domain_validation_rejects_ips_urls_ports_and_internal_names() {
        assert_eq!(
            normalize_domain(" CDN.Video.IO. ").as_deref(),
            Some("cdn.video.io")
        );
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "[::1]",
            "http://a.com",
            "a.com:80",
            "a.com/path",
            "localhost",
            "router.lan",
            "printer.local",
            "metadata.internal",
            "x.1",
            "-a.com",
            "a..com",
            "single",
            "sp ace.com",
            "",
        ] {
            assert_eq!(normalize_domain(bad), None, "{bad}");
        }
        assert_eq!(normalize_domain(&format!("{}.com", "a".repeat(64))), None);
    }

    #[test]
    fn sources_are_deduplicated_and_raise_confidence() {
        let (registry, id) = registry();
        let first = registry
            .add(id, Source::Provider, ["a.video.io", "b.video.io"])
            .unwrap();
        assert_eq!(
            first,
            Added {
                accepted: 2,
                rejected: 0
            }
        );
        registry
            .add(id, Source::Agent, ["A.video.io", "tracker.other.com"])
            .unwrap();
        let list = registry.with(id, Discovery::candidates).unwrap();
        assert_eq!(list.len(), 3, "a.video.io is merged, not duplicated");
        let a = list.iter().find(|c| c.domain == "a.video.io").unwrap();
        let b = list.iter().find(|c| c.domain == "b.video.io").unwrap();
        assert_eq!(a.sources.len(), 2);
        assert!(a.confidence() > b.confidence());
        assert!((a.confidence() - (1.0 - 0.2 * 0.3)).abs() < 1e-9);
        assert_eq!(list[0].domain, "a.video.io", "sorted by confidence");
    }

    #[test]
    fn passive_and_provider_are_limited_to_related_sites_but_agent_is_not() {
        let (registry, id) = registry();
        let result = registry
            .add(
                id,
                Source::Passive,
                ["x.video.io", "video.io", "unrelated.com", "evilvideo.io"],
            )
            .unwrap();
        assert_eq!(
            result,
            Added {
                accepted: 2,
                rejected: 2
            }
        );
        let agent = registry.add(id, Source::Agent, ["unrelated.com"]).unwrap();
        assert_eq!(agent.accepted, 1);
    }

    #[test]
    fn batches_and_totals_are_bounded() {
        let (registry, id) = registry();
        let many: Vec<String> = (0..MAX_BATCH + 5)
            .map(|i| format!("h{i}.video.io"))
            .collect();
        let added = registry.add(id, Source::Agent, &many).unwrap();
        assert_eq!((added.accepted, added.rejected), (MAX_BATCH, 5));
        assert_eq!(
            registry.add(99, Source::Agent, ["a.com"]),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn agent_token_identifies_only_its_own_discovery() {
        let (registry, id) = registry();
        let other = registry.create("o", &[], "tok2".into()).unwrap();
        assert_eq!(registry.id_for_agent_token("tok"), Some(id));
        assert_eq!(registry.id_for_agent_token("tok2"), Some(other));
        assert_eq!(registry.id_for_agent_token("to"), None);
        assert!(registry.remove(id));
        assert_eq!(registry.id_for_agent_token("tok"), None);
    }

    #[test]
    fn number_of_discoveries_and_related_list_are_limited() {
        let registry = Registry::default();
        for _ in 0..MAX_DISCOVERIES {
            registry.create("", &[], "t".into()).unwrap();
        }
        assert_eq!(registry.create("", &[], "t".into()), Err(Error::TooMany));
        assert!(matches!(
            Registry::default().create("", &["bad host".into()], "t".into()),
            Err(Error::Invalid(_))
        ));
    }
}
