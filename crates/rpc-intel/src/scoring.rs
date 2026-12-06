//! Lightweight, explainable scoring of learning observations (design §10). No ML: a logistic function over a
//! few features with fixed, documented weights. Rates are normalised by phase duration, so a 60 s active phase
//! is comparable with a 300 s baseline. Every recommendation carries the contribution of each feature.

use crate::{
    kb::KnowledgeBase,
    learning::{Session, State},
};
use std::collections::{HashMap, HashSet};

/// Laplace smoothing added to both phase counts.
const ALPHA: f64 = 1.0;
const BIAS: f64 = -2.0;
/// Weights of the logistic model (v1, hand-tuned).
const W_LIFT: f64 = 0.9;
const W_SIGNIFICANCE: f64 = 0.25;
const W_TEMPORAL: f64 = 0.75;
const W_RECURRENCE: f64 = 1.0;
const W_KB: f64 = 1.5;
const W_REACHABILITY: f64 = 1.5;
const W_CDN: f64 = -3.0;
const LIFT_CAP: f64 = 4.0;
const SIGNIFICANCE_CAP: f64 = 8.0;
const RECURRENCE_MIN_LLR: f64 = 3.84;
pub const THRESHOLD: f64 = 0.7;
/// Fewer active hits than this are noise regardless of score.
const MIN_ACTIVE: u32 = 2;

/// Shared infrastructure that serves many unrelated sites; never recommended as a whole.
const SHARED_CDNS: &[&str] = &[
    "cloudfront.net",
    "akamaiedge.net",
    "akamai.net",
    "akamaihd.net",
    "edgekey.net",
    "fastly.net",
    "fastlylb.net",
    "cloudflare.com",
    "cloudflare.net",
    "azureedge.net",
    "googleusercontent.com",
    "gstatic.com",
    "amazonaws.com",
    "cdn77.org",
];

/// Second-level public suffixes that need three labels for eTLD+1 (small built-in subset, no PSL).
const TWO_LEVEL: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.jp", "co.nz", "com.br", "com.cn", "com.tr",
    "co.in", "co.kr", "com.ua", "com.ru",
];

#[derive(Clone, Debug, PartialEq)]
pub struct Reason {
    pub feature: &'static str,
    pub value: f64,
    pub contribution: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Fqdn,
    Suffix,
}

#[derive(Clone, Debug)]
pub struct Recommendation {
    pub domain: String,
    pub kind: Kind,
    pub score: f64,
    pub reasons: Vec<Reason>,
    /// Shared CDN host: only an explicit user confirmation may add it.
    pub requires_confirmation: bool,
    /// Score is high enough, evidence is sufficient and no confirmation is needed.
    pub recommended: bool,
}

/// Extra evidence available to the scorer.
#[derive(Default)]
pub struct Context {
    /// Known domains of the service (Knowledge Base / GeoSite), lower case.
    pub known: HashSet<String>,
    /// Domains where a direct check failed but the proxy succeeded.
    pub blocked_direct: HashSet<String>,
    pub recurrence: Recurrence,
}

impl Context {
    pub fn from_knowledge_base(session: &Session, kb: &KnowledgeBase, now: u64) -> Self {
        let mut context = Self::default();
        context.include_known(session, |domain| {
            kb.lookup_at(domain, now).is_some_and(|(_, entry)| {
                entry.service == session.service && entry.confidence > 0.0
            })
        });
        context
    }

    pub fn include_known(&mut self, session: &Session, is_known: impl Fn(&str) -> bool) {
        for domain in session.observations.keys() {
            if is_known(domain.as_str()) {
                self.known.insert(domain.clone());
            }
            let site = site_suffix(domain);
            if is_known(site) {
                self.known.insert(site.to_owned());
            }
        }
    }
}

pub fn etld1(domain: &str) -> String {
    site_suffix(domain).to_owned()
}

fn site_suffix(domain: &str) -> &str {
    let mut labels = domain.rsplitn(3, '.');
    let (Some(tld), Some(second)) = (labels.next(), labels.next()) else {
        return domain;
    };
    let start = domain.len() - tld.len() - second.len() - 1;
    let suffix = &domain[start..];
    if TWO_LEVEL.contains(&suffix)
        && let Some(prefix) = labels.next()
    {
        let last = prefix.rsplit('.').next().unwrap();
        return &domain[start - last.len() - 1..];
    }
    suffix
}

pub fn is_shared_cdn(domain: &str) -> bool {
    SHARED_CDNS
        .iter()
        .any(|cdn| domain == *cdn || domain.ends_with(&format!(".{cdn}")))
}

fn sigmoid(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

/// One-sided Poisson log-likelihood ratio of `observed` against `expected` hits (G/2 statistic times two).
fn llr(observed: f64, expected: f64) -> f64 {
    if observed <= expected || observed == 0.0 {
        return 0.0;
    }
    2.0 * (observed * (observed / expected).ln() - (observed - expected))
}

#[derive(Default)]
struct HitCounts {
    baseline: u64,
    active: u64,
    early_active: u64,
}

#[derive(Default)]
pub struct Recurrence {
    sessions: usize,
    fqdn: HashMap<String, usize>,
    suffix: HashMap<String, usize>,
}

impl Recurrence {
    pub(crate) fn from_history<'a>(
        session: &Session,
        history: impl IntoIterator<Item = &'a Session>,
    ) -> Self {
        let mut result = Self::default();
        if session.service.is_empty() || session.observations.is_empty() {
            return result;
        }
        let sites: HashSet<_> = session
            .observations
            .keys()
            .map(|domain| site_suffix(domain))
            .filter(|site| !is_shared_cdn(site))
            .collect();
        let mut site_counts = HashMap::<&str, (u64, u64)>::new();
        for past in history.into_iter().filter(|past| {
            past.id < session.id
                && past.service == session.service
                && matches!(past.state, State::Review | State::Applied)
                && !past.active_for.is_zero()
        }) {
            result.sessions += 1;
            let ratio =
                past.active_for.as_secs_f64().max(1.0) / past.baseline_for.as_secs_f64().max(1.0);
            let significant = |baseline, active| {
                active >= u64::from(MIN_ACTIVE)
                    && llr(active as f64 + ALPHA, (baseline as f64 + ALPHA) * ratio)
                        >= RECURRENCE_MIN_LLR
            };
            for (domain, o) in &past.observations {
                let (baseline, active) = (u64::from(o.baseline), u64::from(o.active));
                if session.observations.contains_key(domain) && significant(baseline, active) {
                    *result.fqdn.entry(domain.clone()).or_default() += 1;
                }
                let site = site_suffix(domain);
                if sites.contains(site) {
                    let counts = site_counts.entry(site).or_default();
                    counts.0 += baseline;
                    counts.1 += active;
                }
            }
            for (site, (baseline, active)) in site_counts.drain() {
                if significant(baseline, active) {
                    *result.suffix.entry(site.to_owned()).or_default() += 1;
                }
            }
        }
        result
    }

    fn fraction(&self, domain: &str, kind: Kind) -> f64 {
        let counts = match kind {
            Kind::Fqdn => &self.fqdn,
            Kind::Suffix => &self.suffix,
        };
        counts.get(domain).copied().unwrap_or(0) as f64 / self.sessions.max(1) as f64
    }
}

fn features(
    domain: &str,
    kind: Kind,
    hits: &HitCounts,
    t_baseline: f64,
    t_active: f64,
    context: &Context,
) -> (f64, Vec<Reason>) {
    let active = hits.active as f64;
    let rate_b = (hits.baseline as f64 + ALPHA) / t_baseline;
    let rate_a = (active + ALPHA) / t_active;
    let lift = (rate_a / rate_b).ln().clamp(0.0, LIFT_CAP.ln());
    let expected = rate_b * t_active;
    let significance = llr(active + ALPHA, expected).min(SIGNIFICANCE_CAP);
    let temporal = hits.early_active as f64 / active.max(1.0);
    let recurrence = context.recurrence.fraction(domain, kind);
    let flag = |set: &HashSet<String>| f64::from(u8::from(set.contains(domain)));
    let cdn = f64::from(u8::from(is_shared_cdn(domain)));
    let reachability = f64::from(u8::from(
        kind == Kind::Fqdn && context.blocked_direct.contains(domain),
    ));
    let inputs = [
        ("lift", rate_a / rate_b, lift, W_LIFT),
        ("significance", significance, significance, W_SIGNIFICANCE),
        ("temporal", temporal, temporal, W_TEMPORAL),
        ("recurrence", recurrence, recurrence, W_RECURRENCE),
        ("kb_prior", flag(&context.known), flag(&context.known), W_KB),
        ("reachability", reachability, reachability, W_REACHABILITY),
        ("cdn_penalty", cdn, cdn, W_CDN),
    ];
    let mut score_input = BIAS;
    let reasons = inputs
        .iter()
        .map(|&(feature, value, used, weight)| {
            score_input += weight * used;
            Reason {
                feature,
                value,
                contribution: weight * used,
            }
        })
        .collect();
    (sigmoid(score_input), reasons)
}

/// Scores every observed domain of a session. Returns recommendations sorted by score, best first.
pub fn recommend(session: &Session, context: &Context) -> Vec<Recommendation> {
    let t_baseline = session.baseline_for.as_secs_f64().max(1.0);
    let t_active = session.active_for.as_secs_f64().max(1.0);
    let mut list = Vec::new();
    let mut by_site: HashMap<String, (HitCounts, usize)> = HashMap::new();
    for (domain, o) in &session.observations {
        let hits = HitCounts {
            baseline: u64::from(o.baseline),
            active: u64::from(o.active),
            early_active: u64::from(o.early_active),
        };
        let (score, reasons) = features(domain, Kind::Fqdn, &hits, t_baseline, t_active, context);
        let cdn = is_shared_cdn(domain);
        list.push(Recommendation {
            domain: domain.clone(),
            kind: Kind::Fqdn,
            score,
            reasons,
            requires_confirmation: cdn,
            recommended: !cdn && score >= THRESHOLD && o.active >= MIN_ACTIVE,
        });
        if !cdn {
            let (site_hits, strong) = by_site.entry(etld1(domain)).or_default();
            site_hits.baseline += hits.baseline;
            site_hits.active += hits.active;
            site_hits.early_active += hits.early_active;
            *strong += usize::from(score >= THRESHOLD);
        }
    }
    // A whole site is suggested only when several of its hosts independently look relevant.
    for (site, (hits, strong)) in by_site {
        if strong < 2 || is_shared_cdn(&site) {
            continue;
        }
        let (score, reasons) = features(&site, Kind::Suffix, &hits, t_baseline, t_active, context);
        list.push(Recommendation {
            domain: site,
            kind: Kind::Suffix,
            score,
            reasons,
            requires_confirmation: false,
            recommended: score >= THRESHOLD && hits.active >= u64::from(MIN_ACTIVE),
        });
    }
    list.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.domain.cmp(&b.domain))
    });
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::learning::{Engine, Limits, Policy};
    use std::time::{Duration, Instant};

    struct Noop;
    impl Policy for Noop {
        fn apply(&self, _: &str, _: &str, _: Duration) {}
        fn release(&self, _: &str) {}
    }

    /// Builds a session with the given `(domain, baseline hits, active hits)`.
    fn session(hits: &[(&str, u32, u32)], limits: Limits) -> Session {
        let engine = Engine::new(limits, Box::new(Noop));
        let t0 = Instant::now();
        let id = engine.start("dev", "svc", "p", t0).unwrap();
        for (domain, baseline, _) in hits {
            for _ in 0..*baseline {
                engine.observe("dev", domain, t0);
            }
        }
        engine.arm(id, t0 + limits.baseline).unwrap();
        engine.activate(id, t0 + limits.baseline).unwrap();
        for (domain, _, active) in hits {
            for _ in 0..*active {
                engine.observe("dev", domain, t0 + limits.baseline);
            }
        }
        engine.get(id, t0 + limits.baseline).unwrap()
    }

    fn find<'a>(list: &'a [Recommendation], domain: &str) -> &'a Recommendation {
        list.iter().find(|r| r.domain == domain).unwrap()
    }

    #[test]
    fn app_specific_host_is_recommended_with_reasons_and_background_is_not() {
        let s = session(
            &[("api.app.test", 0, 20), ("ntp.test", 30, 30)],
            Limits::default(),
        );
        let list = recommend(&s, &Context::default());
        let app = find(&list, "api.app.test");
        assert!(app.recommended, "score {}", app.score);
        assert_eq!(app.reasons.len(), 7);
        assert!(
            app.reasons
                .iter()
                .any(|r| r.feature == "lift" && r.contribution > 0.0)
        );
        assert!(
            !find(&list, "ntp.test").recommended,
            "steady background traffic"
        );
    }

    #[test]
    fn shared_cdn_is_never_recommended_without_confirmation() {
        let s = session(&[("d111.cloudfront.net", 0, 50)], Limits::default());
        let list = recommend(&s, &Context::default());
        let cdn = find(&list, "d111.cloudfront.net");
        assert!(cdn.requires_confirmation && !cdn.recommended);
        assert!(
            cdn.reasons
                .iter()
                .any(|r| r.feature == "cdn_penalty" && r.contribution < 0.0)
        );
        assert!(
            list.iter().all(|r| r.domain != "cloudfront.net"),
            "no whole-CDN suffix"
        );
    }

    #[test]
    fn rates_are_normalised_by_phase_duration() {
        let hits = [("x.test", 6, 6)];
        let equal = session(&hits, Limits::default());
        let short_active = session(
            &hits,
            Limits {
                active: Duration::from_secs(60),
                ..Limits::default()
            },
        );
        let a = find(&recommend(&equal, &Context::default()), "x.test").score;
        let b = find(&recommend(&short_active, &Context::default()), "x.test").score;
        assert!(
            b > a,
            "same count in a 5x shorter window is a higher rate ({a} vs {b})"
        );
    }

    #[test]
    fn temporal_uses_the_arming_time_and_weights_suffixes_by_connection_count() {
        let limits = Limits::default();
        let engine = Engine::new(limits, Box::new(Noop));
        let t0 = Instant::now();
        let id = engine.start("dev", "svc", "p", t0).unwrap();
        let armed = t0 + limits.baseline;
        let active = armed + Duration::from_secs(10);
        let cutoff = armed + Duration::from_secs(30);
        engine.observe("dev", "baseline.test", t0);
        engine.arm(id, armed).unwrap();
        engine.observe("dev", "b.site.test", armed);
        engine.activate(id, active).unwrap();
        engine.add_bytes("dev", "b.site.test", 500, active);
        for _ in 0..4 {
            engine.observe("dev", "a.site.test", cutoff - Duration::from_millis(1));
        }
        // The cutoff is earlier than the first 30 seconds of Active because arming came first.
        for _ in 0..8 {
            engine.observe("dev", "b.site.test", cutoff);
        }
        for _ in 0..4 {
            engine.observe("dev", "c.other.test", cutoff);
        }
        engine.finish(id, cutoff).unwrap();

        let session = engine.get(id, cutoff).unwrap();
        let list = recommend(&session, &Context::default());
        let temporal = |domain| {
            find(&list, domain)
                .reasons
                .iter()
                .find(|r| r.feature == "temporal")
                .unwrap()
        };
        assert_eq!(temporal("a.site.test").value, 1.0);
        assert_eq!(temporal("a.site.test").contribution, W_TEMPORAL);
        assert_eq!(temporal("b.site.test").value, 0.0);
        assert_eq!(temporal("baseline.test").value, 0.0);
        assert_eq!(temporal("site.test").value, 4.0 / 12.0);
        assert!(find(&list, "a.site.test").score > find(&list, "c.other.test").score);
    }

    #[test]
    fn recurrence_counts_significant_growth_in_earlier_completed_sessions_of_the_service() {
        let limits = Limits {
            max_session: Duration::from_secs(10_000),
            ..Limits::default()
        };
        let engine = Engine::new(limits, Box::new(Noop));
        let start = Instant::now();
        let review = |index: u64, service, hits: &[(&str, u32, u32)]| {
            let t0 = start + Duration::from_secs(index * 600);
            let device = format!("device-{index}");
            let id = engine.start(&device, service, "p", t0).unwrap();
            for (domain, baseline, _) in hits {
                for _ in 0..*baseline {
                    engine.observe(&device, domain, t0);
                }
            }
            let active = t0 + Duration::from_secs(400);
            engine.arm(id, active).unwrap();
            engine.activate(id, active).unwrap();
            for (domain, _, count) in hits {
                for _ in 0..*count {
                    engine.observe(&device, domain, active);
                }
            }
            let finished = active + Duration::from_secs(100);
            engine.finish(id, finished).unwrap();
            (id, finished)
        };
        let (applied, now) = review(0, "video", &[("api.site.test", 0, 8)]);
        engine.apply(applied, now).unwrap();
        review(1, "video", &[("api.site.test", 40, 10)]);
        review(2, "video", &[("old.site.test", 6, 4)]);
        review(3, "music", &[("api.site.test", 0, 8)]);
        let (discarded, now) = review(4, "video", &[("api.site.test", 0, 8)]);
        engine.discard(discarded, now).unwrap();
        let (current, _) = review(
            5,
            "video",
            &[("api.site.test", 0, 8), ("cdn.site.test", 0, 8)],
        );
        let (_, now) = review(6, "video", &[("api.site.test", 0, 8)]);

        let (session, recurrence) = engine.recommendation_snapshot(current, now).unwrap();
        let list = recommend(
            &session,
            &Context {
                recurrence,
                ..Context::default()
            },
        );
        let reason = |domain| {
            find(&list, domain)
                .reasons
                .iter()
                .find(|r| r.feature == "recurrence")
                .unwrap()
        };
        assert_eq!(reason("api.site.test").value, 1.0 / 3.0);
        assert_eq!(reason("api.site.test").contribution, 1.0 / 3.0);
        assert_eq!(reason("cdn.site.test").value, 0.0);
        assert_eq!(reason("site.test").value, 2.0 / 3.0);
    }

    #[test]
    fn single_hit_is_not_enough_and_knowledge_raises_score() {
        let s = session(&[("one.test", 0, 1), ("kb.test", 0, 1)], Limits::default());
        let mut context = Context::default();
        context.known.insert("kb.test".into());
        let list = recommend(&s, &context);
        assert!(!find(&list, "one.test").recommended);
        assert!(find(&list, "kb.test").score > find(&list, "one.test").score);
    }

    #[test]
    fn site_suffix_needs_several_strong_hosts() {
        let s = session(
            &[
                ("a.site.co.uk", 0, 20),
                ("b.site.co.uk", 0, 20),
                ("lone.other.test", 0, 20),
            ],
            Limits::default(),
        );
        let list = recommend(&s, &Context::default());
        assert!(
            list.iter()
                .any(|r| r.domain == "site.co.uk" && r.kind == Kind::Suffix)
        );
        assert!(list.iter().all(|r| r.domain != "other.test"));
        assert_eq!(etld1("x.y.example.com"), "example.com");
    }
}
