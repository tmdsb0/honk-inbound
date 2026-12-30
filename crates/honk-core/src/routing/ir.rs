use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use super::{
    BinaryLpmTrie,
    domain::{GeositeDomain, GeositeMatcher, GeositeMatcherRef},
};

/// One canonical condition in a compiled routing rule.
#[derive(Debug, Clone)]
pub struct CompiledCondition {
    pub not: bool,
    pub predicate: CompiledPredicate,
}

/// Canonical routing predicates shared by the userspace evaluator and native compiler.
#[derive(Debug, Clone)]
pub enum CompiledPredicate {
    Domain(u32),
    DestinationIp(std::sync::Arc<IpMatcher>),
    SourceIp(std::sync::Arc<IpMatcher>),
    DestinationPort(Vec<PortRange>),
    SourcePort(Vec<PortRange>),
    Protocol(u8),
    IpVersion(u8),
    Dscp(Vec<u8>),
    ProcessName(Vec<String>),
    Mac(Vec<[u8; 6]>),
}

/// Immutable IP matcher retaining the source nets for compiler lowering and a trie for lookup.
#[derive(Debug, Clone)]
pub struct IpMatcher {
    nets: Vec<IpNet>,
    trie: Arc<BinaryLpmTrie>,
}

impl IpMatcher {
    pub(crate) fn new(nets: Vec<IpNet>) -> Self {
        let trie = Arc::new(BinaryLpmTrie::from_nets(&nets));
        Self { nets, trie }
    }

    /// Pairs a network list with a trie built elsewhere (the shared geoip
    /// selector's trie), so equal geoip categories reuse one lookup table
    /// across the traffic and DNS routers.
    pub(crate) fn with_trie(nets: Vec<IpNet>, trie: Arc<BinaryLpmTrie>) -> Self {
        Self { nets, trie }
    }

    pub fn nets(&self) -> &[IpNet] {
        &self.nets
    }

    pub fn matches(&self, ip: &IpAddr) -> bool {
        self.trie.matches(ip)
    }

    pub(crate) fn trie(&self) -> &Arc<BinaryLpmTrie> {
        &self.trie
    }
}

/// One geoip selector: the normalized code that selected it and the lookup
/// trie it resolved to. It keeps no network list, so the DNS router can hold
/// it without pinning the expanded nets; the code lets a later build offer
/// the trie back to [`SharedMatchers`] under the same geoip source key.
#[derive(Debug, Clone)]
pub(crate) struct GeoipMatcherRef {
    pub(crate) code: Arc<str>,
    pub(crate) trie: Arc<BinaryLpmTrie>,
}

/// Hands out one matcher per exact ordered network list. Equal lists build
/// identical tries, so any holder's matcher is interchangeable.
#[derive(Default)]
pub(crate) struct SharedMatchers {
    hasher: std::hash::RandomState,
    /// Buckets by list hash: the interned lists stay in their matchers.
    ip: std::collections::HashMap<u64, Vec<Arc<IpMatcher>>>,
    /// Keyed by the geosite source state and the normalized selector code:
    /// the same code over the same `geosite.dat` bytes always expands to the
    /// same matcher, while a changed asset invalidates every entry through
    /// its source key. Entries may be offered from an earlier build so an
    /// unchanged asset keeps its matchers across rebuilds.
    geosite: std::collections::HashMap<([u8; 32], Arc<str>), Arc<GeositeMatcher>>,
    /// Keyed like `geosite` by the geoip source state and the normalized
    /// selector code: one lookup trie per category, shared by the traffic
    /// and DNS routers and offered across rebuilds. Only the trie is kept so
    /// the DNS router does not pin the network list behind it.
    geoip: std::collections::HashMap<([u8; 32], Arc<str>), Arc<BinaryLpmTrie>>,
}

impl SharedMatchers {
    pub(crate) fn ip(&mut self, nets: Vec<IpNet>) -> Arc<IpMatcher> {
        let known = self
            .ip
            .entry(self.hasher.hash_one(nets.as_slice()))
            .or_default();
        if let Some(matcher) = known.iter().find(|matcher| matcher.nets() == nets) {
            return Arc::clone(matcher);
        }
        let matcher = Arc::new(IpMatcher::new(nets));
        known.push(Arc::clone(&matcher));
        matcher
    }

    /// One geoip selector's trie for the given geoip source state. A cache
    /// miss expands `nets`; hits and offers never touch the index.
    pub(crate) fn geoip(
        &mut self,
        source_key: [u8; 32],
        code: &str,
        nets: impl FnOnce() -> Vec<IpNet>,
    ) -> GeoipMatcherRef {
        let code: Arc<str> = Arc::from(code.trim().to_lowercase());
        let key = (source_key, Arc::clone(&code));
        if let Some(trie) = self.geoip.get(&key) {
            return GeoipMatcherRef {
                code,
                trie: Arc::clone(trie),
            };
        }
        let nets = nets();
        let trie = self
            .ip
            .get(&self.hasher.hash_one(nets.as_slice()))
            .and_then(|known| known.iter().find(|matcher| matcher.nets() == nets))
            .map(|matcher| Arc::clone(matcher.trie()))
            .unwrap_or_else(|| Arc::new(BinaryLpmTrie::from_nets(&nets)));
        self.geoip.insert(key, Arc::clone(&trie));
        GeoipMatcherRef { code, trie }
    }

    /// Router-side geoip selector: interns the code's trie and the matcher
    /// that carries the network list for kernel lowering. Equal lists stay
    /// one matcher, and the selector records the shared trie to offer back.
    pub(crate) fn geoip_matcher(
        &mut self,
        source_key: [u8; 32],
        code: &str,
        nets: Vec<IpNet>,
    ) -> (GeoipMatcherRef, Arc<IpMatcher>) {
        let code: Arc<str> = Arc::from(code.trim().to_lowercase());
        let key = (source_key, Arc::clone(&code));
        let hash = self.hasher.hash_one(nets.as_slice());
        if let Some(matcher) = self
            .ip
            .get(&hash)
            .and_then(|known| known.iter().find(|matcher| matcher.nets() == nets))
            .cloned()
        {
            let trie = Arc::clone(matcher.trie());
            // Keep the selector pointing at the trie this router evaluates,
            // so a DNS build in the same pool shares that exact trie.
            self.geoip.insert(key, Arc::clone(&trie));
            return (GeoipMatcherRef { code, trie }, matcher);
        }
        let trie = self
            .geoip
            .get(&key)
            .cloned()
            .unwrap_or_else(|| Arc::new(BinaryLpmTrie::from_nets(&nets)));
        self.geoip.insert(key, Arc::clone(&trie));
        let matcher = Arc::new(IpMatcher::with_trie(nets, Arc::clone(&trie)));
        self.ip.entry(hash).or_default().push(Arc::clone(&matcher));
        (GeoipMatcherRef { code, trie }, matcher)
    }

    /// Offers live geoip selector tries so a rebuild from the same asset
    /// bytes reuses them instead of building a second copy. A changed
    /// `geoip.dat` changes the source key, so old offers cannot match.
    pub(crate) fn offer_geoip<'a>(
        &mut self,
        source_key: [u8; 32],
        selectors: impl IntoIterator<Item = (&'a str, &'a Arc<BinaryLpmTrie>)>,
    ) {
        for (code, trie) in selectors {
            let code: Arc<str> = Arc::from(code.trim().to_lowercase());
            self.geoip
                .entry((source_key, code))
                .or_insert_with(|| Arc::clone(trie));
        }
    }

    /// One matcher per selector (a category plus its attribute filter) for
    /// the given geosite source state.
    pub(crate) fn geosite(
        &mut self,
        source_key: [u8; 32],
        code: &str,
        domains: &[GeositeDomain],
    ) -> GeositeMatcherRef {
        let code: Arc<str> = Arc::from(code.trim().to_lowercase());
        let matcher = self
            .geosite
            .entry((source_key, Arc::clone(&code)))
            .or_insert_with(|| Arc::new(GeositeMatcher::build(domains)));
        GeositeMatcherRef {
            code,
            matcher: Arc::clone(matcher),
        }
    }

    /// Offers live geosite matchers so a rebuild from the same asset bytes
    /// reuses them instead of building a second copy.
    pub(crate) fn offer_geosite<'a>(
        &mut self,
        source_key: [u8; 32],
        matchers: impl IntoIterator<Item = (&'a str, &'a Arc<GeositeMatcher>)>,
    ) {
        for (code, matcher) in matchers {
            let code: Arc<str> = Arc::from(code.trim().to_lowercase());
            self.geosite
                .entry((source_key, code))
                .or_insert_with(|| Arc::clone(matcher));
        }
    }

    /// DNS answer matching needs only the trie; the nets stay in this build-local registry.
    pub(crate) fn trie(&mut self, nets: Vec<IpNet>) -> Arc<BinaryLpmTrie> {
        Arc::clone(self.ip(nets).trie())
    }

    /// Offers live matchers so a rebuild keeps them for unchanged network lists.
    pub(crate) fn offer<'a>(&mut self, matchers: impl IntoIterator<Item = &'a Arc<IpMatcher>>) {
        for matcher in matchers {
            let known = self
                .ip
                .entry(self.hasher.hash_one(matcher.nets()))
                .or_default();
            if !known.iter().any(|known| known.nets() == matcher.nets()) {
                known.push(Arc::clone(matcher));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}
