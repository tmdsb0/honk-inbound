//! Three-state Fake-IP support: a synthetic IPv4 pool with LRU eviction and
//! a retention grace window, plus the reverse lookup used by the control plane
//! to restore the real domain for transparent connections.
//!
//! Scope: only **transparent** traffic participates. Transparent DNS queries
//! (hijacked UDP/53 or TPROXY TCP/53, identified by an `original_dst`) may
//! receive synthetic `A` answers; transparent TCP/UDP flows whose destination
//! falls inside `fake_ip_range` are restored to their domain, and a miss is
//! rejected immediately without ever being dialed direct. SOCKS/HTTP inbound
//! targets (including a phone `tun2socks` client's own `198.19.0.0/16`
//! Fake-IPs) never consult this table because the default range is
//! `198.18.0.0/16`, strictly disjoint from `198.19.0.0/16`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use honk_config::dns::{DnsConfig, FakeIpMode};
use ipnet::Ipv4Net;

/// Extra lifetime after a synthetic answer's DNS TTL during which the mapping
/// still restores the domain. Covers connections that start right before the
/// client-side TTL expires and outlive it.
pub const FAKE_IP_RETENTION_GRACE: Duration = Duration::from_secs(300);

/// Effective Fake-IP settings owned by the shared table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeIpSettings {
    pub mode: FakeIpMode,
    pub range: Ipv4Net,
    pub ttl: u32,
}

impl FakeIpSettings {
    pub fn from_dns_config(config: &DnsConfig) -> Self {
        Self {
            mode: config.fake_ip,
            range: config.effective_fake_ip_range(),
            ttl: config.effective_fake_ip_ttl(),
        }
    }

    pub fn disabled() -> Self {
        Self {
            mode: FakeIpMode::Off,
            range: honk_config::dns::DEFAULT_FAKE_IP_RANGE
                .parse()
                .expect("default Fake-IP range is valid"),
            ttl: honk_config::dns::DEFAULT_FAKE_IP_TTL,
        }
    }
}

/// Result of restoring a synthetic address: the bound domain plus the real
/// address the upstream/cached DNS answer carried for it. The real address
/// lets the control plane evaluate `dip(...)` rules against the actual
/// destination instead of the synthetic `198.18.0.0/16` range (which falls
/// inside `geoip: private`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeIpLookup {
    pub domain: String,
    pub real_ip: Option<IpAddr>,
}

struct Entry {
    domain: String,
    /// Real address (first valid A/AAAA target) of the DNS answer that
    /// produced or refreshed this mapping. `None` only for mappings created
    /// without a DNS answer.
    real_ip: Option<IpAddr>,
    /// Hard deadline: past this the mapping is evicted and its address freed.
    retain_until: Instant,
    /// LRU recency for capacity eviction.
    last_used: Instant,
}

struct Inner {
    settings: FakeIpSettings,
    entries: HashMap<Ipv4Addr, Entry>,
    by_domain: HashMap<String, Ipv4Addr>,
    next_index: u32,
}

impl Inner {
    /// Usable host index bounds: the network address (0) and broadcast
    /// address (`total - 1`) are never allocated.
    fn index_bounds(&self) -> (u32, u32) {
        let total = 1u32 << (32 - self.settings.range.prefix_len());
        (1, total.saturating_sub(1))
    }

    fn ip_for_index(&self, index: u32) -> Ipv4Addr {
        let base = u32::from(self.settings.range.network());
        Ipv4Addr::from(base.saturating_add(index))
    }

    fn flush(&mut self) {
        self.entries.clear();
        self.by_domain.clear();
        self.next_index = 1;
    }

    fn remove_ip(&mut self, ip: Ipv4Addr) {
        if let Some(entry) = self.entries.remove(&ip)
            && self.by_domain.get(&entry.domain) == Some(&ip)
        {
            self.by_domain.remove(&entry.domain);
        }
    }

    fn sweep_expired(&mut self, now: Instant) {
        if self.entries.is_empty() {
            return;
        }
        let expired: Vec<Ipv4Addr> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.retain_until <= now)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in expired {
            self.remove_ip(ip);
        }
    }

    fn allocate_at(
        &mut self,
        domain: &str,
        real_ip: Option<IpAddr>,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        if !self.settings.mode.is_enabled() {
            return None;
        }
        let key = normalize_fake_ip_domain(domain)?;
        if let Some(ip) = self.by_domain.get(&key).copied() {
            if let Some(entry) = self.entries.get_mut(&ip)
                && entry.retain_until > now
            {
                entry.last_used = now;
                // Keep the existing real address when the call has no fresh
                // DNS answer; a cached/live answer refreshes it.
                if real_ip.is_some() {
                    entry.real_ip = real_ip;
                }
                return Some(ip);
            }
            self.remove_ip(ip);
        }
        self.sweep_expired(now);

        let (first, end) = self.index_bounds();
        if first >= end {
            return None;
        }
        let span = end - first;
        let start = self.next_index.clamp(first, end);
        let mut slot = None;
        for offset in 0..span {
            let mut index = first + (start - first + offset) % span;
            if index >= end {
                index = first;
            }
            let ip = self.ip_for_index(index);
            if !self.entries.contains_key(&ip) {
                slot = Some(ip);
                self.next_index = first + (index - first + 1) % span;
                break;
            }
        }
        if slot.is_none() {
            // Pool exhausted: evict the least recently used mapping.
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(ip, _)| *ip)?;
            self.remove_ip(victim);
            slot = Some(victim);
        }
        let ip = slot?;
        let ttl = Duration::from_secs(u64::from(self.settings.ttl.max(1)));
        self.entries.insert(
            ip,
            Entry {
                domain: key.clone(),
                real_ip,
                retain_until: now + ttl + FAKE_IP_RETENTION_GRACE,
                last_used: now,
            },
        );
        self.by_domain.insert(key, ip);
        Some(ip)
    }

    fn lookup_ip_at(&mut self, ip: Ipv4Addr, now: Instant) -> Option<FakeIpLookup> {
        if !self.settings.mode.is_enabled() || !self.settings.range.contains(&ip) {
            return None;
        }
        let entry = self.entries.get_mut(&ip)?;
        if entry.retain_until <= now {
            return None;
        }
        entry.last_used = now;
        Some(FakeIpLookup {
            domain: entry.domain.clone(),
            real_ip: entry.real_ip,
        })
    }

    fn lookup_domain_at(&mut self, domain: &str, now: Instant) -> Option<Ipv4Addr> {
        if !self.settings.mode.is_enabled() {
            return None;
        }
        let key = normalize_fake_ip_domain(domain)?;
        let ip = *self.by_domain.get(&key)?;
        let entry = self.entries.get_mut(&ip)?;
        if entry.retain_until <= now {
            return None;
        }
        entry.last_used = now;
        Some(ip)
    }
}

/// Thread-safe synthetic address table shared by the DNS forwarder, the
/// control plane, and the Clash API across config reloads.
pub struct SyntheticIpTable {
    inner: parking_lot::Mutex<Inner>,
}

impl SyntheticIpTable {
    pub fn new(settings: FakeIpSettings) -> Self {
        let mut inner = Inner {
            settings,
            entries: HashMap::new(),
            by_domain: HashMap::new(),
            next_index: 1,
        };
        inner.next_index = 1;
        Self {
            inner: parking_lot::Mutex::new(inner),
        }
    }

    pub fn disabled() -> Self {
        Self::new(FakeIpSettings::disabled())
    }

    pub fn from_config(config: &DnsConfig) -> Self {
        Self::new(FakeIpSettings::from_dns_config(config))
    }

    pub fn settings(&self) -> FakeIpSettings {
        self.inner.lock().settings
    }

    pub fn mode(&self) -> FakeIpMode {
        self.inner.lock().settings.mode
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().settings.mode.is_enabled()
    }

    /// Apply a reloaded configuration. Returns `true` when existing mappings
    /// were flushed because the mode or range changed.
    pub fn reconfigure(&self, config: &DnsConfig) -> bool {
        let next = FakeIpSettings::from_dns_config(config);
        let mut inner = self.inner.lock();
        if inner.settings == next {
            return false;
        }
        let flush = inner.settings.mode != next.mode || inner.settings.range != next.range;
        if flush {
            inner.flush();
        }
        inner.settings = next;
        flush
    }

    /// Whether `ip` is inside the active Fake-IP range. Authors must still
    /// call [`Self::lookup_ip`]; a miss inside the range is a fast reject.
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let inner = self.inner.lock();
        inner.settings.mode.is_enabled()
            && matches!(ip, IpAddr::V4(v4) if inner.settings.range.contains(&v4))
    }

    /// Restore the domain and recorded real address for a synthetic address,
    /// or `None` on a miss.
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<FakeIpLookup> {
        let IpAddr::V4(v4) = ip else {
            return None;
        };
        self.lookup_ip_at(v4, Instant::now())
    }

    pub fn lookup_ip_at(&self, ip: Ipv4Addr, now: Instant) -> Option<FakeIpLookup> {
        self.inner.lock().lookup_ip_at(ip, now)
    }

    /// Current synthetic address for `domain`, if one is still retained.
    pub fn lookup_domain(&self, domain: &str) -> Option<Ipv4Addr> {
        self.inner.lock().lookup_domain_at(domain, Instant::now())
    }

    /// Allocate (or reuse) the synthetic address for `domain` without a DNS
    /// answer. An existing mapping keeps its recorded real address.
    pub fn allocate(&self, domain: &str) -> Option<Ipv4Addr> {
        self.allocate_at(domain, Instant::now())
    }

    pub fn allocate_at(&self, domain: &str, now: Instant) -> Option<Ipv4Addr> {
        self.allocate_with_real_ip_at(domain, None, now)
    }

    /// Allocate (or reuse) the synthetic address for `domain` and record the
    /// real address from the DNS answer (first A or AAAA target).
    pub fn allocate_with_real_ip(&self, domain: &str, real_ip: Option<IpAddr>) -> Option<Ipv4Addr> {
        self.allocate_with_real_ip_at(domain, real_ip, Instant::now())
    }

    pub fn allocate_with_real_ip_at(
        &self,
        domain: &str,
        real_ip: Option<IpAddr>,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        self.inner.lock().allocate_at(domain, real_ip, now)
    }

    /// Drop every mapping (Clash API `/cache/fakeip/flush`).
    pub fn flush(&self) {
        self.inner.lock().flush();
    }

    /// Datapath range publication: `(base, prefix_len)` with prefix `0` when
    /// Fake-IP is disabled so the eBPF hook matches nothing.
    pub fn ebpf_range(&self) -> (u32, u32) {
        let inner = self.inner.lock();
        if !inner.settings.mode.is_enabled() {
            (0, 0)
        } else {
            (
                u32::from(inner.settings.range.network()),
                u32::from(inner.settings.range.prefix_len()),
            )
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Canonical domain key for the synthetic table: lowercase, without a
/// trailing dot.
pub fn normalize_fake_ip_domain(domain: &str) -> Option<String> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || normalized == "." {
        None
    } else {
        Some(normalized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(mode: FakeIpMode, range: &str, ttl: u32) -> FakeIpSettings {
        FakeIpSettings {
            mode,
            range: range.parse().unwrap(),
            ttl,
        }
    }

    #[test]
    fn disabled_table_allocates_and_restores_nothing() {
        let table = SyntheticIpTable::disabled();
        assert!(!table.is_active());
        assert_eq!(table.allocate("example.com"), None);
        assert_eq!(table.lookup_ip("198.18.0.1".parse().unwrap()), None);
        assert!(!table.contains_ip("198.18.0.1".parse().unwrap()));
        assert_eq!(table.ebpf_range(), (0, 0));
    }

    #[test]
    fn default_range_is_198_18_slash_16_and_never_touches_198_19() {
        let table = SyntheticIpTable::new(settings(FakeIpMode::Ipv6, "198.18.0.0/16", 60));
        assert_eq!(
            table.ebpf_range(),
            (u32::from_be_bytes([198, 18, 0, 0]), 16)
        );
        for domain in ["a.example", "b.example", "c.example"] {
            let ip = table.allocate(domain).expect("address");
            assert!(ip.octets()[0] == 198 && ip.octets()[1] == 18, "{ip}");
            assert_eq!(
                table
                    .lookup_ip(IpAddr::V4(ip))
                    .map(|found| found.domain)
                    .as_deref(),
                Some(domain)
            );
        }
        assert!(!table.contains_ip("198.19.0.1".parse().unwrap()));
        assert_eq!(table.lookup_ip("198.19.0.1".parse().unwrap()), None);
        // Never allocates network or broadcast address.
        assert_eq!(table.lookup_ip("198.18.0.0".parse().unwrap()), None);
    }

    #[test]
    fn same_domain_reuses_the_same_address_and_is_case_insensitive() {
        let table = SyntheticIpTable::new(settings(FakeIpMode::All, "198.18.0.0/16", 60));
        let first = table.allocate("Example.COM.").unwrap();
        let second = table.allocate("example.com").unwrap();
        assert_eq!(first, second);
        assert_eq!(table.len(), 1);
        assert_eq!(table.lookup_domain("EXAMPLE.com").unwrap(), first);
        assert_eq!(table.lookup_domain("other.example"), None);
    }

    #[test]
    fn mapping_restores_within_grace_and_expires_after_long_ttl() {
        let table = SyntheticIpTable::new(settings(FakeIpMode::Ipv6, "198.18.0.0/16", 60));
        let now = Instant::now();
        let ip = table.allocate_at("v6.example", now).unwrap();
        // Past the 60s DNS TTL but inside the 300s grace window.
        assert_eq!(
            table
                .lookup_ip_at(ip, now + Duration::from_secs(120))
                .map(|found| found.domain)
                .as_deref(),
            Some("v6.example")
        );
        // Past TTL + grace: expired.
        assert_eq!(
            table
                .lookup_ip_at(ip, now + Duration::from_secs(60 + 300))
                .map(|found| found.domain)
                .as_deref(),
            None
        );
        // Expired entries are swept and their address can be reused.
        let later = now + Duration::from_secs(60 + 301);
        let reallocated = table.allocate_at("v6.example", later).unwrap();
        assert_eq!(
            table
                .lookup_ip_at(reallocated, later)
                .map(|found| found.domain)
                .as_deref(),
            Some("v6.example")
        );
    }

    #[test]
    fn full_pool_evicts_the_least_recently_used_mapping() {
        // /30 leaves exactly two usable host addresses.
        let table = SyntheticIpTable::new(settings(FakeIpMode::All, "198.18.0.0/30", 60));
        let now = Instant::now();
        let first = table.allocate_at("one.example", now).unwrap();
        let second = table
            .allocate_at("two.example", now + Duration::from_secs(1))
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(table.len(), 2);
        // Touch the second so the first becomes the LRU victim.
        assert!(table.lookup_domain("two.example").is_some());
        let third = table
            .allocate_at("three.example", now + Duration::from_secs(2))
            .unwrap();
        assert_eq!(third, first);
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup_domain("one.example"), None);
        assert_eq!(table.lookup_domain("two.example"), Some(second));
        assert_eq!(table.lookup_domain("three.example"), Some(third));
    }

    #[test]
    fn reconfigure_off_and_range_change_flush_and_update_ebpf_range() {
        let table = SyntheticIpTable::new(settings(FakeIpMode::Ipv6, "198.18.0.0/16", 60));
        let ip = table.allocate("a.example").unwrap();
        assert!(!table.is_empty());

        // Unchanged config does not flush.
        let same = settings(FakeIpMode::Ipv6, "198.18.0.0/16", 60);
        let same_cfg = DnsConfig {
            fake_ip: same.mode,
            fake_ip_range: same.range.to_string(),
            fake_ip_ttl: same.ttl,
            ..Default::default()
        };
        assert!(!table.reconfigure(&same_cfg));
        assert_eq!(
            table
                .lookup_ip(IpAddr::V4(ip))
                .map(|found| found.domain)
                .as_deref(),
            Some("a.example")
        );

        // Mode change flushes and retunes the datapath range.
        let off_cfg = DnsConfig {
            fake_ip: FakeIpMode::Off,
            fake_ip_range: same.range.to_string(),
            fake_ip_ttl: same.ttl,
            ..Default::default()
        };
        assert!(table.reconfigure(&off_cfg));
        assert!(table.is_empty());
        assert_eq!(table.ebpf_range(), (0, 0));
        assert_eq!(table.lookup_ip(IpAddr::V4(ip)), None);

        let changed_cfg = DnsConfig {
            fake_ip: FakeIpMode::All,
            fake_ip_range: "198.20.0.0/16".into(),
            fake_ip_ttl: same.ttl,
            ..Default::default()
        };
        assert!(table.reconfigure(&changed_cfg));
        assert_eq!(
            table.ebpf_range(),
            (u32::from_be_bytes([198, 20, 0, 0]), 16)
        );
        let reallocated = table.allocate("a.example").unwrap();
        assert_eq!(reallocated.octets()[1], 20);
    }

    #[test]
    fn flush_drops_all_mappings() {
        let table = SyntheticIpTable::new(settings(FakeIpMode::All, "198.18.0.0/16", 60));
        let ip = table.allocate("a.example").unwrap();
        table.flush();
        assert!(table.is_empty());
        assert_eq!(table.lookup_ip(IpAddr::V4(ip)), None);
    }

    #[test]
    fn lookup_returns_the_real_ip_recorded_for_the_mapping() {
        let table = SyntheticIpTable::new(settings(FakeIpMode::All, "198.18.0.0/16", 60));
        let now = Instant::now();
        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let ip = table
            .allocate_with_real_ip_at("example.com", Some(v4), now)
            .unwrap();
        assert_eq!(
            table.lookup_ip_at(ip, now),
            Some(FakeIpLookup {
                domain: "example.com".into(),
                real_ip: Some(v4),
            })
        );

        // A later DNS answer (cache hit / refresh) updates the real address
        // while keeping the same synthetic address.
        let v4_next: IpAddr = "93.184.216.35".parse().unwrap();
        let again = table
            .allocate_with_real_ip_at("example.com", Some(v4_next), now)
            .unwrap();
        assert_eq!(again, ip);
        assert_eq!(
            table.lookup_ip_at(ip, now).and_then(|found| found.real_ip),
            Some(v4_next)
        );

        // Pure IPv6 targets keep their real AAAA address.
        let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        let v6_ip = table
            .allocate_with_real_ip_at("example.com", Some(v6), now)
            .unwrap();
        assert_eq!(v6_ip, ip);
        assert_eq!(
            table.lookup_ip_at(ip, now).and_then(|found| found.real_ip),
            Some(v6)
        );

        // Allocating without a DNS answer keeps the recorded real address;
        // a fresh mapping without one reports `None`.
        let _ = table.allocate_at("example.com", now).unwrap();
        assert_eq!(
            table.lookup_ip_at(ip, now).and_then(|found| found.real_ip),
            Some(v6)
        );
        let plain = table.allocate_at("plain.example", now).unwrap();
        assert_eq!(
            table.lookup_ip_at(plain, now),
            Some(FakeIpLookup {
                domain: "plain.example".into(),
                real_ip: None,
            })
        );
    }
}
