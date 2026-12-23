use std::collections::BTreeMap;

use super::headers;
use super::validation::ValidationFailure;
use crate::types::NodeProtocol;

use super::{VlessConfig, identity_field};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub ech_enabled: bool,
    pub ech_config: Option<String>,
    pub ech_config_path: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub reality_spider_x: Option<String>,
    pub pin_sha256: Option<String>,
    pub alpn: Vec<String>,
    /// Per-node TLS fingerprint (`fp` share-link parameter), e.g. `chrome`,
    /// `firefox`, `safari`, `ios`, `android`. `None` falls back to the global
    /// `tls_implementation`/`utls_imitate` mode. Stored lowercase.
    pub fingerprint: Option<String>,
}

/// TLS fingerprints honk can imitate. Mirrors the uTLS profile names clients
/// use in share links; the outbound TLS stack implements the profiles.
pub const TLS_FINGERPRINTS: &[&str] = &["chrome", "firefox", "safari", "ios", "android", "edge"];

impl TlsOptions {
    /// Normalize a share-link `fp` value, or `None` when absent/blank.
    /// Returns an error naming the value when it is not a known fingerprint.
    pub(crate) fn normalize_fingerprint(value: Option<&str>) -> Result<Option<String>, String> {
        let Some(raw) = value.map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let lowered = raw.to_ascii_lowercase();
        if TLS_FINGERPRINTS.contains(&lowered.as_str()) {
            Ok(Some(lowered))
        } else {
            Err(format!(
                "unsupported TLS fingerprint '{raw}' (expected one of: {})",
                TLS_FINGERPRINTS.join(", ")
            ))
        }
    }

    /// Validate the stored fingerprint, if any.
    pub(super) fn validate_fingerprint(&self) -> Result<(), ValidationFailure> {
        if let Some(fp) = &self.fingerprint
            && !TLS_FINGERPRINTS.contains(&fp.as_str())
        {
            return Err(ValidationFailure::new(
                Some("tls_fingerprint"),
                "unsupported TLS fingerprint",
            ));
        }
        Ok(())
    }
}

impl TlsOptions {
    /// Resolve key presence without turning incomplete REALITY intent into ordinary TLS.
    /// Decoding the key and short ID belongs to the outbound handshake parser.
    pub fn effective_reality_public_key(&self) -> Result<Option<&str>, &'static str> {
        match self.reality_public_key.as_deref().map(str::trim) {
            Some(key) if !key.is_empty() => Ok(Some(key)),
            None if self.reality_short_id.is_none() && self.reality_spider_x.is_none() => Ok(None),
            _ => Err("REALITY requires reality_public_key"),
        }
    }

    /// True when the dial speaks TLS or authenticated REALITY.
    pub fn is_secure(&self) -> bool {
        self.enabled || matches!(self.effective_reality_public_key(), Ok(Some(_)))
    }

    /// ECH is enabled with no static config: discover via DNS HTTPS RR.
    pub fn uses_ech_discovery(&self) -> bool {
        self.ech_enabled && self.ech_config.is_none() && self.ech_config_path.is_none()
    }

    pub(super) fn check_xhttp_alpn(&self) -> Result<(), &'static str> {
        // XHTTP needs h2 on the offer; other protocols may ride along.
        // Duplicates are not canonical: admission rejects them, and
        // `normalize_stream_transport` dedupes them first.
        let mut seen = std::collections::HashSet::new();
        if self.alpn.iter().any(|proto| proto == "h2")
            && self.alpn.iter().all(|proto| seen.insert(proto))
        {
            Ok(())
        } else {
            Err("XHTTP requires H2 ALPN")
        }
    }

    pub(super) fn validate_pin(&self) -> Result<(), ValidationFailure> {
        if self
            .pin_sha256
            .as_deref()
            .is_some_and(|pin| parse_pin_sha256(pin).is_none())
        {
            // A pin replaces PKI verification, so an unusable one rejects the node.
            return Err(ValidationFailure::new(
                Some("tls_pin_sha256"),
                "TLS certificate pin must be 64 hex digits",
            ));
        }
        Ok(())
    }

    pub(super) fn validate_alpn(&self) -> Result<(), ValidationFailure> {
        let mut encoded_len = 0usize;
        for protocol in &self.alpn {
            let len = protocol.len();
            if !(1..=255).contains(&len) {
                return Err(ValidationFailure::new(
                    Some("tls_alpn"),
                    "TLS ALPN protocol names must be 1..=255 bytes",
                ));
            }
            encoded_len += len + 1;
        }
        if encoded_len > 65_533 {
            return Err(ValidationFailure::new(
                Some("tls_alpn"),
                "TLS ALPN protocol list exceeds 65533 encoded bytes",
            ));
        }
        Ok(())
    }
}

/// Parse a `pinSHA256` value (hex, optionally colon-separated) into 32 bytes.
pub fn parse_pin_sha256(s: &str) -> Option<[u8; 32]> {
    let hex: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    // `from_str_radix` alone would also take a leading `+`.
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

#[derive(Debug, Clone, PartialEq)]
pub struct StreamTransportOptions {
    pub transport: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    /// Additional WebSocket upgrade headers (`Host` stays in [`Self::ws_host`]).
    pub ws_headers: BTreeMap<String, String>,
    pub grpc_service: Option<String>,
    pub xhttp: Option<super::XhttpOptions>,
}

impl Default for StreamTransportOptions {
    fn default() -> Self {
        Self {
            transport: "tcp".to_string(),
            ws_path: None,
            ws_host: None,
            ws_headers: BTreeMap::new(),
            grpc_service: None,
            xhttp: None,
        }
    }
}

impl StreamTransportOptions {
    pub fn is_xhttp(&self) -> bool {
        self.transport == "xhttp"
    }

    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            self.transport = "xhttp".into();
            self.xhttp
                .get_or_insert_with(Default::default)
                .normalize()
                .map_err(|message| ("xhttp", message))?;
        }
        headers::normalize(&mut self.ws_headers).map_err(|message| ("ws_headers", message))?;
        self.check()
    }

    /// Headers tungstenite writes or verifies itself, plus ones that would
    /// alter framing.
    const MANAGED_WS_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        "sec-websocket-protocol",
        "content-length",
        "transfer-encoding",
    ];

    pub(super) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            if !self.is_xhttp() {
                return Err((
                    "transport",
                    "XHTTP transport must be normalized before admission",
                ));
            }
            self.xhttp
                .as_ref()
                .ok_or(("xhttp", "XHTTP requires canonical options"))?
                .validate()
                .map_err(|message| ("xhttp", message))?;
            if self.ws_path.is_some()
                || self.ws_host.is_some()
                || !self.ws_headers.is_empty()
                || self.grpc_service.is_some()
            {
                return Err(("xhttp", "XHTTP cannot use WebSocket or gRPC options"));
            }
        } else if self.xhttp.is_some() {
            return Err(("xhttp", "XHTTP options require XHTTP transport"));
        }
        if !self.ws_headers.is_empty() {
            if kind != "ws" {
                return Err((
                    "ws_headers",
                    "WebSocket headers require WebSocket transport",
                ));
            }
            headers::validate(&self.ws_headers, Self::MANAGED_WS_HEADERS)
                .map_err(|message| ("ws_headers", message))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct QuicOptions {
    pub tls: TlsOptions,
    pub mtu: Option<u16>,
    pub disable_mtu_discovery: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ShadowsocksConfig {
    pub password: Option<String>,
    pub encryption: Option<String>,
    pub plugin: Option<String>,
    pub plugin_opts: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Socks5Config {
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrojanConfig {
    pub password: Option<String>,
    pub network: Option<String>,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct VmessConfig {
    pub uuid: Option<String>,
    pub encryption: Option<String>,
    pub network: Option<String>,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Hysteria2Config {
    pub auth: Option<String>,
    pub obfs: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub port_hopping: Option<String>,
    pub hop_interval: Option<u64>,
    pub init_stream_recv_window: Option<u64>,
    pub init_conn_recv_window: Option<u64>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TuicConfig {
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub congestion: Option<String>,
    pub alpn: Option<String>,
    pub init_stream_recv_window: Option<u64>,
    pub init_conn_recv_window: Option<u64>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JuicityConfig {
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AnyTlsConfig {
    pub password: Option<String>,
    pub network: Option<String>,
    pub min_idle_session: Option<usize>,
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    pub tls: TlsOptions,
}

/// MASQUE connect-ip (RFC 9484): an IP-layer tunnel carried over HTTP/2
/// extended CONNECT (RFC 8441) or HTTP/3.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct MasqueConfig {
    /// Tunnel carrier: `h2` (HTTP/2 + DATAGRAM capsule) or `quic` (HTTP/3 +
    /// QUIC DATAGRAM). Defaults to `h2` when absent.
    pub network: Option<String>,
    /// Base64 SEC1 ECDSA P-256 device private key, as used by WARP-style
    /// endpoints. Optional: plain endpoints need no key material.
    pub private_key: Option<String>,
    /// Base64 SEC1 ECDSA P-256 endpoint public key, when the server pins one.
    pub endpoint_public_key: Option<String>,
    /// IPv4 address the tunnel is expected to assign, e.g. `172.16.0.2` or
    /// `100.96.0.6/32`. When absent the address comes from ADDRESS_ASSIGN.
    pub local_ipv4: Option<String>,
    /// IPv6 address the tunnel is expected to assign.
    pub local_ipv6: Option<String>,
    /// MTU for the TUN device. 1280 is the usual WARP value.
    pub mtu: Option<u16>,
    /// Let the endpoint resolve names instead of resolving locally.
    pub remote_dns_resolve: bool,
    /// DNS servers to use inside the tunnel.
    pub dns: Vec<String>,
    pub tls: TlsOptions,
}

impl MasqueConfig {
    /// Carrier the node dials over, normalised to either `h2` or `quic`.
    ///
    /// An absent `network` means HTTP/2: that is the carrier honk has always
    /// dialled, and a node written without a carrier must keep working after
    /// the QUIC carrier was added. Subscriptions and share links spell the
    /// QUIC carrier as `quic`, `h3` or `http3`; all three are accepted and
    /// collapsed here so the dial path and the node fingerprint agree on one
    /// answer regardless of where the node came from. An unknown value falls
    /// back to the default rather than making the whole node unusable, which
    /// is what `share_link::apply_masque` already does.
    pub fn network(&self) -> &'static str {
        let value = self.network.as_deref().unwrap_or("").trim();
        if value.eq_ignore_ascii_case("quic")
            || value.eq_ignore_ascii_case("h3")
            || value.eq_ignore_ascii_case("http3")
        {
            "quic"
        } else {
            "h2"
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum OutboundConfig {
    Shadowsocks(ShadowsocksConfig),
    Trojan(TrojanConfig),
    Vmess(VmessConfig),
    Vless(VlessConfig),
    Socks5(Socks5Config),
    Hysteria2(Hysteria2Config),
    Tuic(TuicConfig),
    Juicity(JuicityConfig),
    AnyTls(AnyTlsConfig),
    Masque(MasqueConfig),
    Direct,
    Block,
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self::Shadowsocks(ShadowsocksConfig::default())
    }
}

impl OutboundConfig {
    pub fn from_protocol(protocol: NodeProtocol) -> Self {
        match protocol {
            NodeProtocol::SS => Self::Shadowsocks(ShadowsocksConfig::default()),
            NodeProtocol::Trojan => Self::Trojan(TrojanConfig::default()),
            NodeProtocol::VMess => Self::Vmess(VmessConfig::default()),
            NodeProtocol::VLess => Self::Vless(VlessConfig::default()),
            NodeProtocol::Socks5 => Self::Socks5(Socks5Config::default()),
            NodeProtocol::Hysteria2 => Self::Hysteria2(Hysteria2Config::default()),
            NodeProtocol::Tuic => Self::Tuic(TuicConfig::default()),
            NodeProtocol::Juicity => Self::Juicity(JuicityConfig::default()),
            NodeProtocol::AnyTLS => Self::AnyTls(AnyTlsConfig::default()),
            NodeProtocol::Masque => Self::Masque(MasqueConfig::default()),
            NodeProtocol::Direct => Self::Direct,
            NodeProtocol::Block => Self::Block,
        }
    }

    pub fn protocol(&self) -> NodeProtocol {
        match self {
            Self::Shadowsocks(_) => NodeProtocol::SS,
            Self::Trojan(_) => NodeProtocol::Trojan,
            Self::Vmess(_) => NodeProtocol::VMess,
            Self::Vless(_) => NodeProtocol::VLess,
            Self::Socks5(_) => NodeProtocol::Socks5,
            Self::Hysteria2(_) => NodeProtocol::Hysteria2,
            Self::Tuic(_) => NodeProtocol::Tuic,
            Self::Juicity(_) => NodeProtocol::Juicity,
            Self::AnyTls(_) => NodeProtocol::AnyTLS,
            Self::Masque(_) => NodeProtocol::Masque,
            Self::Direct => NodeProtocol::Direct,
            Self::Block => NodeProtocol::Block,
        }
    }

    pub fn tls(&self) -> Option<&TlsOptions> {
        match self {
            Self::Trojan(config) => Some(&config.tls),
            Self::Vmess(config) => Some(&config.tls),
            Self::Vless(config) => Some(&config.tls),
            Self::Hysteria2(config) => Some(&config.quic.tls),
            Self::Tuic(config) => Some(&config.quic.tls),
            Self::Juicity(config) => Some(&config.quic.tls),
            Self::AnyTls(config) => Some(&config.tls),
            Self::Masque(config) => Some(&config.tls),
            Self::Shadowsocks(_) | Self::Socks5(_) | Self::Direct | Self::Block => None,
        }
    }

    pub fn tls_mut(&mut self) -> Option<&mut TlsOptions> {
        match self {
            Self::Trojan(config) => Some(&mut config.tls),
            Self::Vmess(config) => Some(&mut config.tls),
            Self::Vless(config) => Some(&mut config.tls),
            Self::Hysteria2(config) => Some(&mut config.quic.tls),
            Self::Tuic(config) => Some(&mut config.quic.tls),
            Self::Juicity(config) => Some(&mut config.quic.tls),
            Self::AnyTls(config) => Some(&mut config.tls),
            Self::Masque(config) => Some(&mut config.tls),
            Self::Shadowsocks(_) | Self::Socks5(_) | Self::Direct | Self::Block => None,
        }
    }

    pub fn quic(&self) -> Option<&QuicOptions> {
        match self {
            Self::Hysteria2(config) => Some(&config.quic),
            Self::Tuic(config) => Some(&config.quic),
            Self::Juicity(config) => Some(&config.quic),
            _ => None,
        }
    }

    pub fn quic_mut(&mut self) -> Option<&mut QuicOptions> {
        match self {
            Self::Hysteria2(config) => Some(&mut config.quic),
            Self::Tuic(config) => Some(&mut config.quic),
            Self::Juicity(config) => Some(&mut config.quic),
            _ => None,
        }
    }

    pub fn transport(&self) -> Option<&StreamTransportOptions> {
        match self {
            Self::Trojan(config) => Some(&config.transport),
            Self::Vmess(config) => Some(&config.transport),
            Self::Vless(config) => Some(&config.transport),
            _ => None,
        }
    }

    pub fn transport_mut(&mut self) -> Option<&mut StreamTransportOptions> {
        match self {
            Self::Trojan(config) => Some(&mut config.transport),
            Self::Vmess(config) => Some(&mut config.transport),
            Self::Vless(config) => Some(&mut config.transport),
            _ => None,
        }
    }

    pub fn network(&self) -> Option<&str> {
        match self {
            Self::Trojan(config) => config.network.as_deref(),
            Self::Vmess(config) => config.network.as_deref(),
            Self::Vless(config) => config.network.as_deref(),
            Self::AnyTls(config) => config.network.as_deref(),
            _ => None,
        }
    }

    pub fn vless(&self) -> Option<&VlessConfig> {
        match self {
            Self::Vless(config) => Some(config),
            _ => None,
        }
    }

    pub fn vless_mut(&mut self) -> Option<&mut VlessConfig> {
        match self {
            Self::Vless(config) => Some(config),
            _ => None,
        }
    }

    pub fn masque(&self) -> Option<&MasqueConfig> {
        match self {
            Self::Masque(config) => Some(config),
            _ => None,
        }
    }

    pub fn masque_mut(&mut self) -> Option<&mut MasqueConfig> {
        match self {
            Self::Masque(config) => Some(config),
            _ => None,
        }
    }

    pub(crate) fn credential_fingerprint(&self) -> String {
        match self {
            Self::Shadowsocks(config) => identity_join(&[
                config.encryption.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Trojan(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::Vmess(config) => identity_join(&[config.uuid.as_deref().unwrap_or("")]),
            Self::Vless(config) if config.is_encrypted() => identity_join(&[
                config.encryption.as_deref().unwrap_or_default(),
                config.uuid.as_deref().unwrap_or(""),
            ]),
            Self::Vless(config) => identity_join(&[config.uuid.as_deref().unwrap_or("")]),
            Self::Socks5(config) => identity_join(&[
                config.username.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Hysteria2(config) => identity_join(&[config.auth.as_deref().unwrap_or("")]),
            Self::Tuic(config) => identity_join(&[
                config.uuid.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Juicity(config) => identity_join(&[
                config.uuid.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::AnyTls(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::Masque(config) => identity_join(&[
                config.private_key.as_deref().unwrap_or(""),
                config.endpoint_public_key.as_deref().unwrap_or(""),
            ]),
            Self::Direct | Self::Block => String::new(),
        }
    }

    pub(crate) fn dial_shape_fingerprint(&self) -> String {
        let tls = self.tls();
        let transport = self.transport();
        let mut fingerprint = [
            tls.and_then(|tls| tls.sni.as_deref()).unwrap_or(""),
            transport.map_or("tcp", |transport| transport.transport.as_str()),
            transport
                .and_then(|transport| transport.ws_path.as_deref())
                .unwrap_or(""),
            transport
                .and_then(|transport| transport.ws_host.as_deref())
                .unwrap_or(""),
            transport
                .and_then(|transport| transport.grpc_service.as_deref())
                .unwrap_or(""),
            match self {
                Self::Hysteria2(config) => config.obfs.as_deref().unwrap_or(""),
                _ => "",
            },
            tls.and_then(|tls| tls.reality_public_key.as_deref())
                .unwrap_or(""),
            tls.and_then(|tls| tls.reality_short_id.as_deref())
                .unwrap_or(""),
            tls.and_then(|tls| tls.reality_spider_x.as_deref())
                .unwrap_or(""),
            match self {
                Self::Vless(config) => config.wire_flow().unwrap_or(""),
                _ => "",
            },
        ]
        .map(identity_field)
        .join("|");
        // A set fingerprint changes the ClientHello, so it separates the
        // identity; unset leaves the historical identity untouched.
        if let Some(fp) = tls.and_then(|tls| tls.fingerprint.as_deref()) {
            fingerprint.push_str("|tls-fp:");
            fingerprint.push_str(fp);
        }
        if let Some(headers) = transport
            .map(|transport| &transport.ws_headers)
            .filter(|headers| !headers.is_empty())
        {
            fingerprint.push_str("|ws-headers:");
            fingerprint
                .push_str(&serde_json::to_string(headers).expect("WebSocket headers serialize"));
        }
        if let Self::Masque(config) = self {
            // The carrier is a different endpoint: the same address answers h2
            // and h3 on separate shapes, and subscriptions list both.
            fingerprint.push_str("|masque-network:");
            fingerprint.push_str(config.network());
        }
        if let Self::Vless(config) = self {
            fingerprint.push('|');
            fingerprint.push_str(&config.identity_fingerprint());
            // Keep TLS-on IDs stable while separating the plaintext dial path.
            if !config.tls.enabled && config.tls.reality_public_key.is_none() {
                fingerprint.push_str("|tls:0");
            }
        }
        if let Some(options) = transport
            .filter(|transport| transport.is_xhttp())
            .and_then(|transport| transport.xhttp.as_ref())
        {
            fingerprint.push_str("|xhttp:");
            fingerprint.push_str(&serde_json::to_string(options).expect("XHTTP options serialize"));
            fingerprint.push_str(if tls.is_some_and(TlsOptions::is_secure) {
                "|xhttp-tls:1"
            } else {
                "|xhttp-tls:0"
            });
        }
        fingerprint
    }
}

fn identity_join(fields: &[&str]) -> String {
    let capacity =
        fields.iter().map(|field| field.len()).sum::<usize>() + fields.len().saturating_sub(1);
    let mut identity = String::with_capacity(capacity);
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            identity.push('|');
        }
        identity.push_str(&identity_field(field));
    }
    identity
}

#[cfg(test)]
mod masque_network_tests {
    use super::MasqueConfig;

    fn with_network(network: Option<&str>) -> MasqueConfig {
        MasqueConfig {
            network: network.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn absent_network_defaults_to_h2() {
        assert_eq!(with_network(None).network(), "h2");
        assert_eq!(with_network(Some("")).network(), "h2");
    }

    #[test]
    fn every_quic_spelling_normalises_to_quic() {
        for spelling in ["quic", "h3", "http3", "QUIC", "H3", " quic "] {
            assert_eq!(with_network(Some(spelling)).network(), "quic", "{spelling}");
        }
    }

    #[test]
    fn every_h2_spelling_normalises_to_h2() {
        for spelling in ["h2", "http2", "H2", "unknown"] {
            assert_eq!(with_network(Some(spelling)).network(), "h2", "{spelling}");
        }
    }

    #[test]
    fn fingerprint_is_stable_across_quic_spellings() {
        use super::OutboundConfig;
        let fingerprints: Vec<String> = ["quic", "h3", "http3"]
            .iter()
            .map(|spelling| {
                OutboundConfig::Masque(with_network(Some(spelling))).dial_shape_fingerprint()
            })
            .collect();
        assert!(
            fingerprints.windows(2).all(|pair| pair[0] == pair[1]),
            "one carrier must have one identity: {fingerprints:?}"
        );
    }
}
