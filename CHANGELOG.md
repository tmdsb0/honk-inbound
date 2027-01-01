# Changelog

This changelog follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Entries live in [changes/](changes/) until release.

## [0.2.5] - 2026-12-31

### Added

- Subscription, geodata and external UI downloads request `Accept-Encoding: gzip, br` and stream-decode the response under the existing wire and plaintext size caps.

### Fixed

- Real-traffic failures no longer mark a node dead on their own: they record the observation and trigger the failing domain's existing emergency health probe (2s cooldown, node-deduplicated) whose probe threshold decides liveness, so a burst of failed flows to one blocked target cannot eject a healthy node.
- Dial-failure strike demotion coalesces failures within a 2-second window, so a same-millisecond burst of concurrent dial failures counts once and cannot instantly demote a node, while sustained failures still accumulate.
- AnyTLS now tolerates high-latency peers instead of tearing down healthy sessions and streams after three seconds: the SYNACK deadline, the mid-frame stall timeout after an inbound budget wait, and the overflow reader-stall grace all allow six seconds.
- A DNS over TCP or TLS query retries on a new connection when the reused one fails, instead of on another idle one that the upstream may have closed as well.
- Geodata updates and full configuration validation no longer fail because two subscriptions serve the same node; startup and reload already accept that.
- A group's `detour:` now applies only to flows whose own selection path passes through the group that names it. A member group's front no longer attaches itself to the sibling members of a group that merely references it, so one member group's unreachable front can no longer fail (and, through dial-failure accounting, mark dead) nodes selected from another member group.
- Manual group probes, the periodic fronted-group refresh, and the clash delay tests measure each member through the front on that member's own path instead of one front shared by the whole group.
- A detour failure is never charged to the node it carries. A front that cannot be set up — its group selects no member, or the leg never got a front — used to be blamed on the rider, whose six following traffic failures then marked a healthy node dead and cut its flows. Dial failures (TCP and UDP) now charge only a named front, and a probe that fails on the node's own front is reported as a front failure with no observation about the node, so the health ledger no longer marks the rider dead.
- A port-hopping Hysteria2 node keeps the same node ID and reuses its runtime when a subscription fetch changes its nominal port, since hopping dials only its hop set.
- Linux kernels with two-segment release strings (such as `7.4` or `7.4-rc1`) now attach TCX classifiers and FD-owned cgroup BPF links directly instead of falling back to legacy netlink TC or `BPF_PROG_ATTACH`, and parse kernel release strings without failing or truncating the patch version.
- Routing parenthesis errors point to the start of the unfinished statement or to the line with the extra closing parenthesis.
- Session pools shut themselves down when the last owner drops, so releasing a generation without an explicit retirement no longer panics in-flight dial tasks with `running pool cannot receive shutdown`.
- `POST /api/v1/config/validate` accepts JSON bodies up to 1 MiB instead of 64 KiB, so a configuration spread over several files can be checked in one request.
- Split the WAN egress classifier into tail-called TCP/UDP handlers so it fits the kernel verifier's per-program instruction budget on 6.12; the routing decision is evaluated once at the TC entry and carried to the tail through scratch.

## [0.2.5-rc.3] - 2026-12-29

### Fixed

- Geoip selectors are now keyed by the geoip asset state and normalized category code, and both the traffic and DNS routers offer their lookup tries back during a reload so a single-side rebuild reuses the other router's tries instead of keeping a second copy of every referenced category resident or expanding it again; changed `geoip.dat` bytes change the source key and force a rebuild from the new data, and equal network lists still intern as one matcher.
- A port-hopping Hysteria2 node now derives its node ID from its canonical hop set instead of the nominal port it never dials, and runtime reuse ignores a changed nominal address/port for hopping nodes, so a subscription fetch that draws a random nominal port keeps the same node identity, group membership, and live runtime sessions.
- Geodata updates and full configuration validation now admit a node served by two subscriptions once — the active copy wins, then the first declared provider — matching startup and reload instead of failing with a duplicate node ID.

## [0.2.5-rc.2] - 2026-12-29

### Added

- Three-state Fake-IP for transparent clients, opt-in via `dns.fake_ip` (`off` | `ipv6` | `all`, default `off`), with `dns.fake_ip_range` (default `198.18.0.0/16`, strictly disjoint from the phone tun2socks `198.19.0.0/16` pool) and `dns.fake_ip_ttl` (default `60`). In `ipv6` mode, names with `AAAA` records but no `A` records whose routed exit has live IPv6 capability get a synthetic IPv4 `A` answer so IPv4-only LAN clients reach them over IPv4; `all` synthesizes the `A` answer for every transparent `A` query. Only transparent clients (DNS query carrying `original_dst`) are rewritten, real addresses stay in the DNS cache, policy-level IPv6 restrictions (`Ipv4Only`, `PreferIpv4`, `AAAA` reject rules) and the IPv6 exit gate stay authoritative, and `off` keeps prior behavior byte-for-byte. Transparent TCP/UDP flows to a fake address restore the domain from the table and route by domain regardless of `dial_mode` (a table miss closes/drops and never dials direct), direct dials use the resolved real target while replies keep the fake source address, fake-IP direct UDP stays in userspace, SOCKS5 UDP bypasses the table, and `POST /cache/fakeip/flush` on the Clash API clears it. The eBPF data path marks the Fake-IP range to force such flows to control-plane routing and disable direct offload.

### Fixed

- Reloads and config validation no longer leave tens of MB resident: the shipped binary defaults jemalloc to `background_thread:true,dirty_decay_ms:0,muzzy_decay_ms:0` (still overridable via `_RJEM_MALLOC_CONF`) so freed arena pages return to the kernel; geosite matchers are keyed by the geosite source state and reused across reloads and validation instead of rebuilt; the `GeoSourceSet` captured during candidate validation is passed through `SourceUpdate` so `geosite.dat`/`geoip.dat` are not read and hashed again; and shared `Arc<str>` domain strings replace per-build deep copies of 100k+ geosite rules. In an A/B save/validate loop the peak RSS fell from 303 MB to 110 MB and the settled RSS after two saves from 234 MB to 56 MB.
- Fake-IP restored flows now route on the real DNS destination address instead of the synthetic one: each table entry records the real upstream or cached `A`/`AAAA` address and the routing connection info uses it, while `original_dst` stays the fake address for the reply source, NAT identity and connection id. Without this a rule such as `dip(geoip: private) -> direct(must)` matched the synthetic `198.18.0.0/16` range (inside `geoip: private`) and sent every Fake-IP flow to `direct`. A mapping with no recorded real address is resolved before routing and dropped if that fails, and restored Fake-IP flows record `dns_mapping` as their `domain_source`.

### Internal

- The 6.6 eBPF verifier 512-byte combined-call-stack limit is respected by packing the Fake-IP range base and prefix into one `u64` map slot and not carrying a Fake-IP flag across calls.

## [0.2.5-rc.1] - 2026-12-28

### Added

- Health and latency checks now probe every configured `tcp_check_url` target per address family with family-pinned addresses: any target success keeps that family alive and the recorded latency is the lowest successful target's, while a target without an address in a family is skipped rather than counted as a failure. The default config adds a domestic target `https://www.qq.com/` beside `https://www.gstatic.com/generate_204`; configs with a single check URL keep working unchanged.
- The built-in `direct` node now joins periodic, latency-sweep and manual probing through its real bypass-marked egress and records its IPv4/IPv6 support as healthy/unavailable observations, without ever being marked dead or affecting selection.
- DNS `AAAA` answers are suppressed to NODATA when the domain's routed outbound (group/node or `direct`) has no alive IPv6 exit; config-level IPv6 restrictions (`Ipv4Only`, `PreferIpv4`, AAAA reject rules) stay authoritative and probe target hostnames stay exempt, and cached AAAA answers are re-checked against current health on every query.
- Literal IPv6 destinations from SOCKS5, HTTP CONNECT and transparent TCP/UDP are rejected immediately with the listener's failure reply instead of hanging to timeout when the routed outbound has no usable IPv6 exit; IPv4 and domain targets are unaffected.

### Fixed

- A SOCKS5 UDP reply's address-family consistency check now applies only to raw anyfrom reply sockets, so IPv6 target replies reach IPv4 SOCKS5 clients and count bytes in both reply paths.
- A SOCKS5 `UDP ASSOCIATE` control association is renewed at its hourly boundary while any live pooled UDP flow belongs to its client peers, instead of tearing down live voice-call UDP flows after one hour.

## [0.2.4] - 2026-12-28

### Added

- Native API `POST /api/v1/runtime/restart` gracefully shuts the process down so the service manager restarts it.

### Changed

- Point the embedded doona panel at v0.1.3 (210f569a): restart button beside Reload, geodata update progress, swapped dashboard cards and a compact narrow-screen layout.
- Real-traffic failures now need six consecutive failures to mark a node dead (probe-based death stays at three), so a short burst of failed or reset flows no longer isolates a healthy node and tears down its live calls.
- Subscription, geodata and external UI downloads request `Accept-Encoding: gzip, br` and stream-decode the response under the existing wire and plaintext size caps.

### Fixed

- HTTP health / slow probes and Score QUIC probes now dial the exact IP family they are probing instead of handing the node the check URL's domain: `ProxyHttpProber::probe_http` (`crates/honk-core/src/control/probers/http.rs`) and `score_quic_probe` (`crates/honk-core/src/control/probers.rs`) pass `target_domain = None` while keeping the HTTP `Host` header and TLS/QUIC SNI as the configured host. An IPv4-only node no longer gets a false `IPv6` healthy result from health checks or the slow latency sweep.
- A node death in one address family no longer retires the other family's UDP work: a `(DataUdp, V6)` death removes only V6-attributed pooled UDP endpoints and V6-destination tracked rows, leaving live V4 flows (such as Telegram calls) and their endpoints untouched; the UDP sibling-domain shield also covers only the same address family.
- UDP health probes report the address family they actually probed (DNS check target or Score QUIC target): a V4-only probe no longer marks V6 alive and a V4 failure no longer condemns V6, ending the V4-probe → V6-alive → V6 error → death → V4 kill loop on IPv4-only nodes.
- UDP reply-idle and no-reply timeouts no longer charge node traffic health or escalate to sibling flows: only real transport errors do, while congestion and live dropped replies keep the idle clocks fresh.
- Linux kernels with two-segment release strings (such as `7.4` or `7.4-rc1`) now attach TCX classifiers and FD-owned cgroup BPF links directly instead of falling back to legacy netlink TC or `BPF_PROG_ATTACH`, and parse kernel release strings without failing or truncating the patch version.
- A DNS over TCP or TLS query retries on a new connection when the reused one fails, instead of on another idle one that the upstream may have closed as well.
- `POST /api/v1/config/validate` accepts JSON bodies up to 1 MiB instead of 64 KiB, so a configuration spread over several files can be checked in one request.
- Routing parenthesis errors point to the start of the unfinished statement or to the line with the extra closing parenthesis.
- A reload releases its retired DNS generation and old outbound registry instead of keeping them alive for several more reloads, and the pool retirement bookkeeping no longer grows without bound.
- Closing a reload race where a wakeup between the check and the wait could strand a retirement supervisor and pin an old generation forever.
- A node death in one liveness domain no longer tears down the other domain's flows: a TCP probe failure clears only tracked TCP rows and leaves the UDP pool running, and a UDP probe failure clears only the UDP pool.
- Idle UDP flows are reclaimed by deadline: a userspace expiry queue fed by conn-state creation events retires one-shot flows (including kernel direct-offload QUIC flows) without waiting for a later packet or the janitor sweep.
- Pure kernel direct-offload UDP cache entries expire after 20 s and are rebuilt in place on the next packet.
- TPROXY accepted sockets share one client liveness policy with mixed listeners (60 s idle, 10 s x 3 keepalive, 120 s TCP_USER_TIMEOUT).
- A SOCKS5 `UDP ASSOCIATE` control connection clears the TCP keepalive when the association is established: the control channel carries no data by protocol, so a live association whose traffic all runs over UDP is no longer reaped after 90 s of keepalive silence. EOF/RST still ends the association at once, and its UDP flows retire on their own idle timeout.
- A UDP flow is kept alive by traffic in either direction: successful sends reset the idle timer alongside replies, so a one-way stream that keeps sending is no longer retired for lack of a reply. The 6 s timeout stays only for a single probe datagram with no reply; a flow that has seen a reply or sent a second datagram gets the 120 s idle timeout.
- SOCKS5 `UDP ASSOCIATE` sessions are keyed by client IP and UDP source port, so several associations from one client coexist (an association declaring an existing port replaces and closes the old one), and each association closes only the flows it owns, so an old association no longer retires a flow a newer one is using. At the 256-flow session cap the least recently active window record is evicted — releasing only its claim while the pooled flow stays alive to rejoin without redialing — instead of dropping the new datagram.
- Direct UDP DNS can recover without a restart when a WAN address change leaves the upstream socket unable to send.
- Geodata updates report downloading/applying progress with elapsed time, retry once when a CDN serves a file and checksum from different snapshots, and bound each download to 240 seconds.
- Import Hysteria2 share links with empty certificate pin placeholders.
- Keep NFQUEUE `DirectArmed` activation (`ArmDirect`, FIFO `NF_ACCEPT`, and grace-free `ActivateDirect`) inside a single backend write lock hold so competing backend writers, continuous UDP followers, or crossing the 3-second hold wall clock after arming no longer trigger fatal exits or livelock.
- Register NFQUEUE `Notify` waiters before checking state in `wait_armed`, `AdmissionGate::close_and_wait`, and `PendingUdpVerdicts::wait_empty`, batch pending flow and token retirements with blocking cleanup drain in `cancel_all`, and remove duplicate formatting from `NfqueueRuntimeFatal::Pending`.
- A share link with a malformed TLS certificate pin is dropped with a warning at parse time instead of stopping every node from being published; the link is never loaded without its pin.
- Registry admission and TLS preflight errors name the rejected node and the setting or TLS input class, without the value or file path.

## [0.2.4-rc.3] - 2026-12-28

### Changed

- Point the embedded doona panel at v0.1.3 (210f569a).
- Real-traffic failures now need six consecutive failures to mark a node dead (probe-based death stays at three), so a short burst of failed or reset flows no longer isolates a healthy node and tears down its live calls.
- Subscription, geodata and external UI downloads request `Accept-Encoding: gzip, br` and stream-decode the response under the existing wire and plaintext size caps.

### Fixed

- A node death in one address family no longer retires the other family's UDP work: a `(DataUdp, V6)` death removes only V6-attributed pooled UDP endpoints and V6-destination tracked rows, leaving live V4 flows (such as Telegram calls) and their endpoints untouched; the UDP sibling-domain shield also covers only the same address family.
- UDP health probes report the address family they actually probed (DNS check target or Score QUIC target): a V4-only probe no longer marks V6 alive and a V4 failure no longer condemns V6, ending the V4-probe → V6-alive → V6 error → death → V4 kill loop on IPv4-only nodes.
- UDP reply-idle and no-reply timeouts no longer charge node traffic health or escalate to sibling flows: only real transport errors do, while congestion and live dropped replies keep the idle clocks fresh.
- Linux kernels with two-segment release strings (such as `7.4` or `7.4-rc1`) now attach TCX classifiers and FD-owned cgroup BPF links directly instead of falling back to legacy netlink TC or `BPF_PROG_ATTACH`, and parse kernel release strings without failing or truncating the patch version.
- A DNS over TCP or TLS query retries on a new connection when the reused one fails, instead of on another idle one that the upstream may have closed as well.
- `POST /api/v1/config/validate` accepts JSON bodies up to 1 MiB instead of 64 KiB, so a configuration spread over several files can be checked in one request.
- Routing parenthesis errors point to the start of the unfinished statement or to the line with the extra closing parenthesis.

## [0.2.4-rc.2] - 2026-12-27

### Fixed

- A reload releases its retired DNS generation and old outbound registry instead of keeping them alive for several more reloads, and the pool retirement bookkeeping no longer grows without bound.
- Closing a reload race where a wakeup between the check and the wait could strand a retirement supervisor and pin an old generation forever.
- A node death in one liveness domain no longer tears down the other domain's flows: a TCP probe failure clears only tracked TCP rows and leaves the UDP pool running, and a UDP probe failure clears only the UDP pool.
- Idle UDP flows are reclaimed by deadline: a userspace expiry queue fed by conn-state creation events retires one-shot flows (including kernel direct-offload QUIC flows) without waiting for a later packet or the janitor sweep.
- Pure kernel direct-offload UDP cache entries expire after 20 s and are rebuilt in place on the next packet.
- TPROXY accepted sockets share one client liveness policy with mixed listeners (60 s idle, 10 s x 3 keepalive, 120 s TCP_USER_TIMEOUT).
- A SOCKS5 `UDP ASSOCIATE` control connection clears the TCP keepalive when the association is established: the control channel carries no data by protocol, so a live association whose traffic all runs over UDP is no longer reaped after 90 s of keepalive silence. EOF/RST still ends the association at once, and its UDP flows retire on their own idle timeout.
- A UDP flow is kept alive by traffic in either direction: successful sends reset the idle timer alongside replies, so a one-way stream that keeps sending is no longer retired for lack of a reply. The 6 s timeout stays only for a single probe datagram with no reply; a flow that has seen a reply or sent a second datagram gets the 120 s idle timeout.
- SOCKS5 `UDP ASSOCIATE` sessions are keyed by client IP and UDP source port, so several associations from one client coexist (an association declaring an existing port replaces and closes the old one), and each association closes only the flows it owns, so an old association no longer retires a flow a newer one is using. At the 256-flow session cap the least recently active window record is evicted — releasing only its claim while the pooled flow stays alive to rejoin without redialing — instead of dropping the new datagram.
- The WAN egress eBPF classifier is split into tail-called TCP and UDP handlers so it fits the kernel verifier's 1M-instruction per-program limit on 6.12; the routing decision is evaluated once at the TC entry and carried to the tails through scratch.
- LAN ingress keeps the claimed `incarnation` in `claim_udp_preparing` when publishing UDP conn state, so new non-short-lived UDP flows on LAN ingress are no longer dropped with a stale or zero incarnation.

## [0.2.4-rc.1] - 2026-12-22

### Changed

- Point the embedded doona panel at v0.1.2 (4a2db359): restart button beside Reload, geodata update progress, and swapped dashboard cards.

### Added

- Native API `POST /api/v1/runtime/restart` gracefully shuts the process down so the service manager restarts it.

### Fixed

- Direct UDP DNS can recover without a restart when a WAN address change leaves the upstream socket unable to send.
- Geodata updates report downloading/applying progress with elapsed time, retry once when a CDN serves a file and checksum from different snapshots, and bound each download to 240 seconds.
- Import Hysteria2 share links with empty certificate pin placeholders.
- Keep NFQUEUE `DirectArmed` activation (`ArmDirect`, FIFO `NF_ACCEPT`, and grace-free `ActivateDirect`) inside a single backend write lock hold so competing backend writers, continuous UDP followers, or crossing the 3-second hold wall clock after arming no longer trigger fatal exits or livelock.
- Register NFQUEUE `Notify` waiters before checking state in `wait_armed`, `AdmissionGate::close_and_wait`, and `PendingUdpVerdicts::wait_empty`, batch pending flow and token retirements with blocking cleanup drain in `cancel_all`, and remove duplicate formatting from `NfqueueRuntimeFatal::Pending`.
- A share link with a malformed TLS certificate pin is dropped with a warning at parse time instead of stopping every node from being published; the link is never loaded without its pin.
- Registry admission and TLS preflight errors name the rejected node and the setting or TLS input class, without the value or file path.

## [0.2.3] - 2026-12-14

### Added

- Clash API `/proxies` node objects report `alive`, the TCP health state of the address families that have a probe or traffic result, so dashboards can tell a dead node from one showing its last successful delay.
- Native `/api/v1/connections` rows report the client's source MAC as `src_mac`, and listing and bulk close accept a `mac` filter.

### Changed

- Point the embedded doona panel at v0.1.1 (176b2ce2).
- Updated Cargo dependencies, including rusqlite 0.43 and jsonschema 0.64.
- Three consecutive real-traffic failures isolate a node in every domain; recovery is one successful health-check probe, and isolated nodes no longer show a stale latency.
- Shrink expanded TCP copy-relay buffers to 8 KiB after 60 seconds idle with writes flushed, and drop them on EOF before draining.
- Share BoringSSL contexts across DoT/DoH DNS and HTTP probes, cap the ECH discovery cache at 256 entries, shrink oversized TCP sniff negative-cache storage on prune, and add the opt-in `jemalloc-stats` Cargo feature.
- Bootstrap DNS UDP queries are retransmitted 400ms and 1.2s after the initial send when no matching response has arrived, so one lost datagram no longer stalls proxy-server resolution for the full query timeout.
- Validate inline `ech_config` and file-backed `ech_config_path` Base64 and RFC 9849 `ECHConfigList` wire syntax fail-closed (up to 65,537 decoded bytes) at node admission, file load, registry preflight, and QUIC client initialization; plaintext nodes outside QUIC, AnyTLS, and REALITY reject active ECH fields, QUIC and AnyTLS nodes with `tls: false` share TLS preflight and native offline-dependency validation with ordinary non-REALITY TCP TLS, and offline validation authorizes active `ech_config_path` entries only when actually used (excluding REALITY and inline-overridden paths).
- Preserve literal `+` in share-link ECH query parameters (`ech_config`, `echconfig`, `ech`), trim stored static values, accept static Base64 `ECHConfigList` values in `ech=<base64>`, and enforce `ech_config` > `echconfig` > `ech` precedence while rejecting empty values and conflicts with `ech=0`/`false`. Breaking: unrecognized share-link `ech=...` values (such as `ech=https://...` or `ech=name+https://...`) are now rejected fail-closed instead of being silently treated as disabled.
- Import Clash `ech-opts` (`enable`, `config`, `query-server-name`) and sing-box `tls.ech` (`enabled`, single `ECH CONFIGS` PEM `config`) in subscriptions, skipping malformed or unsupported ECH entries individually without rejecting healthy siblings.
- Ignore and negatively cache (5 minutes) malformed DNS HTTPS RR `ech` payloads during discovery, align QUIC ECH discovery with `uses_ech_discovery()` and `tls_server_name()`, and keep Chromium-fingerprint ECH GREASE enabled when a valid `ECHConfigList` offers no supported parameters.
- Optimize Hysteria2 UDP receive and send hot paths with zero-copy single-fragment datagram demux and defragmentation, single-lock receive state, and lazy fragmentation planning while keeping multi-fragment reassembly memory strictly bounded.
- Enable Linux UDP GSO `sendmsg` (capped at 16 segments and 65,507 bytes per batch with automatic single-packet fallback) and `recvmmsg` batching on Hysteria2 Salamander and port-hopping sockets, and avoid port-hopping lock overhead when hopping is disabled.

### Fixed

- Cap BBRv3 pacing rate and congestion window for the first 3 round trips, and bound controller-rate bursts by window/RTT (fork quinn 846b559d): the initial pacing rate derived from a 1ms-RTT assumption (~33 MB/s) no longer bursts small cellular buffers into handshake timeouts; the pacer's one-shot burst is also clamped to what the window and RTT allow (1 datagram on a cellular handshake, 10 on fast paths); after 3 rounds BBR paces from measured bandwidth exactly as upstream.
- Health-check probes of a cold session node now inherit the node's detour binding on the throwaway probe runtime, so session warm-up dials through the front instead of direct and no longer marks detour-only nodes dead.
- REALITY connections report client version 1.8.2, as sing-box and mihomo do, so servers that set `minClientVer` up to 1.8.2 accept them.
- SOCKS5 UDP flows with a QUIC SNI domain keep the SNI as their domain source instead of being relabeled as a client-supplied mapping.
- The UDP endpoint pool janitor now reclaims expired ready endpoints even while their driver still holds a reference, so the 30s NAT timeout actually frees idle endpoints instead of waiting for the 120s driver timeout.
- UDP endpoints that never receive a reply now retire after a short timeout instead of occupying the driver for the full 120s idle timeout.
- Clash accepts `disable-mtu-discovery: true` on TUIC and Juicity nodes, fixing the Hysteria2-only import error. The QUIC path MTU discovery toggle moved into the shared `QuicOptions`, so all three protocols honor the same setting in sing-box subscriptions, client records, and share links.
- QUIC connections to IP-addressed servers (for example a Hysteria2 node whose certificate carries an iPAddress SAN) no longer fail certificate verification; IP literals are verified against iPAddress SANs and are not sent as SNI.
- Ready-pool liveness checks now detect idle peer-closed TLS tunnels (such as TLS 1.3 Trojan connections left in `CLOSE-WAIT` behind unread post-handshake records) before reuse, preventing immediate connection resets on checkout.
- A plain `HONK_VERSION_OVERRIDE` version string is now honored instead of being silently dropped in favor of `git describe`.

### Security

- VMess AEAD body streams now stop with an error after 65,536 chunks instead of reusing an AES-GCM nonce.

### Internal

- UDP reply delivery is now sink-based: the endpoint driver and the shared-source reply path take a reply sink that is either the ordinary anyfrom reply socket or a SOCKS5 ASSOCIATE relay socket with SOCKS5 datagram wrapping.
- A SOCKS5 flow carries its relay socket on the UDP lease, so reply delivery skips anyfrom socket creation entirely.
- SOCKS5 UDP ASSOCIATE is now only a send/receive window: datagrams go through the shared UDP pipeline (QUIC SNI sniffing, routing, dialing, tracking) instead of the parallel per-target flow table, and closing the control connection retires the association's pool flows.
- The SOCKS5 UDP session row no longer shows one flow's rule, domain or byte counts: it carries only the association identity and the close action, and routing and bytes are shown on the per-flow rows.
- SOCKS5 UDP flows without kernel conn state no longer crash the process on admission or retirement: model flows admit through the shared admission check and retire userspace-only.
- The SOCKS5 UDP association no longer registers a session-level observation row: only per-flow rows from the shared pipeline appear in the panel, so no connection shows up with no rule and no bytes.
- Fix two connection-tracker tests to wait for the dial to complete before asserting the final proxy and chain values.
- Vision uplink padding tests now accept an inner ClientHello of 900 bytes or more, which production sends with only the short random padding, instead of assuming it always fits the long-padding range.

## [0.2.3-rc.1] - 2026-12-06

### Fixed

- MASQUE (HTTP/3) tunnels now wait for QUIC datagram buffer space instead of silently dropping the oldest queued packet when the buffer fills, so upload pressure no longer piles up in kernel socket buffers. The wait is raced against tunnel shutdown, so closing a tunnel never parks the shuttle.
- A dead node now closes the connections riding it instead of leaving them to time out: health-check death closes every tracked TCP/UDP connection on that node, so clients re-dial through a live node at once. MASQUE flows also fail fast the moment their tunnel's carrier dies, even before the node is judged dead.
- A MASQUE (HTTP/3) tunnel no longer silently drops full-size IP packets while QUIC path MTU discovery converges: oversized packets are fragmented to the path's current datagram budget and reassembled by the far end, instead of being dropped as too large.
- Concurrent dials through one MASQUE node no longer queue behind a single tunnel build: the first dial claims the build and the rest join it, and dials for other paths build in parallel.
- A MASQUE (HTTP/3) tunnel now runs BBR congestion control instead of quinn's Cubic default, matching Hysteria2: model-based pacing holds up on lossy cellular paths where Cubic's loss-driven backoff stalls the tunnel.
- Closing a connection while it is still dialling now interrupts the dial at once instead of waiting for the handshake (or its retry) to finish, and the close reports Closed rather than Failed.
- A TCP connection is now visible to the panel (and closable) from the moment dialling starts, not only after the dial succeeds: the tracker row is registered before the dial race and filled in with the winning node once the dial lands, so closing a dialling connection interrupts it at once.
- The HTTP health-check URL's DNS resolution is now bounded to 5s at startup instead of stalling startup when DNS hangs.
- The health-check loop now starts without awaiting UDP check DNS resolution: the target resolves lazily on the first health cycle under that cycle's deadline instead of stalling startup.
- The nfqueue netlink handshake no longer deadlocks when the kernel stays silent: the batch acknowledgement wait is bounded by a 3s timeout and accepts the kernel's batch-end echo, so a silent kernel degrades to "nfqueue unavailable" instead of hanging startup.
- Every core UDP socket now requests 8 MiB receive/send buffers like the QUIC sockets already did, instead of sitting at the 208 KiB kernel default and dropping datagrams under load (RcvbufErrors). A failed buffer request is now logged once instead of silently ignored.
- The MASQUE tunnel relay socket (`udp_via_tun`) requests the same 8 MiB buffers: it carries user traffic at line rate and was the last UDP socket still at the 208 KiB default, dropping datagrams under load on the gateway.
## [0.2.2] - 2026-12-05

### Fixed

- The real eBPF backend now starts on Linux 6.6.40 and newer instead of requiring 6.12.
- The nfqueue netlink handshake no longer deadlocks on Linux 6.6: the nftables batch acknowledgement is now bounded by a 3s timeout and accepts the kernel's batch-end echo (6.6 only returns BATCH_END, not one NLMSG_ERROR per inner message), so startup no longer hangs in prepare_epoch waiting for acknowledgements that never arrive.
- Trimmed the combined eBPF call-chain stack so the TC classifiers load on pre-6.12 kernels (512B limit).
- Split the WAN egress classifier into tail-called TCP/UDP handlers so it fits the pre-6.12 verifier instruction budget; the routing decision is evaluated at the TC entry and carried to the tail through scratch.
- The UDP receive trace now falls back to kprobe/kretprobe hooks when the kernel has no function tracer (common on router images), instead of staying unavailable.
- The WAN egress entry now evaluates routing for a UDP hit whose decision was never published (e.g. created by a reverse observation), instead of letting the tail apply a stale decision left in scratch by an earlier packet on the same CPU.
- Startup no longer stalls on UDP check DNS resolution: the health loop starts immediately and the check target resolves lazily on the first health cycle, so an unreachable DNS upstream cannot leave the engine stuck in Starting.
- Removed a leftover debug write that dumped the full verifier log to /tmp/honk_vlog.txt on TC program load failure (the 6.6 reference deleted it in its final state; the load error itself still propagates).
- Routing EXT attach failures now name the link target, and the routing test fixture asserts the two preloaded WAN egress tail programs.
- CI now runs the floor-kernel VM gate on Linux 6.6.163 as well (lane floor_66), alongside the existing 6.12 floor.
- The documented kernel floor is now Linux 6.6.40+ everywhere (guides, design docs, README, agent rules, feature comment, VM-test ignore strings); the lowest kernel verified so far is 6.6.122.
- Startup no longer stalls on the HTTP check URL DNS resolution either: resolving the default `https://www.gstatic.com/generate_204` hostname is now bounded to 5s, so a stalled resolver cannot hold the health loop (and the engine's Running phase) forever; on timeout the check URL keeps only its literal fallback IPs.
- A regression test now pins the WAN egress split's freplace placement: the routing slot is only reachable from the TC entry classifiers, never from the tail-call targets (a tail-call target cannot take an EXT link, CVE-2024-47794); this also documents that the split works on aya 0.16 and needs no rollback to 0.14.

## [0.2.2-rc.5] - 2026-12-04

### Changed

- Rebase the fork quinn onto Glassyiris/quinn `honk-0.11` rev d98acc02 (2026-11-22, the rev official honk uses), one month newer than the previous base 11f1de84. The three new upstream commits only add tracked-write / scatter-write stream APIs; pacing.rs is unchanged, so the pacer fix applies cleanly.
- Keep the pacer burst cap from fix/quic-initial-pacing on the new base: `optimal_capacity()` caps the burst at 10ms worth of the congestion window (never below one MTU), so a slow cellular path is not hit with a 10-datagram burst.

### Fixed

- Detour-fronted QUIC no longer drops datagrams larger than the 1452-byte send cap: a real edge sent a 1462-byte datagram that the adapter discarded, stalling the handshake until retransmit.

## [0.2.2-rc.4] - 2026-11-30

### Fixed

- The front-group refresh now measures with warm probes, so a fronted group's latency matches a manual warm probe and the node's own slow refresh instead of reporting the full dial-plus-TLS cost of a fresh connection.
- Group health now prefers a group's own observations over its members' node rows for the same transport, purpose, measurement and family, so a direct node latency no longer shadows the fronted latency shown for a fronted group; the direct value is only a fallback when the group has no fronted record.
- Nodes that belong to no group are now registered for health checks and covered by the latency sweep, so they show a latency (or unavailable) in the panel instead of a blank value; the periodic health check still only probes nodes that belong to a group.
- Invalid probe nodes now record an unavailable observation instead of keeping a stale latency.
- When check-URL refresh is locally refused, health checks keep the last resolved addresses unless literal fallbacks exist, and log a warning instead of silently freezing.
- A panicking probe task no longer stops the whole health loop.
- Health-check cycles now stop at a total deadline instead of running unbounded.
- Groups with a custom check URL are now probed even when no global check URL is configured.
- A locally refused probe no longer skips the other address family.
- The health cycle no longer writes group observations for a fronted group that has a custom check URL, so a direct dial cannot land in such a group's observations; the front-group refresh is their only automatic writer.
- An automatic health probe whose session warmup fails now records an unavailable observation for the node, so unreachable nodes show as unavailable in the panel instead of a blank latency.
- The full latency sweep now runs once at startup, so nodes that only belong to URLTest groups gain a latency record immediately after a restart instead of showing blank until one whole `latency_check_interval` (default 300s) has passed. Later sweeps keep the configured cadence.

## [0.2.2-rc.3] - 2026-11-29

### Fixed

- A node whose detour names its own group no longer fails config loading when the group can select another member, nested group, fallback, or detour outside the chain; the config loads and only a dial that keeps landing on chain nodes fails at the 4-hop cap.
- Member-based detour-cycle rejection is deferred while subscriptions are unexpanded and re-checked strictly once the assembled membership is rebuilt.
- A detour setup failure (empty front group, unbound detour, or depth cap) is charged to the rider again, so repeated failures demote it instead of demoting nobody.
- Hosts alias targets shaped like a mistyped IPv4 address (for example `192.0.2.x`) are rejected at load instead of silently becoming aliases.
- Nodes shared with any non-URLTest automatic group are now probed unconditionally every health cycle instead of being suspended while their groups are idle, so their latency stays fresh for comparison and switching.
- Periodic HTTP probes now ride a node's own `dialer-proxy` front, so nodes reachable only through their front are measured on their real path instead of recording unavailable every cycle.
- A new `global.latency_check_interval` (default `300s`, restart-required) sweeps every registered node on TCP regardless of suspension, and refreshes group observations for groups whose flows ride a front.
- Clash group delay no longer records a measurement taken through a group front into the node's latency history; the delay is still returned to the caller, and direct group measurements still record.
- A completed manual native probe now records into the node's latency history and the node list when the measurement is direct or rode only the node's own front; group-front measurements stay in group observations only, a dead node still needs two consecutive successes before its moving average moves, and manual-probe retention now survives a reload.
- REALITY nodes with an explicit `fp` once again retry a mask certificate with the opposite key shares, as in v0.2.1. This deliberately revises the v0.2.2-rc.2 design that withheld the retry from pinned fingerprints: a `fp=chrome` node retries X25519-only against a pre-MLKEM server, and a `fp=ios`/`safari`/`firefox` node retries hybrid against a server that requires the hybrid share.
- Non-compliant `subtag()` DNS rules no longer fail config load: they are dropped with a warning (`subtag-dns-condition`, `subtag-dns-action`, `subtag-dns-upstream-route` or `subtag-dns-regex`) and loading continues. A dropped rule no longer reports an unknown upstream for its target.

## [0.2.2-rc.2] - 2026-11-28

### Added

- `use_host` rule files support domain aliases: an A/AAAA query for an alias resolves its target through the whole pipeline, and the reply includes the CNAME chain and target records.
- DNS request rules accept `subtag(...)`, which resolves the server hosts of nodes from matching subscriptions through a chosen `-> direct` upstream (for example a provider's own DoH) instead of the bootstrap resolver. Each DNS generation precomputes host policy outcomes; native flow traces explicitly mark consumption of these decisions as incomplete evidence (`not_instrumented`).

### Changed

- Detour dial failures now name the failing hop: `detour hop 0 (socks-a): …` counts legs outward from the rider, so a dead front is visible in the error instead of hiding behind the rider's name. Failures are also attributed to that front in liveness tracking, not to the rider.
- Every leg of a detour dial shares one deadline: each leg waits at most `min(connect_timeout, time left on the dial)`, so a silent second hop fails on the shared deadline instead of burning its own full timeout.
- A detour that points back at itself (or cycles through other nodes) now fails fast at 4 hops with `detour depth exceeds 4` instead of descending until the dial timeout.
- Automatic geodata updates run daily at 03:00 local time, plus the existing random delay of up to an hour, instead of every 24 hours. A schedule stored with `interval_hours` keeps its interval.
- `assets.geodata` takes `auto_update`, `cron` and `checksum`, written into the stored geodata settings at startup like the download URLs and route.
- The native API's geodata `auto_update` accepts a `cron` expression in place of `interval_hours` and reports it in `cron`.
- Cron schedules skip nonexistent local times and use the first occurrence of a repeated time. Startup and API changes reject a schedule with no future occurrence in the local time zone; a later time-zone change is reported without dropping pending failure retries.
- Health checks pause for every idle group policy after `idle_timeout` (default 1800 seconds) without traffic. Automatic groups resume probing their direct members on the next selection while keeping unselected Selector branches suspended; a Selector's current TCP and UDP picks, manually pinned automatic-group members (including custom `check_url`), and non-builtin `final` nodes keep being probed and wake immediately on change, and idle automatic groups still recover when all members fail TCP, data UDP, or a custom `check_url`.
- The first selection after an idle group wakes no longer trusts pre-pause health: the picked member is raced against the group's next candidates instead of being dialed alone, until a fresh probe lands.
- Remove the test-only health helpers (`mark_group_active`, `set_selected_nodes`, `register_idle_group`); tests now use the production paths (`mark_group_active_slot`, `replace_selected_nodes`, `sync_idle_groups`).

### Fixed

- Group detours now screen UDP front carriers before dialing: a front that cannot hand the rider a working UDP transport (or rejects the target port) is skipped for the next member, and the dial fails fast with "detour could not carry UDP to …" instead of burning the dial timeout; protocols that cannot ride a group detour on UDP fail before dialing instead of inside it.
- A REALITY node with an explicit `fp` no longer switches key shares on a mask-certificate retry: the first attempt already sends the pinned fingerprint's hello, so a retry that swaps the hybrid share would send a hello the user never asked for. The mask-certificate error is returned instead. Nodes without `fp` keep the hybrid-first retry that falls back to classical X25519-only shares.
- The mask-certificate check now walks the error cause chain instead of only matching the outermost error type, so a wrapped mask-certificate error still triggers the retry where one applies.
- Shadowsocks can now ride a detour: its TCP handshake runs over the already-connected front stream instead of requiring a real socket, so a Shadowsocks node works as a group-detour member and through its own dialer-proxy. UDP through a group detour is still refused before dialing.
- Probes that time out while still dialing now record an unavailable observation instead of leaving the node latency blank; timeouts after the connection is up still record nothing.
- Load-time detour cycle rejection also follows a group's direct member nodes, so a cycle closed through a member (group → member → that member's detour → back to the group) is rejected at load instead of failing at dial time on the 4-hop cap; a group reached through a nested group or a fallback is expanded the same way as one named by a detour.
- A group detour naming a MASQUE node refuses a MASQUE rider at dial time on TCP and UDP instead of nesting tunnels; the node-target path now carries the rider protocol like the group-target path, and non-MASQUE combinations are unchanged.
- UDP detour legs now share the dial's deadline and hop count with the TCP legs: a nested UDP leg waits at most the time left on the dial and reports its own hop, instead of restarting the hop count and the deadline.
- A detour cycle over UDP now fails fast at 4 legs with `detour depth exceeds 4`, the same cap the TCP legs already had.
- The UDP detour pre-screen now skips Shadowsocks and SOCKS5 fronts that name their own detour, so a group falls through to the next member instead of failing the whole dial at the front's leaf refusal. A front naming `direct` is still eligible, like the leaf guards.
- Startup no longer aborts on a retained geodata schedule with no future occurrence in the local zone; it only warns and the update loop keeps its retry backoff. The API still rejects a newly submitted explicit cron with no future occurrence.
- Report a missing NFQUEUE subsystem as unavailable for the IPv6 bind as well as the IPv4 bind, so the startup warning names the missing `nfnetlink_queue` module instead of a raw `Invalid argument` error.
- Validate `qname()` regexes at config validation (`qname-dns-regex`) instead of failing at router construction, for request, legacy and response DNS rules alike.
- The splice relay now shares the copy relay's monotonic idle-drain deadline, so delayed polling no longer extends an idle drain; the DNS retry test that pinned successful retries not penalizing a Score candidate is restored.
- Validate traffic-routing `domain()` regexes at config validation (`domain-routing-regex`) instead of failing at router construction, for positive and negated matchers alike.
- Validate `subtag()` regexes at config validation (`subtag-dns-regex`) instead of failing at router construction, and stop splitting a `regex:` argument on a comma inside a `{n,m}` quantifier, `(...)` group or `[...]` character class, so unquoted comma regexes work in DNS `subtag()`/`qname()`, group filters and traffic-routing `domain()`.
- Shadowsocks and SOCKS5 nodes that name a `dialer-proxy` no longer dial UDP directly: their UDP dial is refused before any packet is sent, instead of silently bypassing the front. TCP already rode the front (or refused); UDP now fails closed the same way.
- Clash subscriptions coalesce equivalent Hysteria2 `ports`, `mport`, `port-hopping`, and `port_hopping` port-hopping aliases instead of dropping nodes that supply multiple aliases.
- Non-Linux builds of `honk-core` no longer compile `libsystemd` for daemon notifications.
- Held-first-packet UDP is no longer disabled at startup when the `nfnetlink_queue` module is built but not loaded, as on Debian 13: honk binds the queue and the kernel loads the module. When the module cannot be loaded, the startup warning says so.
- A `routing` line holding only a vertical tab is ignored with a warning instead of crashing the parser.
- The native API accepts provider names outside `[A-Za-z0-9_.-]`, such as `机场`, and writes them quoted.
- After a userspace TCP relay reads EOF, its 30-second idle timeout covers the final flush and write-side shutdown. Delayed polling no longer extends an idle drain. On timeout, the returned byte totals count only bytes accepted by the destination.
- Subscription connection and HTTP status failures name the selected node and group in the log. Classified fetch failures report their stage and available outbound attribution in native API provider `last_error.details`, including completed failures retained during shutdown; unusable subscription content reports `parse_failed`.
- XHTTP nodes now dial through a group detour instead of silently dropping it: a flow riding a group detour gets a private carrier session of its own, so it rides the named front and never shares a session with a flow on another path; a flow riding the node's own detour keeps the node's pooled carriers.
- XHTTP legs join the detour's shared deadline instead of resetting it: a carrier dial that runs out of the caller's remaining budget fails with the leg's hop tag, the same as every other transport.

### Security

- Update `url` to 2.5.9 for RUSTSEC-2026-0592, a stack overflow in `Url::origin()` on nested `blob:` URLs.

### Internal

- Pin the reload behavior for a bad hosts alias chain: the reload is rejected and the previous hosts snapshot keeps serving.
- Share one port-range grammar between `parse_port_hopping` and `port_hopping_ranges`; both decoders keep their own result shape and behavior.
- Pin the fallback for an unrecognised per-node TLS fingerprint: it behaves exactly like no fingerprint (global default, hybrid-first REALITY, mask-certificate retry allowed).
- Correct the recorded aya versions in AGENTS.md to userspace `aya` 0.16 and kernel-side `aya-ebpf` 0.3, matching the migration already present in the tree, and note the audited `Pod` payload rule.
- Name jemalloc as the shipped default allocator in the release guide.

## [0.2.2-rc.1] - 2026-11-22

### Added

- Per-node TLS fingerprint (`fp` share-link parameter): nodes store `tls_fingerprint` (`chrome`, `firefox`, `safari`, `ios`, `android`, `edge`), validated at parse and node validation; REALITY and TLS dials use it.
- TLS fingerprint profiles in the outbound stack: iOS/Safari and Firefox get their own cipher list, curves, signature algorithms and X25519-only key shares (no MLKEM hybrid, no Chrome ALPS/ECH grease); a node with an explicit non-Chromium `fp` leads its first REALITY attempt with X25519 only, so servers that reject the MLKEM hybrid group connect.
- Clash subscriptions now map `client-fingerprint` to the node's TLS fingerprint (the subscription's `fingerprint` key stays the certificate SHA256 pin); a node that only carries its fingerprint in the subscription no longer falls back to Chrome.
- QUIC (Hysteria2/TUIC/Juicity) now dials with the node's TLS fingerprint instead of the process-wide Chrome mode; MASQUE keeps its fixed plain profile.

### Changed

- Embedded doona updated to 0.1.1-rc.1 (node form offers a TLS fingerprint choice and a `headerType` choice; XHTTP ALPN accepts any list containing `h2`).

### Fixed

- XHTTP ALPN check accepts any list containing `h2` (was exactly `["h2"]`), so `alpn=h2,http/1.1` links import; lists without `h2` are still rejected, and duplicate entries are still rejected at admission.

## [0.2.1] - 2026-11-20

### Changed

- Bump the embedded doona panel to 0.1.0 (revision 60de171b), which lets manually added XHTTP nodes carry the five obfuscation padding fields.

### Fixed

- Clash and sing-box subscriptions import WebSocket upgrade headers other than `Host`, so nodes that require `ws-opts.headers.User-Agent` are no longer dropped. The headers participate in node identity and are sent on the upgrade.
- Direct and supplied-TCP WebSocket dials enforce the same header limits and reserved-name rules as subscription admission, before network I/O.
- sing-box keeps empty WebSocket header strings and rejects invalid or conflicting claims instead of silently dropping them.
- Structured node errors retain the actual transport or header field instead of being mislabeled as XHTTP errors.
- Clash WebSocket Host extraction retains its first-usable scalar and lazy fallback behavior while additional headers remain strictly checked.
- Subscription stream-normalization failures retain their canonical field alongside the original entry index, preserving transport context without exposing supplied header names or values.
- honk-core loads its eBPF programs on Linux 7.4 again; the 7.4 verifier rejected how packet headers were copied.
- Fronted QUIC connections stop dropping oversized handshake datagrams: the fronted UDP payload cap grows from 1350 to 1452 bytes, so a 1425-byte handshake flight from a real edge (e.g. Cloudflare) is delivered instead of discarded and the handshake no longer stalls.
- LAN self-protection checks stop misreporting rules that exclude or match DNS-over-TLS port 853: 853 now counts as a DNS port alongside 53, so a `!dport(53, 853)` direct rule confirms and a `dport(853)` block rule is correctly skipped instead of failing the check.
- Kernel route trace keeps decoding rule hits on large policies: the per-policy and retained rule-text dictionary budgets grow from 64 KiB / 1 MiB to 128 KiB / 2 MiB; an oversized dictionary previously turned kernel route tracing off, with a warning at startup and reload.
- Routing traces from the native API (`POST /api/v1/routing/trace`) no longer fail with `413 request_too_large` on larger policies; the step limit now covers the whole loaded policy.
- Plain-TLS dials send the WebSocket `Host` name as SNI when no explicit `sni` is set, so CDN-fronted nodes verify the distribution certificate instead of failing on the edge address.
- XHTTP nodes carrying Xray obfs padding claims (`xPaddingObfsMode`, `xPaddingMethod`, `xPaddingPlacement`, `xPaddingHeader`, `xPaddingKey`) import instead of being rejected as malformed, so edgetunnel XHTTP links work; the claims are stored but do not yet shape requests.
- XHTTP nodes with obfs padding configured now send the padding (queryInHeader, header, query or cookie placement) instead of the standard Referer padding, so edgetunnel-style endpoints that route on the padding header can be reached.
- Plain-TLS dials send the XHTTP `host` name as SNI when no explicit `sni` is set, so CDN-fronted XHTTP nodes verify the distribution certificate instead of failing on the edge address.

### Internal

- Fix the `needless_bool` Clippy finding in the generation task-failure check so the outbound gate passes with `owned-tasks` off.
- Bump the Rust toolchain pin from 1.99.1 to 1.100 and fix the `needless_range_loop` finding the new clippy reports in the reload tests.

## [0.2.0] - 2026-11-17

### Added

- A group's `detour` is a writable field over the API: a `PATCH` may set or clear it and the group's capabilities list it, so the panel can offer the picker instead of the operator editing the file by hand.
- Formal releases attach `.deb`, `.rpm` and Arch Linux packages for `x86_64` and `aarch64`, which install `honk-core`, `honk-core.service` and an example configuration.
- Formal releases attach the static musl full archive for `aarch64` beside `x86_64`, so ARM gateways run the same build.
- `masque://` share links now carry the parameters the node form writes: `network` (`h2`, or `h3`/`quic` for the QUIC carrier), `private-key`, `public-key`, `ip`, `ipv6`, `mtu`, `remote-dns-resolve` and `dns`, with `sni` / `insecure` handled by the shared TLS pass. Previously the parser read only the endpoint, so a hand-written or UI-generated MASQUE link arrived with no key material and no tunnel address.
- A MASQUE link enables TLS implicitly: the tunnel is always TLS, and a link that names no `security` must not end up dialling in the clear. An unknown `network` value keeps the protocol default rather than failing the node, and `h3` is accepted as another spelling of `quic`.
- A node may name the node it dials out through. A node written into the configuration carries it on its share link as `?dialer-proxy=front`; Clash subscriptions read `dialer-proxy`, and sing-box and JSON outbounds read `detour`. The stream protocols dial the path before TLS, and the QUIC protocols (Hysteria2, TUIC, Juicity) run over the framed UDP path the detour hands back instead of binding a socket of their own.
- A detour may name a policy group as well as a node. The group is resolved on each dial rather than when the generation is built, so the front follows the group's current choice: switching a selector, or a fallback failing over, moves the chain without a reload.
- `dialer-proxy` is now read from a share link written into the configuration, which is the one place an operator writes a node by hand. Previously only a subscription's nodes could name a detour.
- A policy group may carry a detour of its own, written as `detour:` in its block. Whatever member the group then picks is dialled through the node or group named, and reached on its own path when the group is not the one the flow came through — so the same node can be chained in one group and direct in another. The name is validated like a node's, and cycles through groups are refused at load.
- A group's detour is honoured by Trojan, VMess, SOCKS5 and VLESS. VLESS carries it on its plain stream path; its H2 and Cool paths refuse, because they put many flows on one tunnel the node keeps and a tunnel opened over some other path is not one this flow may join.
- A REALITY node may now be dialled through a detour. Its fallback handshake re-dials the same peer, and that re-dial goes through the detour too: sending it out of the real interface would leak the flow at the exact moment the handshake looks most suspicious. The direct re-dial is what happens when there is no detour.
- A group's detour also carries AnyTLS, Hysteria2, TUIC and Juicity. Each of them keeps sessions or connections that ride many flows at once, and the pooled ones belong to the path that opened them, so a detoured dial builds its own instead of borrowing: a handshake per connection rather than a carrier that belongs to another flow's path.
- MASQUE is carried too, which is the one that needed a change of shape rather than a new entry point. A MASQUE tunnel is the path: its carrier is the single connection to the endpoint that every flow on the node shares, so a flow told to ride a detour cannot use the tunnel that was opened over the node's own path. A node therefore keeps one tunnel per path instead of one in total, each with its own TUN device and its own default-route metric — one metric was the real obstacle, since a second tunnel sharing it would have overwritten the first's default route.
- A detour handed to a MASQUE tunnel is no longer dropped when the node names none of its own. The carrier was matched on the node's detour first and fell through to a direct dial otherwise, so a group's detour was silently ignored and the node went out of the real interface.
- A MASQUE node can now be latency-probed from the panel. The probe opens its own tunnel through an ephemeral runtime, and that tunnel takes a slot from a high range unique per probe rather than the node's own slot 0 — otherwise the probe's TUN device and default route would collide with the generation's and either fail to open or silently steal the generation's route. The panel's protocol table had been missing MASQUE, which hid the test button; both sides are corrected so a MASQUE node measures the latency the same way every other node does.
- VMess UDP through the protocol's command-UDP request (`0x02`): one association per destination, one AEAD body chunk per datagram in each direction. It is connected UDP, so a UDP flow over VMess works but is not a shared full-cone source.
- VMess follows the `network` field like Trojan: an explicit `network: tcp` keeps the node out of UDP selection, while an omitted value allows both TCP and UDP.

### Changed

- The shipped `honk-core` binary now allocates through jemalloc instead of mimalloc; `-stock` archives still use the system allocator.
- The `honk-core` Cargo feature formerly named `mimalloc` is now `jemalloc`; builds with `--no-default-features` keep the system allocator.
- Release downloads label the default allocator `jemalloc-*` instead of `mimalloc-*`.
- Removed the mimalloc-only `HONK_MI_COLLECT_SECS` and `MIMALLOC_PURGE_DELAY` environment variables and the worker idle-collection machinery they controlled.
- Runtime jemalloc options use `_RJEM_MALLOC_CONF`, not `MALLOC_CONF`: the crate prefixes jemalloc symbols and the environment variable with `_rjem_`.
- Add reloadable `global.shutdown_wait_connections` (default `false`). Set `true` to retain the previous five-second connection grace; mandatory cleanup and native HTTP shutdown are unchanged.
- The embedded doona UI now comes from this project's own doona fork, so its MASQUE latency-test fix ships with the binary instead of waiting for an upstream release.
- The embedded doona UI moves to 0.1.0-rc.8, which drops the negative DNS coverage entry now that honk no longer caches negative answers.

### Fixed

- AnyTLS nodes with `min_idle_session` above one now keep that many idle sessions open. The pool janitor previously reused the idle session it already had and never dialed the rest ([#260](https://github.com/daeuniverse/honk/issues/260)).
- Clash subscriptions that pin a server certificate with `fingerprint` now import it as `tls_pin_sha256` instead of failing the TLS handshake.
- Clash and mihomo VMess nodes that declare `udp: true` are imported with UDP enabled instead of being dropped. This fork implements VMess command-UDP, so the claim is honored (`network: tcp,udp`); `udp: false` still restricts the node to TCP.
- `POST /api/v1/nodes` accepts a share link whose `dialer-proxy` names an existing node or group again. The entry was validated as a document holding only itself, so every detour it named was unresolvable and the create failed with "node detour must name a node, a group or direct"; the entry now runs only the checks that stand on one entry, and the assembled configuration still resolves the references when it activates.
- Switching a chained proxy's front node now takes effect immediately for every protocol, without restarting honk. A reload reuses the runtime of a node whose own config did not change, but its detour binding belonged to the previous generation and could not be replaced, so the new front was ignored; bindings are now rebound (or cleared) on each generation. A MASQUE tunnel is a long-lived carrier opened once over whichever front the group then selected, and its cache was keyed only by group name, so every later flow kept riding the old member's connection; the cache now records the carrier node and rebuilds the tunnel — releasing the old TUN device — as soon as the front changes.
- DNS cache now stores only successful resolutions that yield an address. NXDOMAIN, SERVFAIL, NODATA, CNAME-only answers, rejected answers, and REFUSED synthetics are never cached and never evict an existing positive, so an expired positive keeps serving stale and the next query re-asks upstream.
- Removed the negative cache entirely, including its OpenAPI `negative` coverage and `entry_kinds` entries. Persisted rows without an address are skipped on restore.
- Detour dials now race every resolved address of the target server instead of dialling only the first one, matching direct dials. A dead first address no longer fails the dial, and a REALITY re-dial reuses the address the race already won instead of resolving again. This covers TCP detour dials, MASQUE h2/h3 tunnels, and QUIC nodes dialled through a detour; one raced dial selects a group front once, so a LoadBalance front is not advanced per address tried.
- A node whose detour is not bound in the running generation now fails its dial instead of leaving through the real interface as if nothing were configured.
- A node that names a detour is carried through it exactly once. MASQUE reads the same shared binding as every other protocol, so its own carrier no longer applies the path a second time.
- REALITY is refused on a detour, and so are Hysteria2 obfuscation and port hopping: each needs a socket of this node's own, so applying them through a detour would not do what the configuration asks.
- A detour that names a group is no longer discarded. It used to be dropped with a warning, on the grounds that nothing on the dial path could resolve a group, which meant a subscription carrying `dialer-proxy: <group>` silently configured nothing.
- A SOCKS5 or AnyTLS node that names a detour is now carried by it instead of ignoring it. Both dialled their own socket and never read the binding, so the traffic left through the real interface looking like an ordinary connection — the one thing a detour exists to rule out.
- A Shadowsocks node that names a detour now refuses the dial. Its ciphers are built around a real socket, so it cannot be carried; failing loudly is better than going direct without saying so.
- Bound each DNS cache shard's answer bytes to `max(entry capacity × 1 KiB, 65,535 bytes)`, evicting LRU entries when large answers fill the budget.
- Inline DNS cache insert/remove accounting in size-optimized builds.
- DNS upstreams that dial through a node which names `dialer-proxy` no longer fail with `detour ... is not bound in this generation`. The DNS runtime fork rebuilt every node runtime without the detour bindings, and since the fork is rebuilt on every boot, restarting did not help. The fork now carries the parent generation's bindings over.
- A group that draws its members from another group with `filter: group(X)` now inherits X's `detour:` when it names none of its own. Previously a group detour was looked up only on the group the flow hit, so every group referring to a chained group — `Proxy`, `Google`, `YouTube` and the rest in a typical split-routing config — used the same node as `Final` but dialled it directly, bypassing the front. `filter: group(X)` is a reference edge rather than a copied node list, so borrowing X's selection now also borrows how that selection leaves the machine.
- An explicit `detour:`, including `direct`, still wins; inheritance follows nested groups in declaration order and cannot loop. Because the lookup lives in `group_detour()`, TCP and UDP dials and the Clash/native delay probes all take the same front.
- A TCP health-check cooldown no longer skips a node's due UDP probe, and an emergency TCP probe no longer clears UDP cooldowns.
- Health-check cycles skip worker creation when both TCP and UDP probes are cooling down.
- A manual delay test on a node that names `dialer-proxy` now rides that front instead of failing with `detour ... is not bound`, matching what automatic probing already reported.
- MASQUE tunnels that a reused runtime kept from an earlier generation are reclaimed on reload, so their TUN devices and routes no longer linger until a restart. Flows hold a reference to the tunnel they ride, so reloading does not tear an active connection's device away.
- When NFQUEUE is unavailable at startup, configuration writes and reloads are no longer refused because `global.nfqueue_enable` needs a restart; the reloaded configuration keeps NFQUEUE disabled.
- A manual HTTP or DNS probe of a node that names its own front (dialer-proxy) now rides that front the way real flows do, instead of failing with a generic `probe_failed`; the DNS probe over UDP rides it too, and a failed probe attempt logs the actual cause.
- A node that names `dialer-proxy` no longer fails with `detour ... is not bound in this generation` right after a reload that added the detour: the connection pool still offered bare TCP sockets it had opened before, and the pooled path has no runtime to read the binding from. Nodes on a detour now skip the pools and dial through the generation that carries the binding.
- Group probes measure up to 10 members at once, so a slow member no longer leaves later members at `deadline`.
- Probe target resolution failures are logged with the host and DNS error instead of appearing only as `address_unavailable`.
- Probe targets fall back to bootstrap DNS when the running DNS configuration cannot answer, so `asis` routing no longer reports every probe as `address_unavailable`.
- A refused `--store db` start no longer leaves an empty state database, or its data directory, behind.
- A subscription that shares a node with another subscription now loads its other nodes; the shared node stays with the subscription that published it first.
- Retry failed subscription fetches with exponential backoff instead of waiting for the full refresh interval.
- A subscription that publishes an endpoint already written by hand in `config.dae` now loads: the hand-written node and the imported copy are two distinct outbounds instead of colliding on one node ID and rejecting the whole provider with `duplicate-node-id`.
- Two providers serving the same endpoint still share one identity, so the existing first-publisher-wins rule is unchanged.
- VLESS nodes imported from a subscription keep UDP enabled when the proxy omits `udp`, matching the same endpoint written as a local `node {}`. Only an explicit `udp: false` restricts the node, in both base64 share-link lists and mihomo/Clash YAML.
- Traffic on L3-typed interfaces whose driver still sends Ethernet frames (for example RAWIP cellular modems) is intercepted again.
- A UDP flow reaching a group that names `detour:` now dials through that front instead of the node's own path. The group detour was resolved only on the TCP dial path, so every UDP flow — QUIC/HTTP3, DNS-over-QUIC, UDP associates — silently left through the node's direct connection even while TCP traffic on the same group was chained.
- MASQUE, Hysteria2, TUIC, Juicity, Trojan and AnyTLS now carry a group's detour on UDP. A detoured flow builds its own tunnel, QUIC client or session instead of borrowing a pooled or shared-source carrier opened over another path, and a MASQUE UDP socket now keeps its tunnel alive so reload pruning cannot delete the device from under a live flow. Protocols that cannot carry a detour refuse the dial rather than quietly going direct.
- A VLESS node that names `dialer-proxy` now dials through it. The plain stream path ignored the node's own detour and every dial failed with `detour ... is not bound in this generation`; only a group's detour reached a VLESS member.
- Mask the rule expression, chain and start time in the partial connections view; the tracker fallbacks for those fields now only apply to the full detail view.

### Security

- Clear RUSTSEC-2026-0385 by locking `ctutils` to 0.4.7, so AES-GCM mask generation and `u128` comparisons use constant-time helpers.

### Internal

- Move the aya family to userspace `aya` 0.16, `aya-obj` 0.6, `aya-log` 0.4 and kernel-side `aya-ebpf` 0.3, adapting call sites to the new map, loader and TC context APIs while preserving programs, map names and shared binary layouts.
- Make shared payload padding explicit and restrict locked-value `Pod` implementations to the three audited payloads; reject stale BTF schemas without changing existing field offsets or map-value sizes.
- Fix the clippy findings the 1.99 toolchain reports with `-D warnings`: `is_multiple_of` for the rate-limited log counters, collapsed `if let` chains, `is_none_or` for the inbound-not match, a removed dead `FetchFailure` re-export, a single-element benchmark loop, and `&[b'x'; 64]` instead of `&vec![b'x'; 64]`.
- The quoted-name routing test drops the unreachable `RoutingOutbound` arm: the enum has only the `Simple` variant, so the test asserts on `as_str()` instead.
- The detour/QUIC tests follow the refactors they lagged behind: the QUIC client test reads the renamed `dial_endpoint`, the Hysteria2 test covers port-hopping refusal now that obfuscation rides a detour, and the packet-transport test expects wrong-source datagrams to be dropped; the tree is formatted with `cargo fmt`.
- Fix the stale native flow and netlink tests: the TCP close test now expects the row reclaimed at retirement admission, the UDP removal test asserts the tombstone is already reclaimed after a failed cleanup, and the netkit fallback test accepts EINVAL and ENOSYS as missing-driver signals.

## [0.1.0-beta.4] - 2026-10-30

### Added

- `ui: 'embedded-lite'` serves doona lite from the binary, and full builds embed doona 0.1.0-rc.4 with both editions. (#363)

### Changed

- Negative cache-hit outcome expiry uses the stored deadline, excluding preferred-family waits without reconstructing the deadline from a rounded TTL. Wire TTLs and routing behavior are unchanged. (#390)
- Clash `/stats.dns` reports DNS socket admission refusals and timeouts, proxy admission timeouts, and idle resources selected for pressure retirement, without per-query warnings. (#390)
- DNS UDP client admission now shares one process-wide budget across reloads; requests in retiring generations keep their permits until they finish instead of receiving a fresh quota each generation. (#390)
- Tests that replace the process-global bootstrap resolver run in an isolated child process. (#390)
- The lint gates compile the DNS benchmarks. (#390)

### Fixed

- WebSocket and gRPC nodes whose path or service name contains a space now connect instead of failing with "invalid uri character"; non-ASCII text is now normalized to percent-encoded UTF-8 ([#378](https://github.com/daeuniverse/honk/issues/378)). (#382)
- The standalone `dns.bind` UDP listener handles much higher concurrent query load. Up to four supervisors, bounded by the Tokio worker count, receive datagrams in batches of up to eight, and an answer that is ready on its first poll is sent without spawning a task. A recent cache hit with an unchanged address set skips the route-projection locks for up to one second, so its route may expire up to one second later than the cache entry. (#381)
- Sockets owned by upstream DNS use one bounded budget that persists across reloads. Under pressure, idle transports are reclaimed and a busy direct UDP upstream spreads over up to four sockets per address. A query whose upstream cannot obtain a socket is answered with `SERVFAIL`. (#381)
- Concurrent UDP DNS client queries per DNS generation are capped at `min(1536, MemTotal / 4 / 256 KiB)`, replacing the previous cap of at most 256, with a fallback of 1536 when `MemTotal` is unreadable. Above the cap, `dns.bind` answers `REFUSED` and transparent port-53 UDP drops the query. (#381)
- The startup descriptor-budget log replaces `dns_slow` with `dns_sockets` and `dns_udp_queries`. (#381)

### Internal

- Changelog entries come from per-PR fragments in `changes/`, and release notes list the released CHANGELOG section with the embedded doona version. (#364)
- The README follows the doona README layout, with a table of release builds and both kinds of web UI. (#364)
- CI path filters list only the files each lane reads, the release-script tests run on every PR, and the CI report shows unfinished runs as pending. (#364)

## [0.1.0-beta.3] - 2026-10-27

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.3), which list every change. Interface and VLAN handling changed for existing configurations: see the [migration guide](doc/migration/en/v0.1.0-beta.3.md).

### Changed

- honk plans and owns interface hooks per interface index, with type-aware framing and lazy reconciliation. (#352, #353)
- A missing or late interface no longer aborts startup, and TCX links follow device deletion and recreation. (#353)
- Per-device sysctl paths and the `interface_binding` degradation report interface setup failures explicitly.

### Fixed

- Bond interception and replies stay on the logical master, so active-backup failover keeps working while LAN bridge ports remain covered. (#354)
- VLAN-tagged and unsupported frames go to their own upper device. To manage a VLAN subnet, list the VLAN subinterface (for example `eth1.20`); a parent-only configuration no longer black-holes that subnet. (#355)

## [0.1.0-beta.2] - 2026-10-25

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.2), which list every change.

### Changed

- The per-source UDP new-flow budget is 1024/s per CPU.
- The UDP endpoint pool scales with RAM: a quarter of `MemTotal` at 64 KiB per endpoint, capped at 32,768.
- The 64 KiB UDP receive buffers moved out of endpoint and source task futures, cutting per-source and per-destination memory.
- BBRv3 is the default BBR for QUIC, and direct QUIC dials bind fresh sockets to recover from carrier loss.

### Fixed

- All client sources share one reply-socket pool per peer, so more than seven foreign peers no longer kill an ordinary full-cone endpoint or drop replies; flows that end by themselves are no longer fenced.

## [0.1.0-beta.1] - 2026-10-23

Summarised from the [release notes](https://github.com/daeuniverse/honk/releases/tag/v0.1.0-beta.1), which list every change. Configuration moved since `v0.0.1.beta.84`: see the [migration guide](doc/migration/en/v0.1.0-beta.1.md).

### Added

- The opt-in native API (`native-api`) serves authenticated HTTP and SSE over runtime, sources, DNS, probes and lifecycle, and `native-ui` embeds the web UI. The Clash API remains the default.

### Changed

- AnyTLS uses eight carriers per node, a 1 MiB per-session write budget and single-copy frame serialization, raising upload throughput and lowering CPU and new-stream latency.
- Release archives are split by API (`full`, `clash-api`, `native-api`) and ship with `SHA256SUMS` and build provenance.
- Runtime state lives in `<data_dir>/state/honk.db`, `cache_file.enabled` changed meaning, and download defaults moved to the new `assets` block.

### Fixed

- A cancelled AnyTLS write no longer sends a payload the caller never accepted, and a spread re-election no longer fails a healthy pool or trips its dial breaker.
- OpenWrt kernels start from their external BTF.
- Shared UDP sources survive malformed SOCKS5, Trojan and Juicity datagrams.
- QUIC session tickets honour `skip_cert_verify`, and a reload restores warm carriers and probes.

[Unreleased]: https://github.com/daeuniverse/honk/compare/v0.2.5...HEAD
[0.2.5]: https://github.com/daeuniverse/honk/compare/v0.2.5-rc.3...v0.2.5
[0.2.5-rc.3]: https://github.com/daeuniverse/honk/compare/v0.2.5-rc.2...v0.2.5-rc.3
[0.2.5-rc.2]: https://github.com/daeuniverse/honk/compare/v0.2.5-rc.1...v0.2.5-rc.2
[0.2.5-rc.1]: https://github.com/daeuniverse/honk/compare/v0.2.4...v0.2.5-rc.1
[0.2.4]: https://github.com/daeuniverse/honk/compare/v0.2.4-rc.3...v0.2.4
[0.2.4-rc.3]: https://github.com/daeuniverse/honk/compare/v0.2.4-rc.2...v0.2.4-rc.3
[0.2.4-rc.2]: https://github.com/daeuniverse/honk/compare/v0.2.4-rc.1...v0.2.4-rc.2
[0.2.4-rc.1]: https://github.com/daeuniverse/honk/compare/v0.2.3...v0.2.4-rc.1
[0.2.3]: https://github.com/daeuniverse/honk/compare/v0.2.3-rc.1...v0.2.3
[0.2.3-rc.1]: https://github.com/daeuniverse/honk/compare/v0.2.2-rc.5...v0.2.3-rc.1
[0.2.2]: https://github.com/daeuniverse/honk/compare/v0.2.2-rc.5...v0.2.2
[0.2.2-rc.5]: https://github.com/daeuniverse/honk/compare/v0.2.2-rc.4...v0.2.2-rc.5
[0.2.2-rc.4]: https://github.com/daeuniverse/honk/compare/v0.2.2-rc.3...v0.2.2-rc.4
[0.2.2-rc.3]: https://github.com/daeuniverse/honk/compare/v0.2.2-rc.2...v0.2.2-rc.3
[0.2.2-rc.2]: https://github.com/daeuniverse/honk/compare/v0.2.2-rc.1...v0.2.2-rc.2
[0.2.2-rc.1]: https://github.com/daeuniverse/honk/compare/v0.2.1...v0.2.2-rc.1
[0.2.1]: https://github.com/daeuniverse/honk/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.4...v0.2.0
[0.1.0-beta.4]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/daeuniverse/honk/compare/v0.1.0-beta.1...v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/daeuniverse/honk/compare/v0.0.1.beta.84...v0.1.0-beta.1

