Internal

- UDP reply delivery is now sink-based: the endpoint driver and the shared-source reply path take a reply sink that is either the ordinary anyfrom reply socket or a SOCKS5 ASSOCIATE relay socket with SOCKS5 datagram wrapping.
- A SOCKS5 flow carries its relay socket on the UDP lease, so reply delivery skips anyfrom socket creation entirely.
- SOCKS5 UDP ASSOCIATE is now only a send/receive window: datagrams go through the shared UDP pipeline (QUIC SNI sniffing, routing, dialing, tracking) instead of the parallel per-target flow table, and closing the control connection retires the association's pool flows.
- The SOCKS5 UDP session row no longer shows one flow's rule, domain or byte counts: it carries only the association identity and the close action, and routing and bytes are shown on the per-flow rows.
- SOCKS5 UDP flows without kernel conn state no longer crash the process on admission or retirement: model flows admit through the shared admission check and retire userspace-only.
- The SOCKS5 UDP association no longer registers a session-level observation row: only per-flow rows from the shared pipeline appear in the panel, so no connection shows up with no rule and no bytes.
