Fixed

- Detour-fronted QUIC no longer drops datagrams larger than the 1452-byte send cap: a real edge sent a 1462-byte datagram that the adapter discarded, stalling the handshake until retransmit.
