Fixed

- Split the WAN egress classifier into tail-called TCP/UDP handlers so it fits the kernel verifier's per-program instruction budget on 6.12; the routing decision is evaluated once at the TC entry and carried to the tail through scratch.
