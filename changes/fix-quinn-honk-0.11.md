Changed
- Rebase the fork quinn onto Glassyiris/quinn `honk-0.11` rev d98acc02 (2026-11-22, the rev official honk uses), one month newer than the previous base 11f1de84. The three new upstream commits only add tracked-write / scatter-write stream APIs; pacing.rs is unchanged, so the pacer fix applies cleanly.
- Keep the pacer burst cap from fix/quic-initial-pacing on the new base: `optimal_capacity()` caps the burst at 10ms worth of the congestion window (never below one MTU), so a slow cellular path is not hit with a 10-datagram burst.
