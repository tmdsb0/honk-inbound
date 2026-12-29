use crate::ctx::raw_skb;
use crate::maps::PARSE_CTX_MAP;
use aya_ebpf::{
    bindings::{__be16, __be32, bpf_hdr_start_off::BPF_HDR_START_NET},
    programs::TcContext,
};
use aya_ebpf_bindings::helpers::{bpf_skb_load_bytes, bpf_skb_load_bytes_relative};
use core::{ffi::c_long, mem, ptr};
use honk_ebpf_common::{Tuples, conn::ParseTransportCtx, dae_ip::In6Addr};
use network_types::{
    eth::EthHdr,
    icmp::Icmpv6Hdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

pub const PARSE_FRAGMENT: i32 = 2;
/// Fast-path pull size.  256 bytes covers Ethernet (14) + IPv6 (40) +
/// extension headers (up to ~120) + large TCP options (up to 40).
/// Previously 128 was too small for real-world IPv6 + TCP option combos,
/// causing unnecessary slow-path fallback.
pub const HEADER_PULL_SIZE: u32 = 256;
pub const ETH_HLEN: u32 = 14;
pub const VLAN_VID_MASK: u32 = 0x0fff;
pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const IPPROTO_NONE: u8 = 59;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const IPPROTO_HOPOPTS: u8 = 0;
pub const IPPROTO_ROUTING: u8 = 43;
pub const IPPROTO_FRAGMENT: u8 = 44;
pub const IPPROTO_DSTOPTS: u8 = 60;
/// IPv6 extension headers the walk accepts before giving up, as in the 6.12
/// original. The bound must stay a constant: a 6.6 workaround once made the
/// trip count runtime-opaque so the walk would merge into one verifier state,
/// but 6.6 rejects a back edge whose state is unchanged precisely because an
/// unchanged back edge means the loop cannot terminate ("infinite loop
/// detected"). An exact counter is what makes termination provable.
pub const IPV6_MAX_EXTENSIONS: usize = 8;

/// Zero a parse-scratch region in u64 chunks (`bytes` any size). Two 6.6
/// verifier hazards live here:
///   1. A byte-granular bulk store compiles to a byte loop whose
///      per-iteration map offsets each become a distinct verifier state.
///   2. Even hand-chunked plain constant-zero stores get RE-merged by LLVM's
///      MergeConsecutiveStores back into a `memset` call (measured: the 15
///      u64 stores of the whole-scratch zero came back as memset(120), a
///      120-iteration byte loop in the hottest parse path). Volatile stores
///      cannot be merged or reordered away, and each unrolls to a single
///      fixed-offset insn, keeping the verifier state count flat.
/// The targets are per-cpu map values, so volatile costs no stack frame.
#[inline(always)]
unsafe fn zero_parse_chunks(ptr: *mut u8, bytes: usize) {
    let d = ptr as *mut u64;
    let words = bytes / 8;
    let mut i = 0;
    while i < words {
        d.add(i).write_volatile(0);
        i += 1;
    }
    let mut off = words * 8;
    if bytes - off >= 4 {
        ((d as *mut u8).add(off) as *mut u32).write_volatile(0);
        off += 4;
    }
    if bytes - off >= 2 {
        ((d as *mut u8).add(off) as *mut u16).write_volatile(0);
        off += 2;
    }
    if bytes > off {
        (d as *mut u8).add(off).write_volatile(0);
    }
}

/// Copy a packet header in u64 chunks (`bytes` any size). A byte-wise
/// `ptr::read` walks the packet at per-byte offsets — each a distinct
/// verifier state on 6.6 — while chunked words keep the state count flat.
/// Unaligned packet words are permitted by the x86_64 JIT.
#[inline(always)]
unsafe fn copy_packet_chunks(dst: *mut u8, src: *const u8, bytes: usize) {
    let d = dst as *mut u64;
    let s = src as *const u64;
    let words = bytes / 8;
    let mut i = 0;
    while i < words {
        d.add(i).write_unaligned(s.add(i).read_unaligned());
        i += 1;
    }
    let mut off = words * 8;
    if bytes - off >= 4 {
        ((d as *mut u8).add(off) as *mut u32)
            .write_unaligned(((s as *const u8).add(off) as *const u32).read_unaligned());
        off += 4;
    }
    if bytes - off >= 2 {
        ((d as *mut u8).add(off) as *mut u16)
            .write_unaligned(((s as *const u8).add(off) as *const u16).read_unaligned());
        off += 2;
    }
    if bytes > off {
        (d as *mut u8).add(off).write_unaligned((s as *const u8).add(off).read());
    }
}

/// True for IPv6 extension headers (hop-by-hop, routing, fragment, destination options).
#[inline(always)]
pub fn is_extension_header(nexthdr: u8) -> bool {
    matches!(
        nexthdr,
        IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_FRAGMENT | IPPROTO_DSTOPTS
    )
}

#[inline(always)]
pub fn ipv6_optlen(hdr_ext_len: u8) -> u32 {
    (hdr_ext_len as u32 + 1) * 8
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FragHdr {
    pub nexthdr: u8,
    pub reserved: u8,
    pub frag_off: __be16,
    pub identification: __be32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParsedPacket {
    pub ethh: EthHdr,
    pub tuples: Tuples,
    pub tcph: TcpHdr,
    pub udph: UdpHdr,
    pub l4proto: u8,
    pub listener_l4proto: u8,
    pub is_fragmented: u8,
    pub routing_input: honk_ebpf_common::RoutingInput,
    pub route_witness: honk_ebpf_common::KernelRouteWitness,
    /// Routing generation of the decision computed at the TC entry. Carried
    /// across the WAN egress tail call so the tail can stamp it on the handoff
    /// without recomputing the policy (the tail is a tail-call target and
    /// cannot host the freplace slot on Linux 7.2+, CVE-2024-47794).
    pub routing_generation: u64,
    pub trace_id: u32,
    pub frag_id: u32,
    pub incarnation: u64,
    /// Non-zero when the TC entry already evaluated the routing policy and
    /// stored the decision in `route_witness.output.decision`. The tail reads
    /// it instead of calling the slot itself.
    pub routing_computed: u8,
}

/// Malformed packet: invalid header, bad length, too many extension headers.
/// Maps to -EFAULT (14) — drop the packet.
pub const ERR_MALFORMED: c_long = -14;

/// Fast path could not pull enough data; fall back to slow path.
pub const ERR_FALLBACK: c_long = -1;

/// Non-initial IP fragment that lacks L4 header; pass through for kernel reassembly.
pub const ERR_FRAGMENT: c_long = -2;

/// Unsupported L4 protocol; pass through to kernel stack.
pub const ERR_UNKNOWN_PROTO: c_long = -3;

/// Unsupported packet type (not IP); pass through.
pub const PASS_UNSUPPORTED: c_long = 1;

/// Parsed ICMPv6 Redirect; egress suppresses it when locally originated.
pub const PASS_NDP_REDIRECT: c_long = 3;

/// Link-header length for a program bound to a link whose type declares none.
/// A device set up as Ethernet and then retyped (e.g. to `ARPHRD_RAWIP`) still
/// carries an Ethernet header, so trust the kernel's network-header position,
/// never packet contents alone.
#[inline(always)]
pub fn l3_link_h_len(ctx: &TcContext) -> u32 {
    let (data, data_end) = (ctx.data(), ctx.data_end());
    let head = (data_end - data) as u32;
    // ponytail: a linear head outside 15..=65550 bytes keeps bare-IP parsing; pull first if such Ethernet frames appear.
    if !(ETH_HLEN + 1..=ETH_HLEN + 1 + 0xffff).contains(&head)
        || data + mem::size_of::<EthHdr>() > data_end
    {
        return 0;
    }
    // An AF_PACKET reservation of 14 bytes (e.g. on an L3 bond) can still hold bare IP,
    // so bytes 12-13 must match the protocol. Checked first: a packet read rejects
    // ordinary bare IP without a call or helper.
    if unsafe { (*(data as *const EthHdr)).ether_type } != ctx.skb.protocol() as u16 {
        return 0;
    }
    network_header_at_eth_hlen(ctx, head)
}

// The helper reads only up to the linear tail, so at one offset a 1-byte read
// succeeds iff the network header is at most 14 bytes in and a 2-byte read
// fails iff it is at least 14 bytes in.
// #[inline(never)]: keeps the probe buffer out of the classifiers' combined stack.
#[inline(never)]
fn network_header_at_eth_hlen(ctx: &TcContext, head: u32) -> u32 {
    let skb = raw_skb(ctx) as *const _;
    let offset = head - ETH_HLEN - 1;
    let mut bytes = [0u8; 2];
    let to = bytes.as_mut_ptr() as *mut _;
    if unsafe { bpf_skb_load_bytes_relative(skb, offset, to, 1, BPF_HDR_START_NET) } != 0
        || unsafe { bpf_skb_load_bytes_relative(skb, offset, to, 2, BPF_HDR_START_NET) } == 0
    {
        return 0;
    }
    ETH_HLEN
}

/// True when an Ethernet frame still carries a non-zero-VID tag (hwaccel
/// `vlan_tci`, cleared by `vlan_do_receive` before the VLAN device's own TC).
/// Redirecting it into daens would drop it as OTHERHOST, so the VLAN device
/// must classify it instead. VID 0 priority tags are delivered normally.
#[inline(always)]
pub fn is_vlan_tagged(ctx: &TcContext, link_h_len: u32) -> bool {
    link_h_len == ETH_HLEN && unsafe { (*raw_skb(ctx)).vlan_tci } & VLAN_VID_MASK != 0
}

/// Destinations that must never enter routing/conntrack: L2
/// broadcast/multicast, IPv4 limited broadcast + multicast + 0.0.0.0, IPv6
/// multicast. DHCP, mDNS, SSDP and LLMNR ride these — routing them through
/// the proxy breaks LAN service discovery (and DHCP leases on OpenWrt).
/// The L2 check (I/G bit) needs no netmask math and covers subnet-directed
/// broadcasts for free.
#[inline(always)]
pub fn dst_is_special(pkt: &ParsedPacket, link_h_len: u32) -> bool {
    if link_h_len == ETH_HLEN && pkt.ethh.dst_addr[0] & 1 != 0 {
        return true;
    }
    let dst = &pkt.tuples.five.dst_ip;
    if dst.is_v4_mapped() {
        let ip = u32::from_be(unsafe { dst.u6_addr32[3] });
        // 0.0.0.0 / 255.255.255.255 / 224.0.0.0/4
        ip == 0 || ip == 0xFFFFFFFF || (ip & 0xF0000000) == 0xE0000000
    } else {
        // ff00::/8
        (unsafe { dst.u6_addr8[0] }) == 0xFF
    }
}

/// Proxy preliminaries need a userspace domain decision only for QUIC long headers.
#[inline(always)]
pub fn udp_has_quic_long_header(ctx: &TcContext, link_h_len: u32, pkt: &ParsedPacket) -> bool {
    if pkt.l4proto != IPPROTO_UDP {
        return false;
    }

    let skb = raw_skb(ctx) as *mut _;
    let mut offset = link_h_len;
    let mut nexthdr = IPPROTO_UDP;

    if pkt.ethh.ether_type == ETH_P_IP.to_be() {
        let mut version_ihl = 0u8;
        if unsafe { bpf_skb_load_bytes(skb, offset, &mut version_ihl as *mut u8 as *mut _, 1) } != 0
        {
            return false;
        }
        let ihl = ((version_ihl & 0x0f) as u32) * 4;
        if ihl < 20 {
            return false;
        }
        offset += ihl;
    } else if pkt.ethh.ether_type == ETH_P_IPV6.to_be() {
        if unsafe { bpf_skb_load_bytes(skb, offset + 6, &mut nexthdr as *mut u8 as *mut _, 1) } != 0
        {
            return false;
        }
        offset += mem::size_of::<Ipv6Hdr>() as u32;

        // Same constant-bounded walk as parse_fast (see the note there).
        for _ in 0..IPV6_MAX_EXTENSIONS {
            if nexthdr == IPPROTO_UDP {
                break;
            }
            if nexthdr == IPPROTO_FRAGMENT {
                let mut fragment: FragHdr = unsafe { mem::zeroed() };
                if unsafe {
                    bpf_skb_load_bytes(
                        skb,
                        offset,
                        &mut fragment as *mut FragHdr as *mut _,
                        mem::size_of::<FragHdr>() as u32,
                    )
                } != 0
                {
                    return false;
                }
                nexthdr = fragment.nexthdr;
                offset += mem::size_of::<FragHdr>() as u32;
                continue;
            }
            if !is_extension_header(nexthdr) {
                return false;
            }
            let mut extension = [0u8; 2];
            if unsafe {
                bpf_skb_load_bytes(
                    skb,
                    offset,
                    extension.as_mut_ptr() as *mut _,
                    extension.len() as u32,
                )
            } != 0
            {
                return false;
            }
            nexthdr = extension[0];
            offset += ipv6_optlen(extension[1]);
        }
        if nexthdr != IPPROTO_UDP {
            return false;
        }
    } else {
        return false;
    }

    let mut first = 0u8;
    if unsafe {
        bpf_skb_load_bytes(
            skb,
            offset + mem::size_of::<UdpHdr>() as u32,
            &mut first as *mut u8 as *mut _,
            1,
        )
    } != 0
    {
        return false;
    }
    first & 0x80 != 0
}

trait ParseTransportExt {
    fn parse_fast(&mut self, ctx: &TcContext, link_h_len: u32) -> Result<(), c_long>;
    fn parse_slow(&mut self, ctx: &TcContext, link_h_len: u32) -> Result<(), c_long>;
    fn parse(&mut self, ctx: &TcContext, link_h_len: u32) -> Result<(), c_long>;
    fn fill_tuples(&self, tuples: &mut Tuples);
}

impl ParseTransportExt for ParseTransportCtx {
    #[inline(always)]
    fn parse_slow(&mut self, ctx: &TcContext, link_h_len: u32) -> Result<(), c_long> {
        let skb_ptr = raw_skb(ctx) as *mut _;
        let mut offset = 0u32;
        let mut ret: c_long;

        if link_h_len == ETH_HLEN {
            ret = unsafe {
                bpf_skb_load_bytes(
                    skb_ptr,
                    offset,
                    &mut self.ethh as *mut _ as *mut _,
                    mem::size_of::<EthHdr>() as u32,
                )
            };
            if ret != 0 {
                return Err(PASS_UNSUPPORTED);
            }
            offset += mem::size_of::<EthHdr>() as u32;
        } else {
            unsafe { zero_parse_chunks(&mut self.ethh as *mut _ as *mut u8, mem::size_of::<EthHdr>()) };
            self.ethh.ether_type = ctx.skb.protocol() as u16;
        }

        self.ihl = 0;
        self.l4proto = 0;
        self.listener_l4proto = 0;
        self.is_fragmented = 0;
        unsafe {
            zero_parse_chunks(&mut self.iph as *mut _ as *mut u8, mem::size_of::<Ipv4Hdr>());
            zero_parse_chunks(&mut self.ipv6h as *mut _ as *mut u8, mem::size_of::<Ipv6Hdr>());
            zero_parse_chunks(&mut self.icmp6h as *mut _ as *mut u8, mem::size_of::<Icmpv6Hdr>());
            zero_parse_chunks(&mut self.tcph as *mut _ as *mut u8, mem::size_of::<TcpHdr>());
            zero_parse_chunks(&mut self.udph as *mut _ as *mut u8, mem::size_of::<UdpHdr>());
        }

        if self.ethh.ether_type == ETH_P_IP.to_be() {
            ret = unsafe {
                bpf_skb_load_bytes(
                    skb_ptr,
                    offset,
                    &mut self.iph as *mut _ as *mut _,
                    mem::size_of::<Ipv4Hdr>() as u32,
                )
            };
            if ret != 0 {
                return Err(ERR_MALFORMED);
            }
            if self.iph.ihl() < 20 {
                return Err(ERR_MALFORMED);
            }
            self.ihl = self.iph.ihl();
            self.l4proto = self.iph.proto;

            let frag_off = u16::from_be_bytes(self.iph.frags);
            self.is_fragmented = ((frag_off & 0x2000) != 0) as u8;
            self.frag_id = u16::from_be_bytes(self.iph.id) as u32;
            if frag_off & 0x1FFF != 0 {
                return Err(PARSE_FRAGMENT as c_long);
            }

            offset += self.iph.ihl() as u32;

            match self.iph.proto {
                IPPROTO_TCP => {
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.tcph as *mut _ as *mut _,
                            mem::size_of::<TcpHdr>() as u32,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                IPPROTO_UDP => {
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.udph as *mut _ as *mut _,
                            mem::size_of::<UdpHdr>() as u32,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    self.listener_l4proto = IPPROTO_UDP;
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
            return Ok(());
        }

        if self.ethh.ether_type == ETH_P_IPV6.to_be() {
            ret = unsafe {
                bpf_skb_load_bytes(
                    skb_ptr,
                    offset,
                    &mut self.ipv6h as *mut _ as *mut _,
                    mem::size_of::<Ipv6Hdr>() as u32,
                )
            };
            if ret != 0 {
                return Err(ERR_MALFORMED);
            }

            offset += mem::size_of::<Ipv6Hdr>() as u32;
            self.ihl = (mem::size_of::<Ipv6Hdr>() / 4) as u8;
            let mut nexthdr = self.ipv6h.next_hdr;

            // Same constant-bounded walk as parse_fast (see the note there):
            // an opaque trip count trips 6.6's infinite-loop check.
            for _ in 0..IPV6_MAX_EXTENSIONS {
                if nexthdr == IPPROTO_NONE {
                    return Err(ERR_MALFORMED);
                }
                if nexthdr == IPPROTO_FRAGMENT {
                    let mut fragh: FragHdr = unsafe { mem::zeroed() };
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut fragh as *mut _ as *mut _,
                            mem::size_of::<FragHdr>() as u32,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    nexthdr = fragh.nexthdr;
                    self.l4proto = nexthdr;
                    self.frag_id = u32::from_be(fragh.identification);
                    offset += mem::size_of::<FragHdr>() as u32;
                    let frag_off = u16::from_be(fragh.frag_off);
                    self.is_fragmented |= (frag_off & 0x0001) as u8;
                    if frag_off & 0xFFF8 != 0 {
                        return Err(PARSE_FRAGMENT as c_long);
                    }
                    continue;
                }

                if !is_extension_header(nexthdr) {
                    break;
                }

                {
                    let mut next = 0u8;
                    ret = unsafe {
                        bpf_skb_load_bytes(skb_ptr, offset, &mut next as *mut _ as *mut _, 1)
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    let mut hdr_ext_len = 0u8;
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset + 1,
                            &mut hdr_ext_len as *mut _ as *mut _,
                            1,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    nexthdr = next;
                    offset += ipv6_optlen(hdr_ext_len);
                    self.l4proto = nexthdr;
                }
            }

            if is_extension_header(nexthdr) {
                return Err(ERR_MALFORMED);
            }

            self.l4proto = nexthdr;
            match nexthdr {
                IPPROTO_TCP => {
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.tcph as *mut _ as *mut _,
                            mem::size_of::<TcpHdr>() as u32,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                IPPROTO_UDP => {
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.udph as *mut _ as *mut _,
                            mem::size_of::<UdpHdr>() as u32,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                    self.listener_l4proto = IPPROTO_UDP;
                }
                IPPROTO_ICMPV6 => {
                    ret = unsafe {
                        bpf_skb_load_bytes(
                            skb_ptr,
                            offset,
                            &mut self.icmp6h as *mut _ as *mut _,
                            mem::size_of::<Icmpv6Hdr>() as u32,
                        )
                    };
                    if ret != 0 {
                        return Err(ERR_MALFORMED);
                    }
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
            return Ok(());
        }

        Err(PASS_UNSUPPORTED)
    }

    #[inline(always)]
    fn parse_fast(&mut self, ctx: &TcContext, link_h_len: u32) -> Result<(), c_long> {
        if ctx.pull_data(HEADER_PULL_SIZE).is_err() {
            return Err(ERR_FALLBACK);
        }

        let data = ctx.data() as *const u8;
        let data_end = ctx.data_end() as *const u8;
        let mut offset = 0u32;

        unsafe { zero_parse_chunks(self as *mut _ as *mut u8, mem::size_of::<ParseTransportCtx>()) };

        if link_h_len == ETH_HLEN {
            let eth_ptr = data as *const EthHdr;
            if unsafe { data.add(mem::size_of::<EthHdr>()) } > data_end {
                return Err(ERR_FALLBACK);
            }
            let eth = unsafe { &*eth_ptr };
            self.ethh.ether_type = eth.ether_type;
            self.ethh.dst_addr.copy_from_slice(&eth.dst_addr);
            self.ethh.src_addr.copy_from_slice(&eth.src_addr);
            offset += mem::size_of::<EthHdr>() as u32;
        } else {
            self.ethh.ether_type = ctx.skb.protocol() as u16;
        }

        if self.ethh.ether_type == ETH_P_IP.to_be() {
            let iph_ptr = unsafe { data.add(offset as usize) as *const Ipv4Hdr };
            if unsafe { data.add(offset as usize + mem::size_of::<Ipv4Hdr>()) } > data_end {
                return Err(ERR_FALLBACK);
            }
            let iph = unsafe { &*iph_ptr };
            if iph.ihl() < 20 {
                return Err(ERR_MALFORMED);
            }

            // Deep-copy the entire IP header struct to preserve bitfield fields
            // that cannot be assigned field-by-field through method getters.
            unsafe { copy_packet_chunks(&mut self.iph as *mut _ as *mut u8, iph_ptr as *const u8, mem::size_of::<Ipv4Hdr>()) };
            self.ihl = iph.ihl();
            self.l4proto = iph.proto;

            let frag_off = u16::from_be_bytes(iph.frags);
            self.is_fragmented = ((frag_off & 0x2000) != 0) as u8;
            self.frag_id = u16::from_be_bytes(iph.id) as u32;
            if frag_off & 0x1FFF != 0 {
                return Err(PARSE_FRAGMENT as c_long);
            }

            let l4_offset = (offset as usize) + iph.ihl() as usize;

            match iph.proto {
                IPPROTO_TCP => {
                    let tcph_ptr = unsafe { data.add(l4_offset) as *const TcpHdr };
                    if unsafe { data.add(l4_offset + mem::size_of::<TcpHdr>()) } > data_end {
                        return Err(ERR_FALLBACK);
                    }
                    unsafe { copy_packet_chunks(&mut self.tcph as *mut _ as *mut u8, tcph_ptr as *const u8, mem::size_of::<TcpHdr>()) };
                    return Ok(());
                }
                IPPROTO_UDP => {
                    let udph_ptr = unsafe { data.add(l4_offset) as *const UdpHdr };
                    if unsafe { data.add(l4_offset + mem::size_of::<UdpHdr>()) } > data_end {
                        return Err(ERR_FALLBACK);
                    }
                    unsafe { copy_packet_chunks(&mut self.udph as *mut _ as *mut u8, udph_ptr as *const u8, mem::size_of::<UdpHdr>()) };
                    self.listener_l4proto = IPPROTO_UDP;
                    return Ok(());
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
        }

        if self.ethh.ether_type == ETH_P_IPV6.to_be() {
            let ipv6h_ptr = unsafe { data.add(offset as usize) as *const Ipv6Hdr };
            if unsafe { data.add(offset as usize + mem::size_of::<Ipv6Hdr>()) } > data_end {
                return Err(ERR_FALLBACK);
            }
            let ipv6h = unsafe { &*ipv6h_ptr };

            unsafe { copy_packet_chunks(&mut self.ipv6h as *mut _ as *mut u8, ipv6h_ptr as *const u8, mem::size_of::<Ipv6Hdr>()) };
            self.l4proto = ipv6h.next_hdr;
            self.ihl = (mem::size_of::<Ipv6Hdr>() / 4) as u8;
            offset += mem::size_of::<Ipv6Hdr>() as u32;

            let mut nexthdr = ipv6h.next_hdr;

            // A walk the verifier can prove terminates. The 6.6 workaround
            // this replaces made the trip count runtime-opaque so every pass
            // would merge into one state; 6.6 reads an unchanged back edge as
            // proof of non-termination instead ("infinite loop detected"), so
            // the exact counter of the 6.12 original is what makes the bound
            // provable. Memory safety is carried entirely by the data_end
            // checks below; 8 iterations bound offset by ~16 KiB.
            for _ in 0..IPV6_MAX_EXTENSIONS {
                if nexthdr == IPPROTO_NONE {
                    return Err(ERR_MALFORMED);
                }
                if nexthdr == IPPROTO_FRAGMENT {
                    let fragh_ptr = unsafe { data.add(offset as usize) as *const FragHdr };
                    if unsafe { data.add(offset as usize + mem::size_of::<FragHdr>()) } > data_end {
                        return Err(ERR_FALLBACK);
                    }
                    let fragh = unsafe { &*fragh_ptr };
                    nexthdr = fragh.nexthdr;
                    self.l4proto = nexthdr;
                    self.frag_id = u32::from_be(fragh.identification);
                    offset += mem::size_of::<FragHdr>() as u32;
                    let frag_off = u16::from_be(fragh.frag_off);
                    self.is_fragmented |= (frag_off & 0x0001) as u8;
                    if frag_off & 0xFFF8 != 0 {
                        return Err(PARSE_FRAGMENT as c_long);
                    }
                    continue;
                }
                if !is_extension_header(nexthdr) {
                    break;
                }
                let ext_hdr = unsafe { data.add(offset as usize) };
                if unsafe { data.add(offset as usize + 2) } > data_end {
                    return Err(ERR_FALLBACK);
                }
                nexthdr = unsafe { *ext_hdr };
                let hdr_ext_len = unsafe { *ext_hdr.add(1) };
                offset += ipv6_optlen(hdr_ext_len);
                self.l4proto = nexthdr;
            }

            if is_extension_header(nexthdr) {
                return Err(ERR_MALFORMED);
            }

            self.l4proto = nexthdr;
            match nexthdr {
                IPPROTO_TCP => {
                    let tcph_ptr = unsafe { data.add(offset as usize) as *const TcpHdr };
                    if unsafe { data.add(offset as usize + mem::size_of::<TcpHdr>()) } > data_end {
                        return Err(ERR_FALLBACK);
                    }
                    unsafe { copy_packet_chunks(&mut self.tcph as *mut _ as *mut u8, tcph_ptr as *const u8, mem::size_of::<TcpHdr>()) };
                    return Ok(());
                }
                IPPROTO_UDP => {
                    let udph_ptr = unsafe { data.add(offset as usize) as *const UdpHdr };
                    if unsafe { data.add(offset as usize + mem::size_of::<UdpHdr>()) } > data_end {
                        return Err(ERR_FALLBACK);
                    }
                    unsafe { copy_packet_chunks(&mut self.udph as *mut _ as *mut u8, udph_ptr as *const u8, mem::size_of::<UdpHdr>()) };
                    self.listener_l4proto = IPPROTO_UDP;
                    return Ok(());
                }
                IPPROTO_ICMPV6 => {
                    let icmp6h_ptr = unsafe { data.add(offset as usize) as *const Icmpv6Hdr };
                    if unsafe { data.add(offset as usize + mem::size_of::<Icmpv6Hdr>()) } > data_end
                    {
                        return Err(ERR_FALLBACK);
                    }
                    unsafe { copy_packet_chunks(&mut self.icmp6h as *mut _ as *mut u8, icmp6h_ptr as *const u8, mem::size_of::<Icmpv6Hdr>()) };
                    return Ok(());
                }
                _ => return Err(PASS_UNSUPPORTED),
            }
        }

        Err(PASS_UNSUPPORTED)
    }

    #[inline(always)]
    fn parse(&mut self, ctx: &TcContext, link_h_len: u32) -> Result<(), c_long> {
        match self.parse_fast(ctx, link_h_len) {
            Err(ERR_FALLBACK) => self.parse_slow(ctx, link_h_len),
            other => other,
        }
    }

    #[inline(always)]
    fn fill_tuples(&self, tuples: &mut Tuples) {
        unsafe { zero_parse_chunks(tuples as *mut _ as *mut u8, mem::size_of::<Tuples>()) };
        tuples.five.l4proto = self.l4proto;

        if self.iph.version() == 4 {
            tuples.five.src_ip = In6Addr::from_ipv4_bytes(self.iph.src_addr);
            tuples.five.dst_ip = In6Addr::from_ipv4_bytes(self.iph.dst_addr);
            tuples.dscp = self.iph.dscp();
        } else {
            tuples.five.src_ip = In6Addr::from_ipv6_addr(self.ipv6h.src_addr());
            tuples.five.dst_ip = In6Addr::from_ipv6_addr(self.ipv6h.dst_addr());
            tuples.dscp = self.ipv6h.dscp();
        }

        match self.l4proto {
            IPPROTO_TCP => {
                tuples.five.src_port = u16::from_be_bytes(self.tcph.source);
                tuples.five.dst_port = u16::from_be_bytes(self.tcph.dest);
            }
            IPPROTO_UDP => {
                tuples.five.src_port = u16::from_be_bytes(self.udph.src);
                tuples.five.dst_port = u16::from_be_bytes(self.udph.dst);
            }
            _ => {}
        }
    }
}

/// Parse the packet into `out` via the scratch-map-based fast/slow path.
///
/// Flow (mirroring C's `parse_lan_ingress_packet`):
///   1. Obtain `ParseTransportCtx` from `PARSE_CTX_MAP` (PerCpuArray)
///   2. Call `parse_transport` (fast → fallback to slow)
///   3. Copy headers + compute 5-tuple into `ParsedPacket`
#[inline(always)]
pub fn parse_packet(ctx: &TcContext, link_h_len: u32, out: &mut ParsedPacket) -> c_long {
    let scratch_key: u32 = 0;
    let tctx = match PARSE_CTX_MAP.get_ptr_mut(scratch_key) {
        Some(ptr) => unsafe { &mut *ptr },
        None => return ERR_MALFORMED,
    };

    // Wrappers read this after the program body; a packet that never reaches the
    // parse must not inherit the previous packet's fragmentation.
    out.is_fragmented = 0;
    if let Err(e) = tctx.parse(ctx, link_h_len) {
        if e == PARSE_FRAGMENT as c_long {
            // Later fragments match on address pair and ID, plus the protocol for IPv4.
            out.frag_id = tctx.frag_id;
            tctx.fill_tuples(&mut out.tuples);
        }
        return e;
    }
    if tctx.l4proto == IPPROTO_ICMPV6 {
        return if tctx.icmp6h.type_ == 137 {
            PASS_NDP_REDIRECT
        } else {
            PASS_UNSUPPORTED
        };
    }

    // Miss-only routing scratch must not add clearing work to cached packets.
    // Map-to-map struct assignments compile to byte loops whose per-iteration
    // offsets are distinct verifier states on 6.6; chunk them like the packet
    // reads above.
    unsafe {
        copy_packet_chunks(
            &mut out.ethh as *mut _ as *mut u8,
            &tctx.ethh as *const _ as *const u8,
            mem::size_of::<EthHdr>(),
        );
        copy_packet_chunks(
            &mut out.tcph as *mut _ as *mut u8,
            &tctx.tcph as *const _ as *const u8,
            mem::size_of::<TcpHdr>(),
        );
        copy_packet_chunks(
            &mut out.udph as *mut _ as *mut u8,
            &tctx.udph as *const _ as *const u8,
            mem::size_of::<UdpHdr>(),
        );
    }
    out.l4proto = tctx.l4proto;
    out.listener_l4proto = tctx.listener_l4proto;
    out.is_fragmented = tctx.is_fragmented;
    out.frag_id = tctx.frag_id;
    out.incarnation = 0;
    tctx.fill_tuples(&mut out.tuples);
    0
}
