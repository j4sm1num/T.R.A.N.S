//! Raw-packet scan engine (root only).
//!
//! One thread sends probes (rate limited, randomized order, retries), another
//! captures replies with BPF and records them in lock-free tables. Probes carry
//! a keyed cookie in the TCP sequence/ack numbers (masscan-style), so replies are
//! validated without keeping per-probe state, and the low 16 bits hold a send
//! timestamp, which gives per-host RTTs and an adaptive end-of-scan wait.

use std::collections::HashMap;
use std::io::{self, IsTerminal};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use pnet::datalink::{self, Channel, NetworkInterface};
use pnet::packet::icmp::{self, IcmpCode, IcmpTypes, MutableIcmpPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::{self, MutableTcpPacket, TcpFlags};
use pnet::packet::udp::{self, MutableUdpPacket};
use pnet::transport::{
    TransportChannelType::Layer4, TransportProtocol::Ipv4, TransportSender, transport_channel,
};
use rand::RngExt;
use rand::seq::SliceRandom;

use crate::scan::{Adaptive, PortState, Reason, pack, unpack};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Syn,
    Fin,
    Null,
    Xmas,
    Ack,
    Window,
    Maimon,
    Udp,
    /// Host discovery: any reply from the host means it is up.
    Discover,
}

impl Mode {
    fn tcp_flags(self) -> u8 {
        match self {
            Mode::Syn => TcpFlags::SYN,
            Mode::Fin => TcpFlags::FIN,
            Mode::Null => 0,
            Mode::Xmas => TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG,
            Mode::Ack | Mode::Window => TcpFlags::ACK,
            Mode::Maimon => TcpFlags::FIN | TcpFlags::ACK,
            Mode::Udp | Mode::Discover => 0,
        }
    }

    /// State of a probe that never got an answer.
    pub fn silent_state(self) -> PortState {
        match self {
            Mode::Fin | Mode::Null | Mode::Xmas | Mode::Maimon | Mode::Udp => {
                PortState::OpenFiltered
            }
            _ => PortState::Filtered,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Probe {
    Tcp { port: u16, flags: u8 },
    Udp { port: u16 },
    Echo,
}

impl Probe {
    pub fn ports(mode: Mode, ports: &[u16]) -> Vec<Probe> {
        ports
            .iter()
            .map(|&port| match mode {
                Mode::Udp => Probe::Udp { port },
                _ => Probe::Tcp {
                    port,
                    flags: mode.tcp_flags(),
                },
            })
            .collect()
    }
}

pub struct RawOpts {
    /// Packets per second, 0 = unlimited.
    pub rate: u64,
    pub timeout: Duration,
    pub retries: u32,
    pub sport: Option<u16>,
    pub ttl: Option<u8>,
    pub iface: Option<String>,
    pub randomize: bool,
    pub progress: bool,
}

/// Results of one raw run. `cells[h * probes + p]` packs (state, reason), 0 = silent.
pub struct RawOutcome {
    pub nprobes: usize,
    pub cells: Vec<u8>,
    pub cell_ttl: Vec<u8>,
    pub rtt: Vec<Option<Duration>>,
    pub ttl: Vec<Option<u8>>,
    pub window: Vec<Option<u16>>,
    pub send_failures: usize,
}

impl RawOutcome {
    pub fn get(&self, host: usize, probe: usize) -> Option<(PortState, Reason, u8)> {
        let i = host * self.nprobes + probe;
        unpack(self.cells[i]).map(|(s, r)| (s, r, self.cell_ttl[i]))
    }

    pub fn host_answered(&self, host: usize) -> bool {
        self.cells[host * self.nprobes..(host + 1) * self.nprobes]
            .iter()
            .any(|&c| c != 0)
    }
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

pub fn local_ip_for(target: Ipv4Addr) -> Result<Ipv4Addr, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.connect((target, 9))
        .map_err(|e| format!("no route to {target}: {e}"))?;
    match sock.local_addr().map_err(|e| e.to_string())?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        _ => Err("could not determine local IP".into()),
    }
}

fn find_interface(
    all: &[NetworkInterface],
    name: Option<&str>,
    src: Ipv4Addr,
    target: Ipv4Addr,
) -> Result<NetworkInterface, String> {
    // Traffic to ourselves never leaves the box: it goes through the loopback interface
    // even when the address belongs to en0.
    let local = target.is_loopback() || target == src;
    let carries = |i: &NetworkInterface| {
        if local {
            i.is_loopback()
        } else {
            i.ips.iter().any(|ip| ip.ip() == IpAddr::V4(src))
        }
    };
    if let Some(n) = name {
        let iface = all
            .iter()
            .find(|i| i.name == n)
            .ok_or_else(|| format!("interface '{n}' not found"))?;
        // The kernel picks the source address and the outgoing interface by route; capturing
        // on another interface would miss every reply and report all ports as filtered.
        if !carries(iface) {
            return Err(format!(
                "{target} is routed from {src}, which is not on interface '{n}': drop -e or pick the interface that owns {src}"
            ));
        }
        return Ok(iface.clone());
    }
    all.iter()
        .filter(|i| i.is_up())
        .find(|i| carries(i))
        .cloned()
        .ok_or_else(|| format!("no interface carries {src}, specify one with -e"))
}

#[inline]
fn mix(mut x: u64) -> u64 {
    // splitmix64 finalizer
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Well-known UDP payloads that make silent services answer.
pub fn udp_payload(port: u16) -> &'static [u8] {
    match port {
        53 => &[
            0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
        ],
        123 => &[
            0xe3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        137 => b"\x80\xf0\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\x00\x00\x21\x00\x01",
        161 => &[
            0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x1c, 0x02, 0x04,
            0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08, 0x2b,
            0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ],
        1900 => b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n",
        3478 => &[
            0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 0x74, 0x72, 0x61, 0x6e, 0x73, 0x73, 0x63, 0x61, 0x6e,
            0x6e, 0x65, 0x72,
        ],
        5353 => b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01",
        11211 => b"\x00\x01\x00\x00\x00\x01\x00\x00version\r\n",
        _ => &[],
    }
}

struct Shared {
    mode: Mode,
    src: Ipv4Addr,
    sport: u16,
    secret: u64,
    start: Instant,
    host_idx: HashMap<Ipv4Addr, u32>,
    tcp_probe: Vec<u32>,
    udp_probe: Vec<u32>,
    echo_probe: Option<u32>,
    nprobes: usize,
    cells: Vec<AtomicU8>,
    cell_ttl: Vec<AtomicU8>,
    host_rtt_us: Vec<AtomicU32>,
    host_ttl: Vec<AtomicU8>,
    host_win: Vec<AtomicU32>,
    answered: AtomicUsize,
    max_rtt_us: AtomicU32,
}

impl Shared {
    fn cookie(&self, ip: Ipv4Addr, port: u16) -> u32 {
        (mix(self.secret ^ (u64::from(u32::from(ip)) << 16 | u64::from(port))) >> 16) as u32
    }

    fn now_ms(&self) -> u16 {
        self.start.elapsed().as_millis() as u16
    }

    /// Sequence number for a probe: cookie in the high half, send time (ms) in the low half.
    fn stamp(&self, ip: Ipv4Addr, port: u16) -> u32 {
        (self.cookie(ip, port) & 0xffff_0000) | u32::from(self.now_ms())
    }

    /// Checks a returned stamp and gives the RTT it encodes.
    fn check(&self, ip: Ipv4Addr, port: u16, stamp: u32) -> Option<Duration> {
        if (stamp ^ self.cookie(ip, port)) & 0xffff_0000 != 0 {
            return None;
        }
        let sent = stamp as u16;
        Some(Duration::from_millis(u64::from(
            self.now_ms().wrapping_sub(sent),
        )))
    }

    fn record(
        &self,
        host: u32,
        probe: u32,
        state: PortState,
        reason: Reason,
        ttl: u8,
        rtt: Option<Duration>,
    ) {
        let i = host as usize * self.nprobes + probe as usize;
        if self.cells[i]
            .compare_exchange(0, pack(state, reason), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            self.cell_ttl[i].store(ttl, Ordering::Relaxed);
            self.answered.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(rtt) = rtt {
            let us = rtt.as_micros().min(u128::from(u32::MAX - 1)) as u32;
            self.host_rtt_us[host as usize].fetch_min(us, Ordering::Relaxed);
            self.max_rtt_us.fetch_max(us, Ordering::Relaxed);
        }
    }

    fn handle_frame(&self, frame: &[u8]) {
        let Some(ip) = ip_from_frame(frame) else {
            return;
        };
        if ip.len() < 20 || ip[0] >> 4 != 4 {
            return;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([ip[2], ip[3]])).min(ip.len());
        if ihl < 20 || total < ihl {
            return;
        }
        let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        if dst != self.src {
            return;
        }
        let host_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let ttl = ip[8];
        let l4 = &ip[ihl..total];
        match ip[9] {
            6 => self.handle_tcp(host_ip, ttl, l4),
            17 => self.handle_udp(host_ip, ttl, l4),
            1 => self.handle_icmp(host_ip, ttl, l4),
            _ => {}
        }
    }

    fn handle_tcp(&self, host_ip: Ipv4Addr, ttl: u8, t: &[u8]) {
        if t.len() < 20 {
            return;
        }
        let their = u16::from_be_bytes([t[0], t[1]]);
        let ours = u16::from_be_bytes([t[2], t[3]]);
        if ours != self.sport {
            return;
        }
        let Some(&host) = self.host_idx.get(&host_ip) else {
            return;
        };
        let probe = self.tcp_probe[usize::from(their)];
        if probe == u32::MAX {
            return;
        }
        let seq = u32::from_be_bytes([t[4], t[5], t[6], t[7]]);
        let ack = u32::from_be_bytes([t[8], t[9], t[10], t[11]]);
        let flags = t[13];
        let window = u16::from_be_bytes([t[14], t[15]]);

        // RFC 793: a reply that ACKs us acknowledges seq + (SYN/FIN ? 1 : 0);
        // a RST without ACK echoes our ack number as its seq.
        let sent_flags = match self.mode {
            Mode::Discover => TcpFlags::SYN, // only SYN and ACK probes; ACK replies are RST w/o ACK
            m => m.tcp_flags(),
        };
        let stamp = if flags & TcpFlags::ACK != 0 {
            ack.wrapping_sub(u32::from(sent_flags & (TcpFlags::SYN | TcpFlags::FIN) != 0))
        } else {
            seq
        };
        let Some(rtt) = self.check(host_ip, their, stamp) else {
            return;
        };

        let syn_ack = flags & (TcpFlags::SYN | TcpFlags::ACK) == TcpFlags::SYN | TcpFlags::ACK;
        let rst = flags & TcpFlags::RST != 0;
        let (state, reason) = match self.mode {
            Mode::Discover if syn_ack || rst => (PortState::Open, Reason::TcpResponse),
            Mode::Syn if syn_ack => (PortState::Open, Reason::SynAck),
            Mode::Syn if rst => (PortState::Closed, Reason::Reset),
            Mode::Fin | Mode::Null | Mode::Xmas | Mode::Maimon if rst => {
                (PortState::Closed, Reason::Reset)
            }
            Mode::Ack if rst => (PortState::Unfiltered, Reason::Reset),
            Mode::Window if rst && window > 0 => (PortState::Open, Reason::Reset),
            Mode::Window if rst => (PortState::Closed, Reason::Reset),
            _ => return,
        };
        self.host_ttl[host as usize].store(ttl, Ordering::Relaxed);
        if syn_ack {
            self.host_win[host as usize].store(u32::from(window), Ordering::Relaxed);
        }
        self.record(host, probe, state, reason, ttl, Some(rtt));
    }

    fn handle_udp(&self, host_ip: Ipv4Addr, ttl: u8, u: &[u8]) {
        if u.len() < 8 || self.mode != Mode::Udp {
            return;
        }
        let their = u16::from_be_bytes([u[0], u[1]]);
        let ours = u16::from_be_bytes([u[2], u[3]]);
        if ours != self.sport {
            return;
        }
        let Some(&host) = self.host_idx.get(&host_ip) else {
            return;
        };
        let probe = self.udp_probe[usize::from(their)];
        if probe != u32::MAX {
            self.host_ttl[host as usize].store(ttl, Ordering::Relaxed);
            self.record(host, probe, PortState::Open, Reason::UdpResponse, ttl, None);
        }
    }

    fn handle_icmp(&self, from: Ipv4Addr, ttl: u8, m: &[u8]) {
        if m.len() < 8 {
            return;
        }
        match (m[0], m[1]) {
            // echo reply: id = sport, seq = send time, payload = cookie
            (0, _) if m.len() >= 12 => {
                let id = u16::from_be_bytes([m[4], m[5]]);
                let Some(probe) = self.echo_probe else { return };
                let Some(&host) = self.host_idx.get(&from) else {
                    return;
                };
                let stamp = (u32::from_be_bytes([m[8], m[9], m[10], m[11]]) & 0xffff_0000)
                    | u32::from(u16::from_be_bytes([m[6], m[7]]));
                if id != self.sport {
                    return;
                }
                let Some(rtt) = self.check(from, 0, stamp) else {
                    return;
                };
                self.host_ttl[host as usize].store(ttl, Ordering::Relaxed);
                self.record(
                    host,
                    probe,
                    PortState::Open,
                    Reason::EchoReply,
                    ttl,
                    Some(rtt),
                );
            }
            // destination unreachable: look at the quoted header of our probe
            (3, code) => {
                let inner = &m[8..];
                if inner.len() < 28 || inner[0] >> 4 != 4 {
                    return;
                }
                let ihl = usize::from(inner[0] & 0x0f) * 4;
                if inner.len() < ihl + 8 {
                    return;
                }
                if Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]) != self.src {
                    return;
                }
                let host_ip = Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]);
                let Some(&host) = self.host_idx.get(&host_ip) else {
                    return;
                };
                let l4 = &inner[ihl..];
                let ours = u16::from_be_bytes([l4[0], l4[1]]);
                let their = u16::from_be_bytes([l4[2], l4[3]]);
                if ours != self.sport {
                    return;
                }
                let (probe, rtt) = match inner[9] {
                    6 => {
                        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                        let Some(rtt) = self.check(host_ip, their, seq) else {
                            return;
                        };
                        (self.tcp_probe[usize::from(their)], Some(rtt))
                    }
                    17 => (self.udp_probe[usize::from(their)], None),
                    _ => return,
                };
                if probe == u32::MAX {
                    return;
                }
                let reason = Reason::from_icmp_unreach(code);
                let from_target = from == host_ip;
                let state = match self.mode {
                    // an unreachable *from the host itself* proves it is alive
                    Mode::Discover if from_target => PortState::Open,
                    Mode::Discover => return,
                    Mode::Udp if code == 3 => PortState::Closed,
                    _ => PortState::Filtered,
                };
                if from_target {
                    self.host_ttl[host as usize].store(ttl, Ordering::Relaxed);
                }
                self.record(host, probe, state, reason, ttl, rtt);
            }
            _ => {}
        }
    }
}

/// Finds the IPv4 packet inside a captured frame. Handles Ethernet, 802.1Q VLAN tags and
/// BSD loopback/utun interfaces (DLT_NULL), for which pnet fakes an all-zero Ethernet header.
fn ip_from_frame(f: &[u8]) -> Option<&[u8]> {
    if f.len() < 14 + 20 {
        return None;
    }
    match u16::from_be_bytes([f[12], f[13]]) {
        0x0800 => Some(&f[14..]),
        0x8100 if f.len() >= 18 + 20 && f[16..18] == [0x08, 0x00] => Some(&f[18..]),
        0x0000 if f[..12].iter().all(|&b| b == 0) && f[14] >> 4 == 4 => Some(&f[14..]),
        _ => None,
    }
}

struct Senders {
    tcp: Option<TransportSender>,
    udp: Option<TransportSender>,
    icmp: Option<TransportSender>,
    failures: usize,
}

fn open_sender(
    proto: pnet::packet::ip::IpNextHeaderProtocol,
    ttl: Option<u8>,
) -> Result<TransportSender, String> {
    let (mut tx, _) = transport_channel(1 << 16, Layer4(Ipv4(proto)))
        .map_err(|e| format!("raw socket: {e} (run with sudo, or use -sT)"))?;
    if let Some(ttl) = ttl {
        tx.set_ttl(ttl).map_err(|e| format!("set ttl: {e}"))?;
    }
    Ok(tx)
}

/// Sends with backoff on ENOBUFS (macOS returns it when the interface queue is full);
/// dropping those probes silently would turn open ports into "filtered".
fn send_retry<T: pnet::packet::Packet + Copy>(
    tx: &mut TransportSender,
    pkt: T,
    dst: Ipv4Addr,
) -> bool {
    for attempt in 0..100 {
        match tx.send_to(pkt, IpAddr::V4(dst)) {
            Ok(_) => return true,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS) | Some(libc::EAGAIN)) => {
                thread::sleep(Duration::from_micros(200 * (attempt + 1)));
            }
            // e.g. EHOSTUNREACH/EACCES (broadcast): no point retrying
            Err(_) => return false,
        }
    }
    false
}

#[derive(Clone, Copy)]
struct PacketRef<'a>(&'a [u8]);
impl pnet::packet::Packet for PacketRef<'_> {
    fn packet(&self) -> &[u8] {
        self.0
    }
    fn payload(&self) -> &[u8] {
        &[]
    }
}

impl Senders {
    fn send(&mut self, sh: &Shared, probe: Probe, dst: Ipv4Addr) {
        let ok = match probe {
            Probe::Tcp { port, flags } => {
                let tx = self.tcp.as_mut().expect("tcp sender");
                let mut buf = [0u8; 24];
                let syn = flags & TcpFlags::SYN != 0;
                let len = if syn { 24 } else { 20 };
                let stamp = sh.stamp(dst, port);
                if syn {
                    // MSS 1460, like a normal stack; a bare SYN is an easy IDS signature
                    buf[20..24].copy_from_slice(&[2, 4, 0x05, 0xb4]);
                }
                {
                    let mut p = MutableTcpPacket::new(&mut buf[..len]).unwrap();
                    p.set_source(sh.sport);
                    p.set_destination(port);
                    p.set_sequence(stamp);
                    p.set_acknowledgement(if flags & TcpFlags::ACK != 0 { stamp } else { 0 });
                    p.set_flags(flags);
                    p.set_window(1024);
                    p.set_data_offset(len as u8 / 4);
                    let c = tcp::ipv4_checksum(&p.to_immutable(), &sh.src, &dst);
                    p.set_checksum(c);
                }
                send_retry(tx, PacketRef(&buf[..len]), dst)
            }
            Probe::Udp { port } => {
                let tx = self.udp.as_mut().expect("udp sender");
                let payload = udp_payload(port);
                let mut buf = [0u8; 8 + 128];
                let len = 8 + payload.len();
                {
                    let mut p = MutableUdpPacket::new(&mut buf[..len]).unwrap();
                    p.set_source(sh.sport);
                    p.set_destination(port);
                    p.set_length(len as u16);
                    p.set_payload(payload);
                    let c = udp::ipv4_checksum(&p.to_immutable(), &sh.src, &dst);
                    p.set_checksum(c);
                }
                send_retry(tx, PacketRef(&buf[..len]), dst)
            }
            Probe::Echo => {
                let tx = self.icmp.as_mut().expect("icmp sender");
                let stamp = sh.stamp(dst, 0);
                let mut buf = [0u8; 16];
                {
                    let mut p = MutableIcmpPacket::new(&mut buf).unwrap();
                    p.set_icmp_type(IcmpTypes::EchoRequest);
                    p.set_icmp_code(IcmpCode(0));
                    // id = sport, seq = send time, payload = full stamp
                    let mut payload = [0u8; 12];
                    payload[0..2].copy_from_slice(&sh.sport.to_be_bytes());
                    payload[2..4].copy_from_slice(&(stamp as u16).to_be_bytes());
                    payload[4..8].copy_from_slice(&stamp.to_be_bytes());
                    payload[8..12].copy_from_slice(b"trns");
                    p.set_payload(&payload);
                    let c = icmp::checksum(&p.to_immutable());
                    p.set_checksum(c);
                }
                send_retry(tx, PacketRef(&buf), dst)
            }
        };
        if !ok {
            self.failures += 1;
        }
    }
}

/// Runs `probes` against every host, grouping hosts by the interface that reaches them.
pub fn run(
    mode: Mode,
    hosts: &[Ipv4Addr],
    probes: &[Probe],
    opts: &RawOpts,
) -> Result<RawOutcome, String> {
    let np = probes.len();
    let mut out = RawOutcome {
        nprobes: np,
        cells: vec![0; hosts.len() * np],
        cell_ttl: vec![0; hosts.len() * np],
        rtt: vec![None; hosts.len()],
        ttl: vec![None; hosts.len()],
        window: vec![None; hosts.len()],
        send_failures: 0,
    };
    if hosts.is_empty() || np == 0 {
        return Ok(out);
    }

    // Group by (source IP, interface).
    let interfaces = datalink::interfaces();
    let mut groups: Vec<(Ipv4Addr, NetworkInterface, Vec<usize>)> = Vec::new();
    let mut unroutable: Vec<String> = Vec::new();
    for (i, &h) in hosts.iter().enumerate() {
        // One host without a route must not abort the whole scan.
        let src = match local_ip_for(h) {
            Ok(src) => src,
            Err(e) => {
                if mode != Mode::Discover {
                    out.cells[i * np..(i + 1) * np]
                        .fill(pack(PortState::Filtered, Reason::NetUnreach));
                }
                unroutable.push(e);
                continue;
            }
        };
        let iface = find_interface(&interfaces, opts.iface.as_deref(), src, h)?;
        match groups
            .iter_mut()
            .find(|g| g.0 == src && g.1.name == iface.name)
        {
            Some(g) => g.2.push(i),
            None => groups.push((src, iface, vec![i])),
        }
    }
    if let Some(e) = unroutable.first() {
        eprintln!(
            "warning: skipping {} host(s) without a route ({e})",
            unroutable.len()
        );
    }

    for (src, iface, idx) in groups {
        let group_hosts: Vec<Ipv4Addr> = idx.iter().map(|&i| hosts[i]).collect();
        let part = run_group(mode, src, &iface, &group_hosts, probes, opts)?;
        for (gi, &hi) in idx.iter().enumerate() {
            out.cells[hi * np..(hi + 1) * np].copy_from_slice(&part.cells[gi * np..(gi + 1) * np]);
            out.cell_ttl[hi * np..(hi + 1) * np]
                .copy_from_slice(&part.cell_ttl[gi * np..(gi + 1) * np]);
            out.rtt[hi] = part.rtt[gi];
            out.ttl[hi] = part.ttl[gi];
            out.window[hi] = part.window[gi];
        }
        out.send_failures += part.send_failures;
    }
    Ok(out)
}

fn run_group(
    mode: Mode,
    src: Ipv4Addr,
    iface: &NetworkInterface,
    hosts: &[Ipv4Addr],
    probes: &[Probe],
    opts: &RawOpts,
) -> Result<RawOutcome, String> {
    let mut rng = rand::rng();
    let np = probes.len();
    let total = hosts.len() * np;

    let mut tcp_probe = vec![u32::MAX; 65536];
    let mut udp_probe = vec![u32::MAX; 65536];
    let mut echo_probe = None;
    for (i, p) in probes.iter().enumerate() {
        match *p {
            Probe::Tcp { port, .. } => tcp_probe[usize::from(port)] = i as u32,
            Probe::Udp { port } => udp_probe[usize::from(port)] = i as u32,
            Probe::Echo => echo_probe = Some(i as u32),
        }
    }

    let mut senders = Senders {
        tcp: probes
            .iter()
            .any(|p| matches!(p, Probe::Tcp { .. }))
            .then(|| open_sender(IpNextHeaderProtocols::Tcp, opts.ttl))
            .transpose()?,
        udp: probes
            .iter()
            .any(|p| matches!(p, Probe::Udp { .. }))
            .then(|| open_sender(IpNextHeaderProtocols::Udp, opts.ttl))
            .transpose()?,
        icmp: probes
            .iter()
            .any(|p| matches!(p, Probe::Echo))
            .then(|| open_sender(IpNextHeaderProtocols::Icmp, opts.ttl))
            .transpose()?,
        failures: 0,
    };

    // Never use a scanned port as our source: on loopback we'd capture our own probes.
    let sport = opts.sport.unwrap_or_else(|| {
        loop {
            let p: u16 = rng.random_range(40000..60000);
            if tcp_probe[usize::from(p)] == u32::MAX && udp_probe[usize::from(p)] == u32::MAX {
                break p;
            }
        }
    });
    let sh = Arc::new(Shared {
        mode,
        src,
        sport,
        secret: rng.random(),
        start: Instant::now(),
        host_idx: hosts
            .iter()
            .enumerate()
            .map(|(i, &h)| (h, i as u32))
            .collect(),
        tcp_probe,
        udp_probe,
        echo_probe,
        nprobes: np,
        cells: (0..total).map(|_| AtomicU8::new(0)).collect(),
        cell_ttl: (0..total).map(|_| AtomicU8::new(0)).collect(),
        host_rtt_us: (0..hosts.len()).map(|_| AtomicU32::new(u32::MAX)).collect(),
        host_ttl: (0..hosts.len()).map(|_| AtomicU8::new(0)).collect(),
        host_win: (0..hosts.len()).map(|_| AtomicU32::new(u32::MAX)).collect(),
        answered: AtomicUsize::new(0),
        max_rtt_us: AtomicU32::new(0),
    });

    // The kernel doesn't hand incoming TCP to raw sockets on macOS, so capture with BPF.
    let cfg = datalink::Config {
        read_timeout: Some(Duration::from_millis(20)),
        read_buffer_size: 1 << 20, // default 4 KiB drops replies at high rates
        ..Default::default()
    };
    let mut rx = match datalink::channel(iface, cfg) {
        Ok(Channel::Ethernet(_, rx)) => rx,
        Ok(_) => return Err("unsupported channel type".into()),
        Err(e) => return Err(format!("{}: {e} (run with sudo)", iface.name)),
    };

    let stop = Arc::new(AtomicBool::new(false));
    let receiver = {
        let (sh, stop) = (sh.clone(), stop.clone());
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                if let Ok(frame) = rx.next() {
                    sh.handle_frame(frame);
                }
            }
        })
    };

    let mut host_order: Vec<usize> = (0..hosts.len()).collect();
    let mut probe_order: Vec<usize> = (0..np).collect();
    if opts.randomize {
        host_order.shuffle(&mut rng);
        probe_order.shuffle(&mut rng);
    }

    let progress = opts.progress && io::stderr().is_terminal();
    let mut sent_total = 0usize;
    let mut last_report = Instant::now();

    let mut adapt = Adaptive::new(opts.rate, opts.retries);
    loop {
        let pass = adapt.pass;
        let rate = adapt.rate;
        let answered_before = sh.answered.load(Ordering::Relaxed);
        let pass_start = Instant::now();
        let mut sent = 0u64;
        // Probe-major order spreads consecutive packets across hosts.
        for &p in &probe_order {
            for &h in &host_order {
                let base = h * np;
                if sh.cells[base + p].load(Ordering::Relaxed) != 0 {
                    continue;
                }
                // during discovery one answer is enough
                if mode == Mode::Discover
                    && pass > 0
                    && (0..np).any(|q| sh.cells[base + q].load(Ordering::Relaxed) != 0)
                {
                    continue;
                }
                if rate > 0 {
                    let due = pass_start + Duration::from_secs_f64(sent as f64 / rate as f64);
                    let now = Instant::now();
                    if due > now {
                        thread::sleep(due - now);
                    }
                }
                senders.send(&sh, probes[p], hosts[h]);
                sent += 1;
                sent_total += 1;
                if progress && last_report.elapsed() >= Duration::from_millis(250) {
                    last_report = Instant::now();
                    let pps = sent as f64 / pass_start.elapsed().as_secs_f64().max(1e-3);
                    eprint!(
                        "\r\x1b[K  pass {}: sent {sent_total}, answered {}/{total}, {pps:.0} pkt/s",
                        pass + 1,
                        sh.answered.load(Ordering::Relaxed)
                    );
                }
            }
        }
        if sent == 0 {
            break;
        }

        // Wait for stragglers. Once we've measured RTTs, there's no need to sit out
        // the full timeout: 4x the slowest seen RTT (min 250 ms) is plenty.
        let sent_done = Instant::now();
        loop {
            if sh.answered.load(Ordering::Relaxed) >= total {
                break;
            }
            let max_rtt = sh.max_rtt_us.load(Ordering::Relaxed);
            let wait = if max_rtt > 0 {
                opts.timeout.min(
                    Duration::from_micros(u64::from(max_rtt) * 4).max(Duration::from_millis(250)),
                )
            } else {
                opts.timeout
            };
            if sent_done.elapsed() >= wait {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        let answered = sh.answered.load(Ordering::Relaxed);
        if answered >= total
            || !adapt.after_pass(
                sent,
                (answered - answered_before) as u64,
                pass_start.elapsed(),
            )
        {
            break;
        }
    }
    if progress {
        eprint!("\r\x1b[K");
    }

    stop.store(true, Ordering::Relaxed);
    let _ = receiver.join();

    Ok(RawOutcome {
        nprobes: np,
        cells: sh.cells.iter().map(|c| c.load(Ordering::Relaxed)).collect(),
        cell_ttl: sh
            .cell_ttl
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .collect(),
        rtt: sh
            .host_rtt_us
            .iter()
            .map(|r| match r.load(Ordering::Relaxed) {
                u32::MAX => None,
                us => Some(Duration::from_micros(u64::from(us))),
            })
            .collect(),
        ttl: sh
            .host_ttl
            .iter()
            .map(|t| Some(t.load(Ordering::Relaxed)).filter(|&t| t != 0))
            .collect(),
        window: sh
            .host_win
            .iter()
            .map(|w| u16::try_from(w.load(Ordering::Relaxed)).ok())
            .collect(),
        send_failures: senders.failures,
    })
}

/// Probes used for host discovery, nmap-style: ICMP echo, SYN to 443, ACK to 80.
pub fn discovery_probes(methods: &str) -> Vec<Probe> {
    let mut v = Vec::new();
    for m in methods.chars() {
        match m.to_ascii_uppercase() {
            'E' => v.push(Probe::Echo),
            'S' => v.push(Probe::Tcp {
                port: 443,
                flags: TcpFlags::SYN,
            }),
            'A' => v.push(Probe::Tcp {
                port: 80,
                flags: TcpFlags::ACK,
            }),
            _ => {}
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_decoding() {
        let mut eth = vec![0u8; 14 + 20];
        eth[12] = 0x08;
        eth[14] = 0x45;
        assert!(ip_from_frame(&eth).is_some());
        let mut lo = vec![0u8; 14 + 20];
        lo[14] = 0x45;
        assert!(ip_from_frame(&lo).is_some(), "DLT_NULL frames must decode");
        let mut v6 = vec![0u8; 14 + 40];
        v6[12] = 0x86;
        v6[13] = 0xdd;
        assert!(ip_from_frame(&v6).is_none());
    }

    fn iface(name: &str, ip: &str, flags: libc::c_int) -> NetworkInterface {
        NetworkInterface {
            name: name.into(),
            description: String::new(),
            index: 0,
            mac: None,
            ips: vec![pnet::ipnetwork::IpNetwork::V4(
                pnet::ipnetwork::Ipv4Network::new(ip.parse().unwrap(), 24).unwrap(),
            )],
            flags: (flags | libc::IFF_UP) as _,
        }
    }

    #[test]
    fn interface_selection() {
        let all = [
            iface("lo0", "127.0.0.1", libc::IFF_LOOPBACK),
            iface("en0", "192.168.1.5", 0),
            iface("en1", "10.0.0.5", 0),
        ];
        let src: Ipv4Addr = "192.168.1.5".parse().unwrap();
        let pick = |name, target: &str| {
            find_interface(&all, name, src, target.parse().unwrap()).map(|i| i.name)
        };
        assert_eq!(pick(None, "192.168.1.1").unwrap(), "en0");
        assert_eq!(
            pick(None, "192.168.1.5").unwrap(),
            "lo0",
            "own address goes through loopback"
        );
        assert_eq!(pick(Some("en0"), "192.168.1.1").unwrap(), "en0");
        let err = pick(Some("en1"), "192.168.1.1").unwrap_err();
        assert!(err.contains("not on interface 'en1'"), "{err}");
        assert!(
            pick(Some("en9"), "192.168.1.1")
                .unwrap_err()
                .contains("not found")
        );
    }

    #[test]
    fn udp_payload_sizes_fit() {
        for p in 0..=u16::MAX {
            assert!(udp_payload(p).len() <= 128);
        }
    }
}
