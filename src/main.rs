use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use clap::Parser;
use pnet::datalink::{self, Channel, NetworkInterface};
use pnet::packet::Packet;
use pnet::packet::ethernet::{EtherTypes, EthernetPacket};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::tcp::{self, MutableTcpPacket, TcpFlags, TcpPacket};
use pnet::transport::{
    TransportChannelType::Layer4, TransportProtocol::Ipv4, TransportSender, transport_channel,
};
use rand::RngExt;

#[derive(Parser)]
#[command(name = "trans", version, about = "T.R.A.N.S (True Rust Available Network Scanner): TCP SYN port scanner, like nmap -sS. Requires root.")]
struct Args {
    /// Target IPv4 address or hostname
    target: String,
    /// Ports to scan, e.g. "80", "22,80,443", "1-1024", "22,8000-8100"
    #[arg(short, long, default_value = "1-1024")]
    ports: String,
    /// How long to wait for replies, in milliseconds
    #[arg(short, long, default_value_t = 1500)]
    timeout: u64,
    /// Network interface to use (auto-detected by default)
    #[arg(short, long)]
    interface: Option<String>,
    /// Show only open ports
    #[arg(long)]
    open: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Open,
    Closed,
    Filtered,
}

impl State {
    fn as_str(self) -> &'static str {
        match self {
            State::Open => "open",
            State::Closed => "closed",
            State::Filtered => "filtered",
        }
    }
}

fn parse_port(s: &str) -> Result<u16, String> {
    match s.trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("invalid port: '{s}'")),
        Ok(p) => Ok(p),
    }
}

fn parse_ports(spec: &str) -> Result<BTreeSet<u16>, String> {
    let mut ports = BTreeSet::new();
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let (a, b) = (parse_port(a)?, parse_port(b)?);
            if a > b {
                return Err(format!("invalid range: '{part}'"));
            }
            ports.extend(a..=b);
        } else {
            ports.insert(parse_port(part)?);
        }
    }
    if ports.is_empty() {
        return Err("no ports specified".into());
    }
    Ok(ports)
}

fn resolve(target: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = target.parse() {
        return Ok(ip);
    }
    (target, 0)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve '{target}': {e}"))?
        .find_map(|a| match a.ip() {
            IpAddr::V4(ip) => Some(ip),
            _ => None,
        })
        .ok_or_else(|| format!("'{target}' has no IPv4 address"))
}

fn local_ip_for(target: Ipv4Addr) -> Result<Ipv4Addr, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.connect((target, 80)).map_err(|e| format!("no route to {target}: {e}"))?;
    match sock.local_addr().map_err(|e| e.to_string())?.ip() {
        IpAddr::V4(ip) => Ok(ip),
        _ => Err("could not determine local IP".into()),
    }
}

fn find_interface(name: Option<&str>, src_ip: Ipv4Addr) -> Result<NetworkInterface, String> {
    let all = datalink::interfaces();
    let found = match name {
        Some(n) => all.into_iter().find(|i| i.name == n),
        None => all
            .into_iter()
            .find(|i| i.is_up() && i.ips.iter().any(|ip| ip.ip() == IpAddr::V4(src_ip))),
    };
    found.ok_or_else(|| "interface not found, specify one with -i".into())
}

#[allow(clippy::too_many_arguments)]
fn send_tcp(
    tx: &mut TransportSender,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
) {
    let mut buf = [0u8; 20];
    let mut pkt = MutableTcpPacket::new(&mut buf).unwrap();
    pkt.set_source(sport);
    pkt.set_destination(dport);
    pkt.set_sequence(seq);
    pkt.set_acknowledgement(ack);
    pkt.set_data_offset(5);
    pkt.set_flags(flags);
    pkt.set_window(1024);
    let csum = tcp::ipv4_checksum(&pkt.to_immutable(), &src, &dst);
    pkt.set_checksum(csum);
    if let Err(e) = tx.send_to(pkt, IpAddr::V4(dst)) {
        eprintln!("send {dport}: {e}");
    }
}

fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "domain",
        80 => "http",
        110 => "pop3",
        143 => "imap",
        443 => "https",
        445 => "microsoft-ds",
        993 => "imaps",
        995 => "pop3s",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8080 => "http-proxy",
        _ => "",
    }
}

fn run(args: Args) -> Result<(), String> {
    let ports = parse_ports(&args.ports)?;
    let target = resolve(&args.target)?;
    let src_ip = local_ip_for(target)?;
    let iface = find_interface(args.interface.as_deref(), src_ip)?;

    let mut rng = rand::rng();
    let sport: u16 = rng.random_range(40000..60000);
    let seq: u32 = rng.random();

    let (tx, _) = transport_channel(4096, Layer4(Ipv4(IpNextHeaderProtocols::Tcp)))
        .map_err(|e| format!("raw socket: {e} (run with sudo)"))?;
    let tx = Arc::new(Mutex::new(tx));

    // macOS doesn't deliver incoming tcp to raw sockets, so listen via bpf
    let cfg = datalink::Config {
        read_timeout: Some(Duration::from_millis(100)),
        ..Default::default()
    };
    let mut rx = match datalink::channel(&iface, cfg) {
        Ok(Channel::Ethernet(_, rx)) => rx,
        Ok(_) => return Err("unsupported channel type".into()),
        Err(e) => return Err(format!("{}: {e} (run with sudo)", iface.name)),
    };

    println!(
        "Scanning {} ({target}) from {src_ip} via {}, {} ports",
        args.target,
        iface.name,
        ports.len()
    );
    let started = Instant::now();

    let results: Arc<Mutex<BTreeMap<u16, State>>> = Arc::default();
    let stop = Arc::new(AtomicBool::new(false));

    let receiver = {
        let (results, stop, tx, ports) = (results.clone(), stop.clone(), tx.clone(), ports.clone());
        thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let Ok(frame) = rx.next() else { continue };
                let Some(eth) = EthernetPacket::new(frame) else { continue };
                if eth.get_ethertype() != EtherTypes::Ipv4 {
                    continue;
                }
                let Some(ip) = Ipv4Packet::new(eth.payload()) else { continue };
                if ip.get_next_level_protocol() != IpNextHeaderProtocols::Tcp
                    || ip.get_source() != target
                    || ip.get_destination() != src_ip
                {
                    continue;
                }
                let Some(tcp) = TcpPacket::new(ip.payload()) else { continue };
                let port = tcp.get_source();
                if tcp.get_destination() != sport || !ports.contains(&port) {
                    continue;
                }
                let flags = tcp.get_flags();
                let syn_ack = TcpFlags::SYN | TcpFlags::ACK;
                let state = if flags & syn_ack == syn_ack
                    && tcp.get_acknowledgement() == seq.wrapping_add(1)
                {
                    let mut tx = tx.lock().unwrap();
                    send_tcp(&mut tx, src_ip, target, sport, port, seq.wrapping_add(1), 0, TcpFlags::RST);
                    State::Open
                } else if flags & TcpFlags::RST != 0 {
                    State::Closed
                } else {
                    continue;
                };
                results.lock().unwrap().entry(port).or_insert(state);
            }
        })
    };

    for attempt in 0..2 {
        let pending: Vec<u16> = {
            let r = results.lock().unwrap();
            ports.iter().copied().filter(|p| !r.contains_key(p)).collect()
        };
        if pending.is_empty() {
            break;
        }
        for (i, &port) in pending.iter().enumerate() {
            send_tcp(&mut tx.lock().unwrap(), src_ip, target, sport, port, seq, 0, TcpFlags::SYN);
            if i % 50 == 49 {
                thread::sleep(Duration::from_millis(1));
            }
        }
        let wait = if attempt == 0 { args.timeout } else { args.timeout / 2 };
        thread::sleep(Duration::from_millis(wait));
    }

    stop.store(true, Ordering::Relaxed);
    let _ = receiver.join();

    let results = results.lock().unwrap();
    let state_of = |p: &u16| results.get(p).copied().unwrap_or(State::Filtered);
    let count = |s: State| ports.iter().filter(|p| state_of(p) == s).count();
    let (open, closed, filtered) = (count(State::Open), count(State::Closed), count(State::Filtered));

    let show_all = !args.open && ports.len() <= 25;
    println!("\n{:<10} {:<9} SERVICE", "PORT", "STATE");
    for p in &ports {
        let s = state_of(p);
        if s == State::Open || show_all {
            println!("{:<10} {:<9} {}", format!("{p}/tcp"), s.as_str(), service_name(*p));
        }
    }
    if !show_all {
        println!("(hidden: closed {closed}, filtered {filtered})");
    }
    println!(
        "\n{:.2}s: open {open}, closed {closed}, filtered {filtered}",
        started.elapsed().as_secs_f64()
    );
    Ok(())
}

fn main() {
    if let Err(e) = run(Args::parse()) {
        eprintln!("Error: {e}");
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::parse_ports;

    #[test]
    fn ports() {
        assert_eq!(parse_ports("80").unwrap().into_iter().collect::<Vec<_>>(), vec![80]);
        assert_eq!(parse_ports("443,22,80").unwrap().into_iter().collect::<Vec<_>>(), vec![22, 80, 443]);
        assert_eq!(parse_ports("20-22,22").unwrap().len(), 3);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("100-10").is_err());
        assert!(parse_ports("abc").is_err());
    }
}
