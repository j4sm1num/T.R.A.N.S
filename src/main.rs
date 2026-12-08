mod connect;
mod output;
mod ports;
#[cfg(unix)]
mod raw;
#[cfg(not(unix))]
#[path = "raw_unsupported.rs"]
mod raw;
mod scan;
mod service;
mod targets;

use std::collections::BTreeSet;
use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::process::exit;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};

use crate::output::{HostReport, Report, ViewOpts};
use crate::raw::{Mode, Probe, RawOpts};
use crate::scan::{HostScan, PortHit, PortState, Proto, Reason};

const EXAMPLES: &str = "\
Examples:
  sudo trans 192.168.1.1                      SYN scan of ports 1-1024 + common high ports
  sudo trans 192.168.1.0/24 -F --open         top 100 ports on a whole subnet, open only
  sudo trans example.com -p- -T4              all 65535 ports, fast timing
  sudo trans 10.0.0.1-50 -sS -sU -p T:22,80,U:53,161
  sudo trans host -A                          service versions + OS guess + reasons
       trans host -sT -p 1-1000               connect scan, no root needed
  sudo trans 10.0.0.0/24 -sn                  ping sweep only
  sudo trans host -oA scan                    write scan.txt/.json/.gnmap/.csv/.html
  sudo trans host --diff scan.json            show what changed since a saved scan
  sudo trans host --watch 300                 rescan every 5 min, print changes

Scan types (-s<X>): S=SYN  T=connect  U=UDP  F=FIN  N=NULL  X=Xmas  A=ACK
                    W=Window  M=Maimon  V=service versions  n=ping sweep only
Only scan networks you own or have permission to test.";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum ScanType {
    /// TCP SYN (half-open), needs root
    #[value(name = "S", alias = "syn")]
    Syn,
    /// TCP connect(), no root needed
    #[value(name = "T", alias = "connect")]
    Connect,
    /// UDP with protocol-specific payloads
    #[value(name = "U", alias = "udp")]
    Udp,
    /// TCP FIN (firewall evasion)
    #[value(name = "F", alias = "fin")]
    Fin,
    /// TCP with no flags
    #[value(name = "N", alias = "null")]
    Null,
    /// TCP FIN+PSH+URG
    #[value(name = "X", alias = "xmas")]
    Xmas,
    /// TCP ACK: maps firewall rules (filtered/unfiltered)
    #[value(name = "A", alias = "ack")]
    Ack,
    /// ACK scan reading the RST window size
    #[value(name = "W", alias = "window")]
    Window,
    /// TCP FIN+ACK
    #[value(name = "M", alias = "maimon")]
    Maimon,
    /// service/version detection
    #[value(name = "V", alias = "version")]
    Version,
    /// host discovery only
    #[value(name = "n", alias = "ping")]
    PingOnly,
}

impl ScanType {
    fn raw_mode(self) -> Option<Mode> {
        Some(match self {
            ScanType::Syn => Mode::Syn,
            ScanType::Udp => Mode::Udp,
            ScanType::Fin => Mode::Fin,
            ScanType::Null => Mode::Null,
            ScanType::Xmas => Mode::Xmas,
            ScanType::Ack => Mode::Ack,
            ScanType::Window => Mode::Window,
            ScanType::Maimon => Mode::Maimon,
            _ => return None,
        })
    }

    fn label(self) -> &'static str {
        match self {
            ScanType::Syn => "syn",
            ScanType::Connect => "connect",
            ScanType::Udp => "udp",
            ScanType::Fin => "fin",
            ScanType::Null => "null",
            ScanType::Xmas => "xmas",
            ScanType::Ack => "ack",
            ScanType::Window => "window",
            ScanType::Maimon => "maimon",
            ScanType::Version => "version",
            ScanType::PingOnly => "ping",
        }
    }
}

#[derive(Parser, Clone)]
#[command(
    name = "trans",
    version,
    about = "T.R.A.N.S (True Rust Available Network Scanner): fast port scanner with SYN/connect/UDP/FIN/NULL/Xmas/ACK/Window/Maimon scans, host discovery, service detection, OS guess, JSON/CSV/HTML output, scan diffs and watch mode.",
    after_help = EXAMPLES
)]
struct Args {
    /// Targets: IP, hostname, CIDR (10.0.0.0/24), range (10.0.0.1-50, 10.0.0.1-10.0.1.9), octets (10.0.*.1)
    targets: Vec<String>,

    /// Read targets from a file ("-" for stdin)
    #[arg(
        short = 'L',
        long = "list",
        value_name = "FILE",
        help_heading = "Targets"
    )]
    list: Option<String>,
    /// Exclude hosts/networks (comma separated, same syntax as targets)
    #[arg(long, value_name = "LIST", help_heading = "Targets")]
    exclude: Vec<String>,

    /// Scan type(s), nmap style: -sS -sT -sU -sF -sN -sX -sA -sW -sM -sV -sn
    #[arg(short = 's', long = "scan", value_enum, value_name = "TYPE", action = clap::ArgAction::Append, help_heading = "Scan")]
    scan: Vec<ScanType>,
    /// Host discovery: n = skip (treat all as up), any of E (ICMP echo), S (SYN 443), A (ACK 80). Default ESA
    #[arg(short = 'P', value_name = "METHODS", help_heading = "Scan")]
    ping: Option<String>,
    /// OS guess from TTL/TCP window
    #[arg(short = 'O', help_heading = "Scan")]
    os: bool,
    /// Aggressive: -sV -O --reason
    #[arg(short = 'A', help_heading = "Scan")]
    aggressive: bool,

    /// Ports: "22", "22,80", "1-1024", "-" or "all" (1-65535), "T:80,U:53". Default: 1-1024 + common high ports
    #[arg(short = 'p', long, help_heading = "Ports")]
    ports: Option<String>,
    /// Fast mode: top 100 TCP ports (top 30 UDP)
    #[arg(short = 'F', help_heading = "Ports")]
    fast: bool,
    /// Scan the N most common ports
    #[arg(long, value_name = "N", help_heading = "Ports")]
    top_ports: Option<usize>,
    /// Scan ports in order instead of randomly
    #[arg(short = 'r', help_heading = "Ports")]
    sequential: bool,

    /// Timing template 0 (paranoid) .. 5 (insane)
    #[arg(short = 'T', default_value_t = 3, value_parser = clap::value_parser!(u8).range(0..=5), help_heading = "Timing")]
    timing: u8,
    /// Max packets (or connects) per second, 0 = unlimited. Overrides -T
    #[arg(long, value_name = "PPS", help_heading = "Timing")]
    rate: Option<u64>,
    /// Reply timeout in ms. Overrides -T
    #[arg(short = 't', long, value_name = "MS", help_heading = "Timing")]
    timeout: Option<u64>,
    /// Retransmissions for unanswered probes. Overrides -T
    #[arg(long, value_name = "N", help_heading = "Timing")]
    retries: Option<u32>,
    /// Max simultaneous connects for -sT. Overrides -T
    #[arg(long, value_name = "N", help_heading = "Timing")]
    parallel: Option<usize>,
    /// Per-port timeout for service detection, ms
    #[arg(
        long,
        value_name = "MS",
        default_value_t = 3000,
        help_heading = "Timing"
    )]
    version_timeout: u64,

    /// Network interface (auto-detected by default)
    #[arg(short = 'e', long, help_heading = "Packets")]
    interface: Option<String>,
    /// Source port for raw scans
    #[arg(short = 'g', long, value_name = "PORT", help_heading = "Packets")]
    source_port: Option<u16>,
    /// IP time-to-live for raw probes
    #[arg(long, value_name = "N", help_heading = "Packets")]
    ttl: Option<u8>,

    /// Show only open (and open|filtered, unfiltered) ports
    #[arg(long, help_heading = "Output")]
    open: bool,
    /// Show why each port has its state, and the reply TTL
    #[arg(long, help_heading = "Output")]
    reason: bool,
    /// Verbose: down hosts, timing info (progress is shown whenever stderr is a terminal)
    #[arg(short = 'v', long, help_heading = "Output")]
    verbose: bool,
    /// Write output, nmap style: -oN FILE text, -oJ json, -oG grepable, -oC csv, -oH html, -oA BASE all of them
    #[arg(short = 'o', value_name = "FMT:FILE", action = clap::ArgAction::Append, help_heading = "Output")]
    output: Vec<String>,
    /// Print JSON to stdout instead of text (--diff/--watch changes then go to stderr)
    #[arg(long, help_heading = "Output")]
    json: bool,
    /// Compare with a previous JSON report and print the differences
    #[arg(long, value_name = "OLD.json", help_heading = "Output")]
    diff: Option<String>,
    /// Rescan every N seconds and print only what changed
    #[arg(long, value_name = "SECS", help_heading = "Output")]
    watch: Option<u64>,
}

struct Timing {
    rate: u64,
    timeout: Duration,
    retries: u32,
    parallel: usize,
}

fn timing(a: &Args) -> Timing {
    let (rate, timeout, retries, parallel) = match a.timing {
        0 => (2, 5000, 3, 1),
        1 => (20, 3000, 3, 10),
        2 => (300, 2000, 2, 100),
        3 => (20_000, 1500, 1, 1000),
        4 => (100_000, 1000, 1, 3000),
        _ => (0, 500, 0, 8000),
    };
    Timing {
        rate: a.rate.unwrap_or(rate),
        timeout: Duration::from_millis(a.timeout.unwrap_or(timeout).max(1)),
        retries: a.retries.unwrap_or(retries),
        parallel: a.parallel.unwrap_or(parallel).max(1),
    }
}

struct Plan {
    tcp_scan: Option<ScanType>,
    udp: bool,
    version: bool,
    ping_only: bool,
    tcp_ports: Vec<u16>,
    udp_ports: Vec<u16>,
}

impl Plan {
    /// Results kept per host while its group is scanned (discovery uses up to 3 probes).
    fn probes_per_host(&self) -> usize {
        let ports = if self.ping_only {
            0
        } else {
            self.tcp_scan.map_or(0, |_| self.tcp_ports.len())
                + if self.udp { self.udp_ports.len() } else { 0 }
        };
        ports.max(3)
    }
}

fn plan(a: &Args, root: bool) -> Result<Plan, String> {
    let mut version = a.aggressive;
    let mut ping_only = false;
    let mut udp = false;
    let mut tcp: Vec<ScanType> = Vec::new();
    for &s in &a.scan {
        match s {
            ScanType::Version => version = true,
            ScanType::PingOnly => ping_only = true,
            ScanType::Udp => udp = true,
            t if !tcp.contains(&t) => tcp.push(t),
            _ => {}
        }
    }
    if tcp.len() > 1 {
        return Err("only one TCP scan type at a time (you can add -sU)".into());
    }
    let mut tcp_scan = tcp.first().copied();
    if tcp_scan.is_none() && !udp && !ping_only {
        tcp_scan = Some(if root {
            ScanType::Syn
        } else {
            ScanType::Connect
        });
        if cfg!(windows) {
            eprintln!(
                "note: raw-packet scans aren't available on Windows, using connect scan (-sT)."
            );
        } else if !root {
            eprintln!(
                "note: not running as root, using connect scan (-sT). Use sudo for SYN scans."
            );
        }
    }
    if let Some(m) = a.ping.as_deref()
        && !m.eq_ignore_ascii_case("n")
    {
        if m.is_empty() || !m.chars().all(|c| "ESAesa".contains(c)) {
            return Err(format!(
                "unknown discovery methods '-P{m}' (use -Pn, or any of E, S, A)"
            ));
        }
        if !root {
            eprintln!(
                "note: -P{m} needs root; without it hosts are discovered with TCP connects to 80, 443, 22, 445, 3389."
            );
        }
    }
    if version && ping_only {
        eprintln!("note: -sV is ignored with -sn (no ports are scanned).");
    } else if version && tcp_scan.is_none() {
        eprintln!(
            "note: -sV only probes open TCP ports; add a TCP scan (e.g. -sS) to get versions."
        );
    }
    if !root {
        let needs_raw = udp || tcp_scan.and_then(ScanType::raw_mode).is_some();
        if needs_raw {
            return Err(if cfg!(windows) {
                "this scan type needs raw sockets, which Windows doesn't allow for TCP: use -sT"
                    .into()
            } else {
                "this scan type needs raw sockets: run with sudo (or use -sT)".into()
            });
        }
    }

    let (tcp_ports, udp_ports) = if let Some(spec) = &a.ports {
        let (t, u) = ports::split_proto_spec(spec);
        let t = if t.is_empty() {
            BTreeSet::new()
        } else {
            ports::parse_ports(&t)?
        };
        let u = if u.is_empty() {
            BTreeSet::new()
        } else {
            ports::parse_ports(&u)?
        };
        (t, u)
    } else if let Some(n) = a.top_ports {
        (ports::top(ports::TOP_TCP, n), ports::top(ports::TOP_UDP, n))
    } else if a.fast {
        (
            ports::top(ports::TOP_TCP, 100),
            ports::top(ports::TOP_UDP, 30),
        )
    } else {
        let mut t: BTreeSet<u16> = (1..=1024).collect();
        t.extend(ports::TOP_TCP);
        (t, ports::top(ports::TOP_UDP, usize::MAX))
    };
    if !ping_only {
        if tcp_scan.is_some() && tcp_ports.is_empty() {
            return Err("no TCP ports to scan (did you mean only U:...? then add -sU)".into());
        }
        if udp && udp_ports.is_empty() {
            return Err("no UDP ports to scan".into());
        }
    }
    Ok(Plan {
        tcp_scan,
        udp,
        version,
        ping_only,
        tcp_ports: tcp_ports.into_iter().collect(),
        udp_ports: udp_ports.into_iter().collect(),
    })
}

fn discover(
    a: &Args,
    t: &Timing,
    root: bool,
    ips: &[Ipv4Addr],
    hosts: &mut [HostScan],
) -> Result<(), String> {
    let methods = a.ping.as_deref().unwrap_or("ESA");
    if methods.eq_ignore_ascii_case("n") {
        for h in hosts.iter_mut() {
            h.up = true;
            h.up_reason = Reason::UserSet;
        }
        return Ok(());
    }
    if root {
        // methods were validated in plan()
        let probes = raw::discovery_probes(methods);
        let opts = raw_opts(a, t, false);
        let out = raw::run(Mode::Discover, ips, &probes, &opts)?;
        for (i, h) in hosts.iter_mut().enumerate() {
            if let Some((_, reason, _)) = (0..probes.len()).find_map(|p| out.get(i, p)) {
                h.up = true;
                h.up_reason = reason;
                h.merge_rtt(out.rtt[i]);
                h.ttl = h.ttl.or(out.ttl[i]);
            }
        }
    } else {
        // Unprivileged: a completed or refused connect proves the host is alive.
        let probe_ports = [80, 443, 22, 445, 3389];
        let opts = connect::ConnectOpts {
            parallel: t.parallel,
            timeout: t.timeout,
            retries: 0,
            randomize: false,
            progress: false,
            rate: t.rate,
        };
        let out = connect::run(ips, &probe_ports, &opts);
        for (i, h) in hosts.iter_mut().enumerate() {
            if let Some((_, reason)) = (0..probe_ports.len())
                .filter_map(|p| out.get(i, p))
                .find(|(s, _)| *s != PortState::Filtered)
            {
                h.up = true;
                h.up_reason = reason;
                h.merge_rtt(out.rtt[i]);
            }
        }
    }
    Ok(())
}

fn raw_opts(a: &Args, t: &Timing, progress: bool) -> RawOpts {
    RawOpts {
        rate: t.rate,
        timeout: t.timeout,
        retries: t.retries,
        sport: a.source_port,
        ttl: a.ttl,
        iface: a.interface.clone(),
        randomize: !a.sequential,
        progress,
    }
}

/// Upper bound on hosts x ports in flight at once. Engines keep a few bytes per probe and
/// every result is a `PortHit` until the group is turned into reports, so this bounds memory
/// (~50 MB) no matter how large the target list is. A /24 with default ports is one group.
const GROUP_CELLS: usize = 1 << 21;

/// Hosts per group for a plan probing `per_host` ports (or discovery probes) on each host.
fn group_size(per_host: usize) -> usize {
    (GROUP_CELLS / per_host.max(1)).max(1)
}

/// Discovery, port scans and service detection for one group of targets.
fn scan_group(
    a: &Args,
    t: &Timing,
    root: bool,
    plan: &Plan,
    targets: &[targets::Target],
    progress: bool,
    label: &str,
) -> Result<Vec<HostScan>, String> {
    let started = Instant::now();
    let mut hosts: Vec<HostScan> = targets.iter().cloned().map(HostScan::new).collect();
    let all_ips: Vec<Ipv4Addr> = targets.iter().map(|t| t.ip).collect();
    discover(a, t, root, &all_ips, &mut hosts)?;

    let up_idx: Vec<usize> = (0..hosts.len()).filter(|&i| hosts[i].up).collect();
    let up_ips: Vec<Ipv4Addr> = up_idx.iter().map(|&i| hosts[i].target.ip).collect();
    if a.verbose {
        eprintln!(
            "{label}discovery: {}/{} hosts up ({:.2}s)",
            up_idx.len(),
            hosts.len(),
            started.elapsed().as_secs_f64()
        );
    }
    if plan.ping_only || up_ips.is_empty() {
        return Ok(hosts);
    }

    let mut jobs: Vec<(ScanType, Proto, &[u16])> = Vec::new();
    if let Some(s) = plan.tcp_scan {
        jobs.push((s, Proto::Tcp, &plan.tcp_ports));
    }
    if plan.udp {
        jobs.push((ScanType::Udp, Proto::Udp, &plan.udp_ports));
    }

    for (stype, proto, ports) in jobs {
        let phase = Instant::now();
        if let Some(mode) = stype.raw_mode() {
            let probes = Probe::ports(mode, ports);
            let out = raw::run(mode, &up_ips, &probes, &raw_opts(a, t, progress))?;
            if out.send_failures > 0 {
                eprintln!("warning: {} probes could not be sent", out.send_failures);
            }
            for (k, &hi) in up_idx.iter().enumerate() {
                let h = &mut hosts[hi];
                h.merge_rtt(out.rtt[k]);
                h.ttl = out.ttl[k].or(h.ttl);
                h.window = out.window[k].or(h.window);
                h.ports.reserve(ports.len());
                for (p, &port) in ports.iter().enumerate() {
                    let (state, reason, ttl) = out
                        .get(k, p)
                        .map(|(s, r, ttl)| (s, r, Some(ttl)))
                        .unwrap_or((mode.silent_state(), Reason::NoResponse, None));
                    h.ports.push(PortHit {
                        port,
                        proto,
                        state,
                        reason,
                        ttl,
                        service: None,
                    });
                }
            }
        } else {
            let opts = connect::ConnectOpts {
                parallel: t.parallel,
                timeout: t.timeout,
                retries: t.retries,
                randomize: !a.sequential,
                progress,
                rate: t.rate,
            };
            let out = connect::run(&up_ips, ports, &opts);
            for (k, &hi) in up_idx.iter().enumerate() {
                let h = &mut hosts[hi];
                h.merge_rtt(out.rtt[k]);
                h.ports.reserve(ports.len());
                for (p, &port) in ports.iter().enumerate() {
                    let (state, reason) = out
                        .get(k, p)
                        .unwrap_or((PortState::Filtered, Reason::NoResponse));
                    h.ports.push(PortHit {
                        port,
                        proto,
                        state,
                        reason,
                        ttl: None,
                        service: None,
                    });
                }
            }
        }
        if a.verbose {
            eprintln!(
                "{label}{} scan: {} probes in {:.2}s",
                stype.label(),
                ports.len() * up_ips.len(),
                phase.elapsed().as_secs_f64()
            );
        }
    }

    if plan.version {
        let phase = Instant::now();
        let mut jobs = Vec::new();
        let mut slots = Vec::new();
        for (hi, h) in hosts.iter().enumerate() {
            for (pi, p) in h.ports.iter().enumerate() {
                if p.proto == Proto::Tcp && p.state == PortState::Open {
                    jobs.push((h.target.ip, p.port));
                    slots.push((hi, pi));
                }
            }
        }
        let found = service::detect(&jobs, Duration::from_millis(a.version_timeout), 64);
        for ((hi, pi), info) in slots.into_iter().zip(found) {
            hosts[hi].ports[pi].service = info.map(Box::new);
        }
        if a.verbose {
            eprintln!(
                "{label}service detection: {} ports in {:.2}s",
                jobs.len(),
                phase.elapsed().as_secs_f64()
            );
        }
    }

    for h in &mut hosts {
        h.ports.sort_by_key(|p| (p.proto, p.port));
    }
    Ok(hosts)
}

/// Scans every target, a group at a time. `on_hosts` gets each group's reports as soon as
/// they are ready, so big scans can print results as they go.
fn scan_once(
    a: &Args,
    targets: &[targets::Target],
    root: bool,
    plan: &Plan,
    on_hosts: &mut dyn FnMut(&[HostReport]),
) -> Result<Report, String> {
    let t = timing(a);
    let started = Instant::now();
    let started_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // A \r-redrawn progress line only makes sense on a terminal, verbose or not.
    let progress = std::io::stderr().is_terminal();
    let view = view_opts(a);

    let per_group = group_size(plan.probes_per_host());
    let ngroups = targets.len().div_ceil(per_group);
    let mut reports = Vec::with_capacity(targets.len());
    for (g, chunk) in targets.chunks(per_group).enumerate() {
        let label = if ngroups > 1 {
            format!("[group {}/{ngroups}] ", g + 1)
        } else {
            String::new()
        };
        // Raw per-port results are dropped here: only the (collapsed) reports are kept.
        let hosts = scan_group(a, &t, root, plan, chunk, progress, &label)?;
        let built = output::build(&hosts, &view);
        on_hosts(&built);
        reports.extend(built);
    }

    let mut scan_types: Vec<String> = Vec::new();
    if plan.ping_only {
        scan_types.push("ping".into());
    }
    scan_types.extend(plan.tcp_scan.map(|s| s.label().to_string()));
    if plan.udp {
        scan_types.push("udp".into());
    }
    if plan.version {
        scan_types.push("version".into());
    }
    Ok(Report {
        tool: "trans".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        command: std::env::args().collect::<Vec<_>>().join(" "),
        started_unix,
        elapsed_secs: started.elapsed().as_secs_f64(),
        scan_types,
        hosts_scanned: reports.len(),
        hosts_up: reports.iter().filter(|h| h.up).count(),
        hosts: reports,
    })
}

fn view_opts(a: &Args) -> ViewOpts {
    ViewOpts {
        only_open: a.open,
        reason: a.reason || a.aggressive,
        show_down: a.verbose,
        os: a.os || a.aggressive,
    }
}

fn write_outputs(a: &Args, r: &Report) -> Result<(), String> {
    let write =
        |path: &str, data: String| std::fs::write(path, data).map_err(|e| format!("{path}: {e}"));
    let json = || serde_json::to_string_pretty(r).map_err(|e| e.to_string());
    for spec in &a.output {
        let Some((fmt, path)) = spec.split_once(':') else {
            return Err(format!("bad output spec '{spec}', use e.g. -oJ scan.json"));
        };
        match fmt.to_ascii_uppercase().as_str() {
            "N" => write(
                path,
                output::text(
                    r,
                    &ViewOpts {
                        show_down: true,
                        ..view_opts(a)
                    },
                ),
            )?,
            "J" => write(path, json()?)?,
            "G" => write(path, output::grepable(r))?,
            "C" => write(path, output::csv(r))?,
            "H" => write(path, output::html(r))?,
            "A" => {
                write(
                    &format!("{path}.txt"),
                    output::text(
                        r,
                        &ViewOpts {
                            show_down: true,
                            ..view_opts(a)
                        },
                    ),
                )?;
                write(&format!("{path}.json"), json()?)?;
                write(&format!("{path}.gnmap"), output::grepable(r))?;
                write(&format!("{path}.csv"), output::csv(r))?;
                write(&format!("{path}.html"), output::html(r))?;
            }
            f => {
                return Err(format!(
                    "unknown output format '-o{f}' (use N, J, G, C, H or A)"
                ));
            }
        }
    }
    Ok(())
}

fn hint_if_down(a: &Args, r: &Report) {
    if r.hosts_scanned == 1 && r.hosts_up == 0 && a.ping.is_none() {
        eprintln!("Note: host seems down. If it is really up but blocking pings, try -Pn");
    }
}

fn run(a: Args) -> Result<(), String> {
    let mut specs = a.targets.clone();
    if let Some(list) = &a.list {
        specs.extend(targets::read_list(list)?);
    }
    if specs.is_empty() {
        return Err("no targets given (see --help)".into());
    }
    let targets = targets::expand(&specs, &a.exclude)?;
    if targets.is_empty() {
        return Err("all targets were excluded".into());
    }

    let root = raw::is_root();
    let plan = plan(&a, root)?;
    let view = view_opts(&a);

    if !a.json {
        let what = if plan.ping_only {
            "host discovery".to_string()
        } else {
            let mut parts = Vec::new();
            if let Some(s) = plan.tcp_scan {
                parts.push(format!(
                    "{} tcp ports ({})",
                    plan.tcp_ports.len(),
                    s.label()
                ));
            }
            if plan.udp {
                parts.push(format!("{} udp ports", plan.udp_ports.len()));
            }
            parts.join(" + ")
        };
        let first = &targets[0];
        let tgt = if targets.len() == 1 {
            match &first.name {
                Some(n) => format!("{n} ({})", first.ip),
                None => first.ip.to_string(),
            }
        } else {
            format!("{} hosts", targets.len())
        };
        println!(
            "T.R.A.N.S {}: scanning {tgt}, {what}",
            env!("CARGO_PKG_VERSION")
        );
    }

    let previous: Option<Report> = match &a.diff {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            Some(
                serde_json::from_str(&text)
                    .map_err(|e| format!("{path}: not a trans JSON report: {e}"))?,
            )
        }
        None => None,
    };

    // Text results are printed group by group as they finish; JSON needs the whole report.
    let json = a.json;
    let report = scan_once(&a, &targets, root, &plan, &mut |hosts| {
        if !json {
            print!("{}", output::text_hosts(hosts, &view));
        }
    })?;
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", output::text_footer(&report));
        hint_if_down(&a, &report);
    }
    write_outputs(&a, &report)?;

    // With --json, stdout must stay one valid JSON document: changes go to stderr.
    let emit = |line: &str| {
        if a.json {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
    };

    if let Some(old) = &previous {
        let changes = output::diff(old, &report);
        emit(&format!(
            "\nChanges since {}:",
            a.diff.as_deref().unwrap_or("")
        ));
        if changes.is_empty() {
            emit("  (none)");
        }
        for c in changes {
            emit(&format!("  {c}"));
        }
    }

    if let Some(secs) = a.watch {
        let secs = secs.max(1);
        let mut last = report;
        loop {
            thread::sleep(Duration::from_secs(secs));
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // A monitor must survive a network hiccup: report it and try again next round.
            let next = match scan_once(&a, &targets, root, &plan, &mut |_| {}) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[{now}] scan failed: {e} (retrying in {secs}s)");
                    continue;
                }
            };
            let changes = output::diff(&last, &next);
            if changes.is_empty() {
                if a.verbose {
                    eprintln!("[{now}] no changes ({:.2}s)", next.elapsed_secs);
                }
            } else {
                for c in &changes {
                    emit(&format!("[{now}] {c}"));
                }
            }
            if let Err(e) = write_outputs(&a, &next) {
                eprintln!("[{now}] {e}");
            }
            last = next;
        }
    }
    Ok(())
}

/// clap can't take two values when the first is glued to the flag (`-oN file`),
/// so turn nmap-style `-oX FILE` into `-o X:FILE` before parsing.
fn nmap_style_args() -> Vec<String> {
    let mut out = Vec::new();
    let mut it = std::env::args();
    while let Some(a) = it.next() {
        if a.len() == 3 && a.starts_with("-o") && a.as_bytes()[2].is_ascii_alphabetic() {
            let fmt = &a[2..];
            match it.next() {
                Some(file) => {
                    out.push("-o".into());
                    out.push(format!("{fmt}:{file}"));
                }
                None => out.push(a),
            }
        } else {
            out.push(a);
        }
    }
    out
}

fn main() {
    if let Err(e) = run(Args::parse_from(nmap_style_args())) {
        eprintln!("Error: {e}");
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cli: &str) -> Args {
        Args::try_parse_from(std::iter::once("trans").chain(cli.split_whitespace())).unwrap()
    }

    #[test]
    fn ping_methods_are_validated() {
        assert!(plan(&args("h -Pn"), true).is_ok());
        assert!(plan(&args("h -PE"), true).is_ok());
        assert!(
            plan(&args("h -PSA"), false).is_ok(),
            "accepted without root too (with a note)"
        );
        let err = plan(&args("h -Px"), false).err().unwrap();
        assert!(err.contains("-Px"), "{err}");
        assert!(plan(&args("h -PEx"), true).is_err());
    }

    #[test]
    fn grouping_bounds_memory() {
        // default ports: a /24 is still a single group
        let p = plan(&args("h"), true).unwrap();
        assert_eq!(p.probes_per_host(), 1152);
        assert!(group_size(p.probes_per_host()) >= 1024);
        // all ports: small groups, never zero
        let p = plan(&args("h -p- -sS -sU"), true).unwrap();
        assert_eq!(p.probes_per_host(), 2 * 65535);
        assert!(group_size(p.probes_per_host()) >= 1);
        assert!(group_size(p.probes_per_host()) * p.probes_per_host() <= GROUP_CELLS * 2);
        // ping sweep: discovery probes only
        let p = plan(&args("h -sn"), true).unwrap();
        assert_eq!(p.probes_per_host(), 3);
        // a /8 with default ports never holds more than GROUP_CELLS results
        let per = group_size(1152);
        assert!(per * 1152 <= GROUP_CELLS);
    }

    #[test]
    fn scan_plan() {
        let p = plan(&args("h -sS -sU -p T:22,U:53"), true).unwrap();
        assert_eq!(
            (p.tcp_scan, p.udp, p.tcp_ports, p.udp_ports),
            (Some(ScanType::Syn), true, vec![22], vec![53])
        );
        assert_eq!(
            plan(&args("h"), false).unwrap().tcp_scan,
            Some(ScanType::Connect)
        );
        assert!(plan(&args("h -sS -sF"), true).is_err());
        assert!(plan(&args("h -sS"), false).is_err());
    }
}
