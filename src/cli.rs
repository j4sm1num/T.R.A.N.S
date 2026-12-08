//! Command line: options, their parsing, and the scan plan built from them.
//!
//! The syntax reads left to right as "what, how, what to show, where to save":
//!
//!   trans 10.0.0.0/24 -p top100 -u 53 --speed fast --open -o scan.json

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, ValueEnum};

use crate::ports;
use crate::raw::Mode;

const EXAMPLES: &str = "\
Examples:
  sudo trans 192.168.1.1                       default ports (1-1024 + popular), SYN probes
  sudo trans 192.168.1.0/24 -p top100 --open   100 most popular ports on a subnet, open only
  sudo trans example.com -p all --speed fast   every TCP port, faster
  sudo trans 10.0.0.1-50 -p 22,80 -u 53,161    TCP 22 and 80, UDP 53 and 161
  sudo trans host --deep                       services, OS guess and reasons
       trans host -m connect -p 1-1000         no root needed
  sudo trans 10.0.0.0/24 --sweep               only list the hosts that are up
  sudo trans host -o scan                      save scan.txt/.json/.csv/.html/.grep
  sudo trans host --compare scan.json          what changed since a saved scan
  sudo trans host --every 5m                   rescan every 5 minutes, print changes

Port lists mix numbers, ranges and words: 22,80  1-1024  8000-  all  top  top100  default
Durations: 500ms  2s  1.5s  5m  1h  (a bare number means seconds)
Only scan networks you own or have permission to test.";

/// How TCP ports are probed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Method {
    /// half-open SYN, the default as root
    Syn,
    /// full TCP connect(), works without root
    Connect,
    /// lone FIN, slips past some stateless firewalls
    Fin,
    /// no flags at all
    Null,
    /// FIN+PSH+URG
    Xmas,
    /// ACK only: maps firewall rules (filtered / unfiltered)
    Ack,
    /// ACK, reading the window of the RST reply
    Window,
    /// FIN+ACK
    Maimon,
}

impl Method {
    /// Raw-packet mode, or None for connect().
    pub fn raw_mode(self) -> Option<Mode> {
        Some(match self {
            Method::Syn => Mode::Syn,
            Method::Connect => return None,
            Method::Fin => Mode::Fin,
            Method::Null => Mode::Null,
            Method::Xmas => Mode::Xmas,
            Method::Ack => Mode::Ack,
            Method::Window => Mode::Window,
            Method::Maimon => Mode::Maimon,
        })
    }

    /// Name as typed on the command line (and stored in JSON reports).
    pub fn label(self) -> &'static str {
        match self {
            Method::Syn => "syn",
            Method::Connect => "connect",
            Method::Fin => "fin",
            Method::Null => "null",
            Method::Xmas => "xmas",
            Method::Ack => "ack",
            Method::Window => "window",
            Method::Maimon => "maimon",
        }
    }
}

/// Speed presets; digits 0-5 work too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Speed {
    /// 2 probes/s, one at a time
    #[value(alias = "0")]
    Crawl,
    /// 20 probes/s
    #[value(alias = "1")]
    Slow,
    /// 300 probes/s
    #[value(alias = "2")]
    Gentle,
    /// 20 000 probes/s (default)
    #[value(alias = "3")]
    Normal,
    /// 100 000 probes/s, shorter timeouts
    #[value(alias = "4")]
    Fast,
    /// unlimited, no retries: rate-limited hosts show false "filtered"
    #[value(alias = "5")]
    Max,
}

/// Host discovery probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Ping {
    /// ICMP echo request
    Icmp,
    /// SYN to port 443
    Syn,
    /// ACK to port 80
    Ack,
}

#[derive(Parser)]
#[command(
    name = "trans",
    version,
    about = "T.R.A.N.S (True Rust Available Network Scanner): fast port scanner with SYN/connect/UDP/FIN/NULL/Xmas/ACK/Window/Maimon probes, host discovery, service detection, OS guess, JSON/CSV/HTML output, scan comparison and monitoring.",
    after_help = EXAMPLES
)]
pub struct Args {
    /// IP, hostname, CIDR (10.0.0.0/24), range (10.0.0.1-50, 10.0.0.1-10.0.1.9), octets (10.0.*.1)
    pub targets: Vec<String>,

    /// Read more targets from a file ("-" for stdin)
    #[arg(short = 'f', long, value_name = "FILE", help_heading = "Targets")]
    pub from: Option<String>,
    /// Skip these hosts/networks (comma separated, same syntax as targets)
    #[arg(short = 'x', long, value_name = "LIST", help_heading = "Targets")]
    pub exclude: Vec<String>,

    /// TCP ports [default: 1-1024 + popular]. Not scanned when only -u is given
    #[arg(short = 'p', long, value_name = "PORTS", help_heading = "What to scan")]
    pub ports: Option<String>,
    /// UDP ports, e.g. 53,161 or top
    #[arg(short = 'u', long, value_name = "PORTS", help_heading = "What to scan")]
    pub udp: Option<String>,
    /// How TCP ports are probed [default: syn as root, connect otherwise]
    #[arg(short = 'm', long, value_enum, help_heading = "What to scan")]
    pub method: Option<Method>,
    /// Only find the hosts that are up, scan no ports
    #[arg(long, help_heading = "What to scan")]
    pub sweep: bool,

    /// Discovery probes [default: icmp,syn,ack; without root: TCP connects]
    #[arg(
        long,
        value_enum,
        value_delimiter = ',',
        value_name = "PROBES",
        conflicts_with = "assume_up",
        help_heading = "Finding hosts"
    )]
    pub ping: Vec<Ping>,
    /// Skip discovery and treat every host as up
    #[arg(short = 'a', long, help_heading = "Finding hosts")]
    pub assume_up: bool,

    /// Identify the services on open TCP ports (banners, HTTP, TLS...)
    #[arg(short = 's', long, help_heading = "Details")]
    pub services: bool,
    /// Guess the OS from reply TTL and TCP window
    #[arg(long, help_heading = "Details")]
    pub os: bool,
    /// Show why each port has its state, and the reply TTL
    #[arg(long, help_heading = "Details")]
    pub why: bool,
    /// All of the above: --services --os --why
    #[arg(short = 'd', long, help_heading = "Details")]
    pub deep: bool,

    /// Speed preset (or 0-5)
    #[arg(short = 't', long, value_enum, default_value_t = Speed::Normal, help_heading = "Speed")]
    pub speed: Speed,
    /// Max probes per second, 0 = unlimited (overrides --speed)
    #[arg(long, value_name = "PPS", help_heading = "Speed")]
    pub rate: Option<u64>,
    /// How long to wait for a reply (overrides --speed)
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, help_heading = "Speed")]
    pub timeout: Option<Duration>,
    /// Resends for unanswered probes (overrides --speed)
    #[arg(long, value_name = "N", help_heading = "Speed")]
    pub retries: Option<u32>,
    /// Max simultaneous connects for -m connect (overrides --speed)
    #[arg(long, value_name = "N", help_heading = "Speed")]
    pub parallel: Option<usize>,
    /// Per-port time limit for --services
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, default_value = "3s", help_heading = "Speed")]
    pub service_timeout: Duration,
    /// Probe ports and hosts in order instead of shuffled
    #[arg(long, help_heading = "Speed")]
    pub in_order: bool,

    /// Network interface [default: the one that routes to the target]
    #[arg(short = 'i', long, value_name = "NAME", help_heading = "Packets")]
    pub iface: Option<String>,
    /// Source port for raw probes
    #[arg(long, value_name = "PORT", help_heading = "Packets")]
    pub source_port: Option<u16>,
    /// IP time-to-live for raw probes
    #[arg(long, value_name = "N", help_heading = "Packets")]
    pub ttl: Option<u8>,

    /// Show only open ports (and open|filtered, unfiltered)
    #[arg(long, help_heading = "Output")]
    pub open: bool,
    /// Also show hosts that are down, and timings
    #[arg(short = 'v', long, help_heading = "Output")]
    pub verbose: bool,
    /// Save a report; the extension picks the format (.txt .json .csv .html .grep), none = all five
    #[arg(short = 'o', long, value_name = "FILE", help_heading = "Output")]
    pub save: Vec<PathBuf>,
    /// Print the report as JSON (changes from --compare/--every go to stderr)
    #[arg(long, help_heading = "Output")]
    pub json: bool,
    /// Compare with a saved JSON report and print what changed
    #[arg(long, value_name = "OLD.json", help_heading = "Output")]
    pub compare: Option<PathBuf>,
    /// Keep rescanning at this interval and print only what changed
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, help_heading = "Output")]
    pub every: Option<Duration>,
}

/// Flags of the old nmap-style syntax and what replaced them. Some would otherwise be
/// misread silently (`-sV` as `-s -V` prints the version, `-oA x` saves to a file named
/// "A" and scans a host named "x"), so they are caught before parsing.
const RENAMED: &[(&str, &str)] = &[
    ("-sS", "-m syn"),
    ("-sT", "-m connect"),
    ("-sF", "-m fin"),
    ("-sN", "-m null"),
    ("-sX", "-m xmas"),
    ("-sA", "-m ack"),
    ("-sW", "-m window"),
    ("-sM", "-m maimon"),
    ("-sU", "-u PORTS (e.g. -u top)"),
    ("-sV", "-s / --services"),
    ("-sn", "--sweep"),
    ("-Pn", "-a / --assume-up"),
    ("-PE", "--ping icmp"),
    ("-PS", "--ping syn"),
    ("-PA", "--ping ack"),
    ("-A", "-d / --deep"),
    ("-O", "--os"),
    ("-F", "-p top100"),
    ("-r", "--in-order"),
    ("-e", "-i / --iface"),
    ("-g", "--source-port"),
    ("-L", "-f / --from"),
    ("-oN", "-o FILE.txt"),
    ("-oJ", "-o FILE.json"),
    ("-oG", "-o FILE.grep"),
    ("-oC", "-o FILE.csv"),
    ("-oH", "-o FILE.html"),
    ("-oA", "-o FILE (no extension: every format)"),
    ("--reason", "--why"),
    ("--diff", "--compare"),
    ("--watch", "--every (e.g. --every 5m)"),
    ("--top-ports", "-p topN (e.g. -p top100)"),
    ("--version-timeout", "--service-timeout"),
    ("--list", "-f / --from"),
];

/// Explains any old-syntax flags among `args`, or None if there are none.
pub fn old_syntax_hint(args: &[String]) -> Option<String> {
    let mut lines = Vec::new();
    for arg in args.iter().skip(1).take_while(|a| *a != "--") {
        let flag = arg.split('=').next().unwrap_or(arg);
        let timing =
            flag.len() == 3 && flag.starts_with("-T") && flag.as_bytes()[2].is_ascii_digit();
        if let Some((old, new)) = RENAMED.iter().find(|(old, _)| *old == flag) {
            lines.push(format!("  {old:<18} ->  {new}"));
        } else if timing {
            lines.push(format!(
                "  {flag:<18} ->  -t {} (or a name: crawl .. max)",
                &flag[2..]
            ));
        }
    }
    (!lines.is_empty()).then(|| {
        format!(
            "trans has its own syntax now; replace:\n{}\nSee trans --help for everything.",
            lines.join("\n")
        )
    })
}

/// "500ms", "2s", "1.5s", "5m", "1h"; a bare number means seconds.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim().to_ascii_lowercase();
    let split = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num
        .parse()
        .map_err(|_| format!("'{s}' is not a duration (use e.g. 500ms, 2s, 5m)"))?;
    let secs = match unit.trim() {
        "" | "s" | "sec" => n,
        "ms" => n / 1000.0,
        "m" | "min" => n * 60.0,
        "h" => n * 3600.0,
        u => return Err(format!("unknown time unit '{u}' (use ms, s, m or h)")),
    };
    if !secs.is_finite() || secs <= 0.0 {
        return Err(format!("'{s}' must be longer than zero"));
    }
    Ok(Duration::from_secs_f64(secs))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
    Csv,
    Html,
    Grep,
}

impl Format {
    const ALL: [(Format, &'static str); 5] = [
        (Format::Text, "txt"),
        (Format::Json, "json"),
        (Format::Csv, "csv"),
        (Format::Html, "html"),
        (Format::Grep, "grep"),
    ];
}

/// Files to write for one `--save` path: the extension picks the format, no extension
/// means every format (`scan` -> scan.txt, scan.json, ...).
pub fn save_files(path: &Path) -> Result<Vec<(Format, PathBuf)>, String> {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return Ok(Format::ALL
            .iter()
            .map(|&(f, ext)| {
                let mut name = path.as_os_str().to_owned();
                name.push(".");
                name.push(ext);
                (f, PathBuf::from(name))
            })
            .collect());
    };
    let ext = ext.to_ascii_lowercase();
    let format = match ext.as_str() {
        "htm" => Format::Html,
        "text" => Format::Text,
        e => Format::ALL
            .iter()
            .find(|(_, x)| *x == e)
            .map(|(f, _)| *f)
            .ok_or_else(|| {
                format!(
                    "{}: unknown report format '.{e}' (use .txt .json .csv .html .grep, or no extension for all)",
                    path.display()
                )
            })?,
    };
    Ok(vec![(format, path.to_path_buf())])
}

pub struct Timing {
    pub rate: u64,
    pub timeout: Duration,
    pub retries: u32,
    pub parallel: usize,
}

impl Args {
    pub fn timing(&self) -> Timing {
        let (rate, timeout_ms, retries, parallel) = match self.speed {
            Speed::Crawl => (2, 5000, 3, 1),
            Speed::Slow => (20, 3000, 3, 10),
            Speed::Gentle => (300, 2000, 2, 100),
            Speed::Normal => (20_000, 1500, 1, 1000),
            Speed::Fast => (100_000, 1000, 1, 3000),
            Speed::Max => (0, 500, 0, 8000),
        };
        Timing {
            rate: self.rate.unwrap_or(rate),
            timeout: self
                .timeout
                .unwrap_or(Duration::from_millis(timeout_ms))
                .max(Duration::from_millis(1)),
            retries: self.retries.unwrap_or(retries),
            parallel: self.parallel.unwrap_or(parallel).max(1),
        }
    }

    pub fn show_why(&self) -> bool {
        self.why || self.deep
    }

    pub fn show_os(&self) -> bool {
        self.os || self.deep
    }

    /// Probes for discovery, or None with --assume-up.
    pub fn ping_probes(&self) -> Option<Vec<Ping>> {
        if self.assume_up {
            None
        } else if self.ping.is_empty() {
            Some(vec![Ping::Icmp, Ping::Syn, Ping::Ack])
        } else {
            Some(self.ping.clone())
        }
    }
}

pub struct Plan {
    /// TCP probing method, None when only UDP is scanned.
    pub tcp: Option<Method>,
    pub udp: bool,
    pub services: bool,
    pub sweep: bool,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    /// Report files, checked before scanning so a typo doesn't waste a long scan.
    pub saves: Vec<(Format, PathBuf)>,
}

impl Plan {
    /// Results kept per host while its group is scanned (discovery uses up to 3 probes).
    pub fn probes_per_host(&self) -> usize {
        let ports = if self.sweep {
            0
        } else {
            self.tcp.map_or(0, |_| self.tcp_ports.len())
                + if self.udp { self.udp_ports.len() } else { 0 }
        };
        ports.max(3)
    }
}

pub fn plan(a: &Args, root: bool) -> Result<Plan, String> {
    let services = a.services || a.deep;
    let udp = a.udp.is_some();
    // TCP is scanned unless the user asked for UDP ports only (or for a sweep).
    let tcp = if a.sweep || (udp && a.ports.is_none()) {
        None
    } else {
        Some(a.method.unwrap_or_else(|| {
            if cfg!(windows) {
                eprintln!("note: raw-packet probes aren't available on Windows, using -m connect.");
            } else if !root {
                eprintln!("note: not running as root, using -m connect. Use sudo for SYN probes.");
            }
            if root { Method::Syn } else { Method::Connect }
        }))
    };

    if !a.ping.is_empty() && !root {
        eprintln!(
            "note: --ping needs root; without it hosts are found with TCP connects to 80, 443, 22, 445, 3389."
        );
    }
    if services && a.sweep {
        eprintln!("note: --services is ignored with --sweep (no ports are scanned).");
    } else if services && tcp.is_none() {
        eprintln!("note: --services only looks at open TCP ports; add -p to scan TCP too.");
    }
    if !root && !a.sweep {
        if tcp.and_then(Method::raw_mode).is_some() {
            return Err(if cfg!(windows) {
                "this method needs raw sockets, which Windows doesn't allow for TCP: use -m connect"
                    .into()
            } else {
                "this method needs raw sockets: run with sudo, or use -m connect".into()
            });
        }
        if udp {
            return Err(if cfg!(windows) {
                "UDP scanning needs raw sockets, which aren't available on Windows".into()
            } else {
                "UDP scanning needs raw sockets: run with sudo".into()
            });
        }
    }

    let tcp_ports: BTreeSet<u16> =
        ports::parse_ports(a.ports.as_deref().unwrap_or("default"), false)
            .map_err(|e| format!("-p: {e}"))?;
    let udp_ports: BTreeSet<u16> = match &a.udp {
        Some(spec) => ports::parse_ports(spec, true).map_err(|e| format!("-u: {e}"))?,
        None => BTreeSet::new(),
    };
    let mut saves = Vec::new();
    for path in &a.save {
        saves.extend(save_files(path)?);
    }
    Ok(Plan {
        tcp,
        udp: udp && !a.sweep,
        services,
        sweep: a.sweep,
        tcp_ports: tcp_ports.into_iter().collect(),
        udp_ports: udp_ports.into_iter().collect(),
        saves,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(cli: &str) -> Args {
        Args::try_parse_from(std::iter::once("trans").chain(cli.split_whitespace())).unwrap()
    }

    fn rejects(cli: &str) -> bool {
        Args::try_parse_from(std::iter::once("trans").chain(cli.split_whitespace())).is_err()
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("500ms"), Ok(Duration::from_millis(500)));
        assert_eq!(parse_duration("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(parse_duration("1.5s"), Ok(Duration::from_millis(1500)));
        assert_eq!(parse_duration("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_duration("1h"), Ok(Duration::from_secs(3600)));
        assert_eq!(parse_duration("30"), Ok(Duration::from_secs(30)));
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("5 days").is_err());
        assert!(parse_duration("fast").is_err());
    }

    #[test]
    fn save_formats() {
        let one = |p: &str| save_files(Path::new(p)).unwrap();
        assert_eq!(
            one("scan.json"),
            vec![(Format::Json, PathBuf::from("scan.json"))]
        );
        assert_eq!(one("r/scan.HTML")[0].0, Format::Html);
        assert_eq!(one("scan.grep")[0].0, Format::Grep);
        let all = one("out/scan");
        assert_eq!(all.len(), 5);
        assert!(all.contains(&(Format::Csv, PathBuf::from("out/scan.csv"))));
        let err = save_files(Path::new("scan.xml")).unwrap_err();
        assert!(err.contains(".xml"), "{err}");
    }

    #[test]
    fn what_gets_scanned() {
        // defaults
        let p = plan(&args("h"), true).unwrap();
        assert_eq!(
            (p.tcp, p.udp, p.tcp_ports.len()),
            (Some(Method::Syn), false, 1152)
        );
        assert_eq!(plan(&args("h"), false).unwrap().tcp, Some(Method::Connect));
        // UDP only, then both
        let p = plan(&args("h -u 53,161"), true).unwrap();
        assert_eq!(
            (p.tcp, p.udp, p.udp_ports.clone()),
            (None, true, vec![53, 161])
        );
        let p = plan(&args("h -p 22,80 -u 53"), true).unwrap();
        assert_eq!(
            (p.tcp, p.tcp_ports, p.udp_ports),
            (Some(Method::Syn), vec![22, 80], vec![53])
        );
        // method, sweep
        assert_eq!(
            plan(&args("h -m fin"), true).unwrap().tcp,
            Some(Method::Fin)
        );
        let p = plan(&args("h --sweep -u 53"), true).unwrap();
        assert!(p.sweep && p.tcp.is_none() && !p.udp);
        // raw-only things without root
        assert!(plan(&args("h -m syn"), false).is_err());
        assert!(plan(&args("h -u top"), false).is_err());
        assert!(plan(&args("h -m connect"), false).is_ok());
        // bad port lists name the flag
        assert!(
            plan(&args("h -p 0"), true)
                .err()
                .unwrap()
                .starts_with("-p:")
        );
        assert!(
            plan(&args("h -u x"), true)
                .err()
                .unwrap()
                .starts_with("-u:")
        );
    }

    #[test]
    fn flags_read_naturally() {
        let a = args("h --deep -t fast --timeout 750ms --every 5m -o scan.json --compare old.json");
        assert!(a.show_why() && a.show_os() && plan(&a, true).unwrap().services);
        assert_eq!(a.speed, Speed::Fast);
        assert_eq!(a.timing().timeout, Duration::from_millis(750));
        assert_eq!(a.every, Some(Duration::from_secs(300)));
        assert_eq!(args("h -t 0").speed, Speed::Crawl);
        assert_eq!(
            args("h --ping icmp,ack").ping_probes(),
            Some(vec![Ping::Icmp, Ping::Ack])
        );
        assert_eq!(args("h -a").ping_probes(), None);
        assert_eq!(args("h").ping_probes().unwrap().len(), 3);
        assert!(
            rejects("h -a --ping icmp"),
            "--assume-up and --ping conflict"
        );
        assert!(rejects("h --ping udp"));
        assert!(rejects("h -m stealth"));
        assert!(rejects("h -sS"), "nmap-style flags are gone");
    }

    #[test]
    fn old_syntax_is_explained() {
        let v = |s: &str| {
            std::iter::once("trans")
                .chain(s.split_whitespace())
                .map(String::from)
                .collect::<Vec<_>>()
        };
        let hint = old_syntax_hint(&v("h -sV -T4 -oA scan")).unwrap();
        assert!(
            hint.contains("-sV") && hint.contains("--services"),
            "{hint}"
        );
        assert!(hint.contains("-t 4"), "{hint}");
        assert!(hint.contains("-oA"), "{hint}");
        assert!(
            old_syntax_hint(&v("h --diff=old.json"))
                .unwrap()
                .contains("--compare")
        );
        assert_eq!(
            old_syntax_hint(&v("h -s -p top100 -o scan.json -t fast")),
            None
        );
        // anything after -- is a target, not a flag
        assert_eq!(old_syntax_hint(&v("-- -A")), None);
    }

    #[test]
    fn grouping_bounds_memory() {
        let p = plan(&args("h"), true).unwrap();
        assert_eq!(p.probes_per_host(), 1152);
        let p = plan(&args("h -p all -u all"), true).unwrap();
        assert_eq!(p.probes_per_host(), 2 * 65535);
        assert_eq!(plan(&args("h --sweep"), true).unwrap().probes_per_host(), 3);
    }
}
