//! Report model and output formats: normal text, JSON, grepable, CSV, HTML, plus scan diffs.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::ports::service_name;
use crate::scan::{HostScan, PortState, Proto, Reason};
use crate::service::ServiceInfo;

/// Closed/filtered ports are collapsed into a "Not shown" line above this count.
const COLLAPSE_OVER: usize = 25;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub command: String,
    pub started_unix: u64,
    pub elapsed_secs: f64,
    pub scan_types: Vec<String>,
    pub hosts_scanned: usize,
    pub hosts_up: usize,
    pub hosts: Vec<HostReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostReport {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    pub up: bool,
    pub reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os_guess: Option<String>,
    pub ports: Vec<PortReport>,
    #[serde(default)]
    pub not_shown: Vec<Collapsed>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortReport {
    pub port: u16,
    pub proto: Proto,
    pub state: PortState,
    pub reason: Reason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    pub service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected: Option<ServiceInfo>,
}

impl PortReport {
    fn service_label(&self) -> &str {
        match &self.detected {
            Some(d) if !d.name.is_empty() => &d.name,
            _ => &self.service,
        }
    }

    fn version(&self) -> String {
        self.detected
            .as_ref()
            .map(ServiceInfo::version_line)
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Collapsed {
    pub state: PortState,
    pub proto: Proto,
    pub reason: Reason,
    pub count: usize,
}

/// Rough OS family from the reply TTL and SYN/ACK window (passive-fingerprint style).
pub fn os_guess(ttl: Option<u8>, window: Option<u16>) -> Option<String> {
    let ttl = ttl?;
    let initial = [32u16, 64, 128, 255]
        .into_iter()
        .find(|&i| i >= u16::from(ttl))?;
    let hops = initial - u16::from(ttl);
    let os = match (initial, window) {
        (64, Some(65535)) => "macOS / iOS / FreeBSD",
        (64, Some(5840 | 14600 | 26883 | 29200 | 42340 | 43690 | 64240 | 65160 | 65483)) => "Linux",
        (64, _) => "Linux / Unix / macOS",
        (128, _) => "Windows",
        (255, _) => "network device / Solaris / AIX",
        _ => "Windows 9x / embedded",
    };
    let win = window.map(|w| format!(", window {w}")).unwrap_or_default();
    Some(format!(
        "{os} (initial TTL {initial}, {hops} hop{}{win})",
        if hops == 1 { "" } else { "s" }
    ))
}

pub struct ViewOpts {
    pub only_open: bool,
    pub reason: bool,
    pub show_down: bool,
    pub os: bool,
}

pub fn build(hosts: &[HostScan], view: &ViewOpts) -> Vec<HostReport> {
    hosts
        .iter()
        .map(|h| {
            let mut counts: BTreeMap<(PortState, Proto), (usize, HashMap<Reason, usize>)> =
                BTreeMap::new();
            for p in &h.ports {
                let e = counts.entry((p.state, p.proto)).or_default();
                e.0 += 1;
                *e.1.entry(p.reason).or_default() += 1;
            }
            // Any state but open is collapsed when it is that common: a FIN/NULL/Xmas/UDP scan
            // of a silent host would otherwise list every port as open|filtered.
            let collapsed: BTreeSet<(PortState, Proto)> = counts
                .iter()
                .filter(|((s, _), (n, _))| {
                    view.only_open && !s.interesting()
                        || *s != PortState::Open && *n > COLLAPSE_OVER
                })
                .map(|(k, _)| *k)
                .collect();
            let not_shown = collapsed
                .iter()
                .map(|k| {
                    let (n, reasons) = &counts[k];
                    let reason = reasons
                        .iter()
                        .max_by_key(|(_, c)| **c)
                        .map(|(r, _)| *r)
                        .unwrap_or(Reason::NoResponse);
                    Collapsed {
                        state: k.0,
                        proto: k.1,
                        reason,
                        count: *n,
                    }
                })
                .collect();
            let ports = h
                .ports
                .iter()
                .filter(|p| !collapsed.contains(&(p.state, p.proto)))
                .map(|p| PortReport {
                    port: p.port,
                    proto: p.proto,
                    state: p.state,
                    reason: p.reason,
                    ttl: p.ttl,
                    service: service_name(p.port, p.proto == Proto::Udp).to_string(),
                    detected: p.service.as_deref().cloned(),
                })
                .collect();
            HostReport {
                ip: h.target.ip.to_string(),
                hostname: h.target.name.clone(),
                up: h.up,
                reason: h.up_reason,
                latency_ms: h.rtt.map(|d| (d.as_secs_f64() * 1e5).round() / 100.0),
                ttl: h.ttl,
                os_guess: if view.os && h.up {
                    os_guess(h.ttl, h.window)
                } else {
                    None
                },
                ports,
                not_shown,
            }
        })
        .collect()
}

fn host_title(h: &HostReport) -> String {
    match &h.hostname {
        Some(n) => format!("{n} ({})", h.ip),
        None => h.ip.clone(),
    }
}

/// Full text report: every host, then the summary line.
pub fn text(r: &Report, view: &ViewOpts) -> String {
    text_hosts(&r.hosts, view) + &text_footer(r)
}

/// Text blocks for some hosts (printed as each group of a scan finishes).
pub fn text_hosts(hosts: &[HostReport], view: &ViewOpts) -> String {
    let mut o = String::new();
    for h in hosts {
        if !h.up && !view.show_down {
            continue;
        }
        let _ = writeln!(o, "\nScan report for {}", host_title(h));
        if !h.up {
            let _ = writeln!(o, "Host seems down ({}).", h.reason.as_str());
            continue;
        }
        let lat = h
            .latency_ms
            .map(|ms| format!(" ({:.3}s latency)", ms / 1000.0))
            .unwrap_or_default();
        let _ = writeln!(o, "Host is up, {}{lat}.", h.reason.as_str());
        if let Some(os) = &h.os_guess {
            let _ = writeln!(o, "OS guess: {os}");
        }
        for c in &h.not_shown {
            let _ = writeln!(
                o,
                "Not shown: {} {} {} ports ({})",
                c.count,
                c.state.as_str(),
                c.proto.as_str(),
                c.reason.as_str()
            );
        }
        if h.ports.is_empty() {
            continue;
        }

        let rows: Vec<[String; 6]> = h
            .ports
            .iter()
            .map(|p| {
                [
                    format!("{}/{}", p.port, p.proto.as_str()),
                    p.state.as_str().into(),
                    p.service_label().into(),
                    p.reason.as_str().into(),
                    p.ttl.map(|t| t.to_string()).unwrap_or_default(),
                    p.version(),
                ]
            })
            .collect();
        let has_ver = rows.iter().any(|r| !r[5].is_empty());
        let mut cols: Vec<usize> = vec![0, 1, 2];
        if view.reason {
            cols.push(3);
            if rows.iter().any(|r| !r[4].is_empty()) {
                cols.push(4);
            }
        }
        if has_ver {
            cols.push(5);
        }
        let head = ["PORT", "STATE", "SERVICE", "REASON", "TTL", "VERSION"];
        let width = |c: usize| {
            rows.iter()
                .map(|r| r[c].chars().count())
                .max()
                .unwrap_or(0)
                .max(head[c].len())
        };
        let widths: Vec<usize> = cols.iter().map(|&c| width(c)).collect();
        let line = |cells: Vec<&str>| {
            let mut s = String::new();
            for (k, cell) in cells.iter().enumerate() {
                if k + 1 == cells.len() {
                    s.push_str(cell);
                } else {
                    let _ = write!(s, "{cell:<w$}  ", w = widths[k]);
                }
            }
            s.trim_end().to_string()
        };
        let _ = writeln!(o, "{}", line(cols.iter().map(|&c| head[c]).collect()));
        for r in &rows {
            let _ = writeln!(o, "{}", line(cols.iter().map(|&c| r[c].as_str()).collect()));
        }
    }
    o
}

pub fn text_footer(r: &Report) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "\nDone: {} host{} scanned, {} up, in {:.2}s",
        r.hosts_scanned,
        if r.hosts_scanned == 1 { "" } else { "s" },
        r.hosts_up,
        r.elapsed_secs
    );
    o
}

pub fn grepable(r: &Report) -> String {
    let mut o = format!("# trans {} scan: {}\n", r.version, r.command);
    for h in &r.hosts {
        let name = h.hostname.clone().unwrap_or_default();
        let _ = writeln!(
            o,
            "Host: {} ({name})\tStatus: {}",
            h.ip,
            if h.up { "Up" } else { "Down" }
        );
        if !h.up || h.ports.is_empty() {
            continue;
        }
        let ports: Vec<String> = h
            .ports
            .iter()
            .map(|p| {
                format!(
                    "{}/{}/{}//{}//{}/",
                    p.port,
                    p.state.as_str(),
                    p.proto.as_str(),
                    p.service_label(),
                    p.version().replace(['/', ','], " ")
                )
            })
            .collect();
        let _ = writeln!(o, "Host: {} ({name})\tPorts: {}", h.ip, ports.join(", "));
    }
    o
}

fn csv_field(s: &str) -> String {
    // Banners come from remote hosts: a leading = + - @ would run as a formula in Excel/Calc.
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn csv(r: &Report) -> String {
    let mut o = String::from("ip,hostname,port,proto,state,reason,ttl,service,version\n");
    for h in r.hosts.iter().filter(|h| h.up) {
        for p in &h.ports {
            let _ = writeln!(
                o,
                "{},{},{},{},{},{},{},{},{}",
                h.ip,
                csv_field(h.hostname.as_deref().unwrap_or("")),
                p.port,
                p.proto.as_str(),
                p.state.as_str(),
                p.reason.as_str(),
                p.ttl.map(|t| t.to_string()).unwrap_or_default(),
                csv_field(p.service_label()),
                csv_field(&p.version())
            );
        }
    }
    o
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Self-contained HTML report (no external assets).
pub fn html(r: &Report) -> String {
    let mut o = String::new();
    let _ = write!(
        o,
        r#"<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>trans report</title><style>
:root{{color-scheme:light dark;--b:#8884}}body{{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem}}
h1{{font-size:1.4rem}}h2{{font-size:1.1rem;margin-top:2rem}}table{{border-collapse:collapse;width:100%}}
td,th{{text-align:left;padding:.3rem .6rem;border-bottom:1px solid var(--b)}}code,td{{font-family:ui-monospace,monospace}}
.open{{color:#1a7f37;font-weight:600}}.closed{{color:#888}}.filtered,.open\|filtered{{color:#9a6700}}.meta{{color:#888}}
</style></head><body><h1>trans scan report</h1><p class="meta"><code>{}</code><br>{} host(s) scanned, {} up, {:.2}s, scan: {}</p>"#,
        esc(&r.command),
        r.hosts_scanned,
        r.hosts_up,
        r.elapsed_secs,
        esc(&r.scan_types.join(", "))
    );
    for h in r.hosts.iter().filter(|h| h.up) {
        let _ = write!(o, "<h2>{}</h2><p class=meta>", esc(&host_title(h)));
        if let Some(ms) = h.latency_ms {
            let _ = write!(o, "latency {ms:.2} ms. ");
        }
        if let Some(os) = &h.os_guess {
            let _ = write!(o, "OS guess: {}. ", esc(os));
        }
        for c in &h.not_shown {
            let _ = write!(
                o,
                "Not shown: {} {} {} ports. ",
                c.count,
                c.state.as_str(),
                c.proto.as_str()
            );
        }
        o.push_str("</p>");
        if h.ports.is_empty() {
            continue;
        }
        o.push_str("<table><tr><th>Port</th><th>State</th><th>Service</th><th>Reason</th><th>Version</th></tr>");
        for p in &h.ports {
            let _ = write!(
                o,
                "<tr><td>{}/{}</td><td class=\"{}\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                p.port,
                p.proto.as_str(),
                p.state.as_str(),
                p.state.as_str(),
                esc(p.service_label()),
                p.reason.as_str(),
                esc(&p.version())
            );
        }
        o.push_str("</table>");
    }
    o.push_str("</body></html>\n");
    o
}

/// Differences between two reports: hosts coming/going, ports opening/closing, versions changing.
pub fn diff(old: &Report, new: &Report) -> Vec<String> {
    type Key = (u16, Proto);
    let ports = |h: &HostReport| -> BTreeMap<Key, (PortState, String)> {
        h.ports
            .iter()
            .filter(|p| p.state.interesting())
            .map(|p| ((p.port, p.proto), (p.state, p.version())))
            .collect()
    };
    let old_hosts: BTreeMap<&str, &HostReport> =
        old.hosts.iter().map(|h| (h.ip.as_str(), h)).collect();
    let new_hosts: BTreeMap<&str, &HostReport> =
        new.hosts.iter().map(|h| (h.ip.as_str(), h)).collect();
    let ips: BTreeSet<&str> = old_hosts.keys().chain(new_hosts.keys()).copied().collect();

    let mut out = Vec::new();
    for ip in ips {
        // a host that isn't part of the new scan: nothing to compare
        let Some(&n) = new_hosts.get(ip) else {
            continue;
        };
        let o = old_hosts.get(ip).copied();
        match (o.is_some_and(|h| h.up), n.up) {
            (false, true) => out.push(format!("+ {ip} host is up")),
            // its ports weren't scanned this time, so listing them all as gone is just noise
            (true, false) => {
                out.push(format!("- {ip} host is down"));
                continue;
            }
            (false, false) => continue,
            (true, true) => {}
        }
        let op = o.map(ports).unwrap_or_default();
        let np = ports(n);
        let keys: BTreeSet<&Key> = op.keys().chain(np.keys()).collect();
        for k in keys {
            let label = format!("{}/{}", k.0, k.1.as_str());
            match (op.get(k), np.get(k)) {
                (None, Some((s, v))) => {
                    out.push(format!("+ {ip} {label} {}{}", s.as_str(), suffix(v)))
                }
                (Some((s, _)), None) => {
                    let now = n
                        .ports
                        .iter()
                        .find(|p| (p.port, p.proto) == *k)
                        .map(|p| p.state)
                        .or_else(|| collapsed_state(n, k.1))
                        .map_or("not listed", PortState::as_str);
                    out.push(format!("- {ip} {label} was {}, now {now}", s.as_str()));
                }
                (Some((s1, v1)), Some((s2, v2))) => {
                    if s1 != s2 {
                        out.push(format!("~ {ip} {label} {} -> {}", s1.as_str(), s2.as_str()));
                    } else if v1 != v2 && !v1.is_empty() && !v2.is_empty() {
                        out.push(format!("~ {ip} {label} version '{v1}' -> '{v2}'"));
                    }
                }
                (None, None) => {}
            }
        }
    }
    out
}

/// State of a port that was folded into "Not shown", when that is unambiguous
/// (only one state of this protocol was collapsed).
fn collapsed_state(h: &HostReport, proto: Proto) -> Option<PortState> {
    let mut states = h
        .not_shown
        .iter()
        .filter(|c| c.proto == proto)
        .map(|c| c.state);
    let first = states.next()?;
    states.next().is_none().then_some(first)
}

fn suffix(v: &str) -> String {
    if v.is_empty() {
        String::new()
    } else {
        format!(" ({v})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(ports: &[(u16, PortState)]) -> Report {
        Report {
            tool: "trans".into(),
            version: "t".into(),
            command: String::new(),
            started_unix: 0,
            elapsed_secs: 0.0,
            scan_types: vec![],
            hosts_scanned: 1,
            hosts_up: 1,
            hosts: vec![HostReport {
                ip: "10.0.0.1".into(),
                hostname: None,
                up: true,
                reason: Reason::SynAck,
                latency_ms: None,
                ttl: None,
                os_guess: None,
                ports: ports
                    .iter()
                    .map(|&(port, state)| PortReport {
                        port,
                        proto: Proto::Tcp,
                        state,
                        reason: Reason::SynAck,
                        ttl: None,
                        service: String::new(),
                        detected: None,
                    })
                    .collect(),
                not_shown: vec![],
            }],
        }
    }

    #[test]
    fn diff_detects_changes() {
        let a = report(&[(22, PortState::Open), (80, PortState::Open)]);
        let b = report(&[
            (22, PortState::Open),
            (443, PortState::Open),
            (80, PortState::Closed),
        ]);
        let d = diff(&a, &b);
        assert_eq!(
            d,
            vec![
                "- 10.0.0.1 80/tcp was open, now closed",
                "+ 10.0.0.1 443/tcp open"
            ]
        );
        assert!(diff(&a, &a).is_empty());
    }

    #[test]
    fn diff_down_host_is_one_line() {
        let a = report(&[(22, PortState::Open), (80, PortState::Open)]);
        let mut b = report(&[]);
        b.hosts[0].up = false;
        assert_eq!(diff(&a, &b), vec!["- 10.0.0.1 host is down"]);
    }

    #[test]
    fn diff_uses_collapsed_state() {
        let a = report(&[(22, PortState::Open)]);
        let mut b = report(&[]);
        b.hosts[0].not_shown = vec![Collapsed {
            state: PortState::Closed,
            proto: Proto::Tcp,
            reason: Reason::Reset,
            count: 100,
        }];
        assert_eq!(diff(&a, &b), vec!["- 10.0.0.1 22/tcp was open, now closed"]);
    }

    #[test]
    fn silent_states_collapse() {
        use crate::scan::{HostScan, PortHit};
        use crate::targets::Target;
        let mut h = HostScan::new(Target {
            ip: "10.0.0.1".parse().unwrap(),
            name: None,
        });
        h.up = true;
        for port in 1..=100 {
            let state = if port == 22 {
                PortState::Open
            } else {
                PortState::OpenFiltered
            };
            h.ports.push(PortHit {
                port,
                proto: Proto::Tcp,
                state,
                reason: Reason::NoResponse,
                ttl: None,
                service: None,
            });
        }
        let view = ViewOpts {
            only_open: false,
            reason: false,
            show_down: false,
            os: false,
        };
        let r = build(&[h], &view);
        assert_eq!(r[0].ports.len(), 1, "only the open port is listed");
        assert_eq!(r[0].not_shown[0].state, PortState::OpenFiltered);
        assert_eq!(r[0].not_shown[0].count, 99);
    }

    #[test]
    fn text_is_hosts_then_footer() {
        let r = report(&[(22, PortState::Open)]);
        let view = ViewOpts {
            only_open: false,
            reason: false,
            show_down: false,
            os: false,
        };
        let t = text(&r, &view);
        assert!(t.contains("22/tcp  open"), "{t}");
        assert!(t.ends_with("Done: 1 host scanned, 1 up, in 0.00s\n"), "{t}");
        assert_eq!(t, text_hosts(&r.hosts, &view) + &text_footer(&r));
    }

    #[test]
    fn csv_neutralizes_formulas() {
        assert_eq!(csv_field("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
        assert_eq!(csv_field("-1,2"), "\"'-1,2\"");
        assert_eq!(csv_field("nginx/1.25"), "nginx/1.25");
    }

    #[test]
    fn json_roundtrip() {
        let a = report(&[(22, PortState::OpenFiltered)]);
        let s = serde_json::to_string(&a).unwrap();
        assert!(s.contains("open|filtered"));
        let b: Report = serde_json::from_str(&s).unwrap();
        assert_eq!(b.hosts[0].ports[0].state, PortState::OpenFiltered);
    }

    #[test]
    fn os() {
        assert!(
            os_guess(Some(64), Some(65535))
                .unwrap()
                .starts_with("macOS")
        );
        assert!(os_guess(Some(118), None).unwrap().starts_with("Windows"));
        assert!(os_guess(Some(52), Some(64240)).unwrap().contains("12 hops"));
    }
}
