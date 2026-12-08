mod cli;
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

use std::io::IsTerminal;
use std::net::Ipv4Addr;
use std::process::exit;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::Parser;

use crate::cli::{Args, Format, Ping, Plan, Timing};
use crate::output::{HostReport, Report, ViewOpts};
use crate::raw::{Mode, Probe, RawOpts};
use crate::scan::{HostScan, PortHit, PortState, Proto, Reason};

fn discover(
    a: &Args,
    t: &Timing,
    root: bool,
    ips: &[Ipv4Addr],
    hosts: &mut [HostScan],
) -> Result<(), String> {
    let Some(methods) = a.ping_probes() else {
        for h in hosts.iter_mut() {
            h.up = true;
            h.up_reason = Reason::UserSet;
        }
        return Ok(());
    };
    if root {
        let has = |p| methods.contains(&p);
        let probes = raw::discovery_probes(has(Ping::Icmp), has(Ping::Syn), has(Ping::Ack));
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
        iface: a.iface.clone(),
        randomize: !a.in_order,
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
    if plan.sweep || up_ips.is_empty() {
        return Ok(hosts);
    }

    // (raw mode or None for connect(), label, protocol, ports)
    let mut jobs: Vec<(Option<Mode>, &str, Proto, &[u16])> = Vec::new();
    if let Some(m) = plan.tcp {
        jobs.push((m.raw_mode(), m.label(), Proto::Tcp, &plan.tcp_ports));
    }
    if plan.udp {
        jobs.push((Some(Mode::Udp), "udp", Proto::Udp, &plan.udp_ports));
    }

    for (raw_mode, label_of_job, proto, ports) in jobs {
        let phase = Instant::now();
        if let Some(mode) = raw_mode {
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
                randomize: !a.in_order,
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
                "{label}{label_of_job} scan: {} probes in {:.2}s",
                ports.len() * up_ips.len(),
                phase.elapsed().as_secs_f64()
            );
        }
    }

    if plan.services {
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
        let found = service::detect(&jobs, a.service_timeout, 64);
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
    let t = a.timing();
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

    // JSON labels are part of the report format and stay stable.
    let mut scan_types: Vec<String> = Vec::new();
    if plan.sweep {
        scan_types.push("ping".into());
    }
    scan_types.extend(plan.tcp.map(|m| m.label().to_string()));
    if plan.udp {
        scan_types.push("udp".into());
    }
    if plan.services {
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
        reason: a.show_why(),
        show_down: a.verbose,
        os: a.show_os(),
    }
}

fn write_outputs(a: &Args, plan: &Plan, r: &Report) -> Result<(), String> {
    for (format, path) in &plan.saves {
        let data = match format {
            // a saved text report always lists down hosts too
            Format::Text => output::text(
                r,
                &ViewOpts {
                    show_down: true,
                    ..view_opts(a)
                },
            ),
            Format::Json => serde_json::to_string_pretty(r).map_err(|e| e.to_string())?,
            Format::Csv => output::csv(r),
            Format::Html => output::html(r),
            Format::Grep => output::grepable(r),
        };
        std::fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn hint_if_down(a: &Args, r: &Report) {
    if r.hosts_scanned == 1 && r.hosts_up == 0 && !a.assume_up {
        eprintln!(
            "Note: the host seems down. If it is up but ignores pings, add --assume-up (-a)."
        );
    }
}

fn run(a: Args) -> Result<(), String> {
    let mut specs = a.targets.clone();
    if let Some(list) = &a.from {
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
    let plan = cli::plan(&a, root)?;
    let view = view_opts(&a);

    if !a.json {
        let what = if plan.sweep {
            "host discovery".to_string()
        } else {
            let mut parts = Vec::new();
            if let Some(m) = plan.tcp {
                parts.push(format!(
                    "{} tcp ports ({})",
                    plan.tcp_ports.len(),
                    m.label()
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

    let previous: Option<Report> = match &a.compare {
        Some(path) => {
            let shown = path.display();
            let text = std::fs::read_to_string(path).map_err(|e| format!("{shown}: {e}"))?;
            Some(
                serde_json::from_str(&text)
                    .map_err(|e| format!("{shown}: not a trans JSON report: {e}"))?,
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
    write_outputs(&a, &plan, &report)?;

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
        let since = a.compare.as_deref().map(|p| p.display().to_string());
        emit(&format!("\nChanges since {}:", since.unwrap_or_default()));
        if changes.is_empty() {
            emit("  (none)");
        }
        for c in changes {
            emit(&format!("  {c}"));
        }
    }

    if let Some(every) = a.every {
        let every = every.max(Duration::from_secs(1));
        let mut last = report;
        loop {
            thread::sleep(every);
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            // A monitor must survive a network hiccup: report it and try again next round.
            let next = match scan_once(&a, &targets, root, &plan, &mut |_| {}) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[{now}] scan failed: {e} (retrying in {every:?})");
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
            if let Err(e) = write_outputs(&a, &plan, &next) {
                eprintln!("[{now}] {e}");
            }
            last = next;
        }
    }
    Ok(())
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    if let Some(hint) = cli::old_syntax_hint(&argv) {
        eprintln!("{hint}");
        exit(2);
    }
    if let Err(e) = run(Args::parse_from(argv)) {
        eprintln!("Error: {e}");
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_never_exceed_the_budget() {
        for per_host in [3, 1152, 65535, 2 * 65535] {
            let n = group_size(per_host);
            assert!(n >= 1);
            assert!(n == 1 || n * per_host <= GROUP_CELLS, "{per_host}");
        }
        // a /24 with default ports is still one group
        assert!(group_size(1152) >= 254);
    }
}
