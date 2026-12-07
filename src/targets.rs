//! Target specifications: single IPs, hostnames, CIDR blocks, ranges and octet ranges.
//!
//! Supported forms:
//!   192.168.1.10            single address
//!   example.com             hostname (first IPv4 address)
//!   10.0.0.0/24             CIDR block (network/broadcast skipped for /0../30)
//!   10.0.0.5-10.0.1.20      full range
//!   10.0.0.1-50             last-octet range
//!   10.0-3.*.1,254          per-octet ranges/lists, `*` = 0-255

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};

/// Hard cap so a typo like `0.0.0.0/0` doesn't allocate gigabytes.
const MAX_HOSTS: u64 = 1 << 24;

#[derive(Clone, Debug)]
pub struct Target {
    pub ip: Ipv4Addr,
    /// Hostname the user typed, if any.
    pub name: Option<String>,
}

fn range(a: u32, b: u32) -> Result<impl Iterator<Item = u32>, String> {
    if a > b {
        return Err("range start is after range end".into());
    }
    if u64::from(b - a) + 1 > MAX_HOSTS {
        return Err(format!("range too large (max {MAX_HOSTS} hosts)"));
    }
    Ok(a..=b)
}

fn parse_octet_spec(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        if part == "*" {
            out.extend(0..=255u8);
        } else if let Some((a, b)) = part.split_once('-') {
            let a: u8 = if a.is_empty() {
                0
            } else {
                a.parse().map_err(|_| format!("bad octet '{part}'"))?
            };
            let b: u8 = if b.is_empty() {
                255
            } else {
                b.parse().map_err(|_| format!("bad octet '{part}'"))?
            };
            if a > b {
                return Err(format!("bad octet range '{part}'"));
            }
            out.extend(a..=b);
        } else {
            out.push(part.parse().map_err(|_| format!("bad octet '{part}'"))?);
        }
    }
    Ok(out)
}

fn expand_one(spec: &str, out: &mut Vec<Target>) -> Result<(), String> {
    // CIDR
    if let Some((base, bits)) = spec.split_once('/') {
        let base: Ipv4Addr = resolve(base)?;
        let bits: u32 = bits
            .parse()
            .map_err(|_| format!("bad prefix length in '{spec}'"))?;
        if bits > 32 {
            return Err(format!("bad prefix length in '{spec}'"));
        }
        let mask = if bits == 0 {
            0
        } else {
            u32::MAX << (32 - bits)
        };
        let net = u32::from(base) & mask;
        let bcast = net | !mask;
        let (first, last) = if bits <= 30 {
            (net + 1, bcast - 1)
        } else {
            (net, bcast)
        };
        for ip in range(first, last).map_err(|e| format!("'{spec}': {e}"))? {
            out.push(Target {
                ip: ip.into(),
                name: None,
            });
        }
        return Ok(());
    }

    // Full range a.b.c.d-e.f.g.h
    if let Some((a, b)) = spec.split_once('-')
        && let (Ok(a), Ok(b)) = (a.parse::<Ipv4Addr>(), b.parse::<Ipv4Addr>())
    {
        for ip in range(a.into(), b.into()).map_err(|e| format!("'{spec}': {e}"))? {
            out.push(Target {
                ip: ip.into(),
                name: None,
            });
        }
        return Ok(());
    }

    // Octet ranges, e.g. 10.0.0.1-50 or 192.168.*.1
    let octets: Vec<&str> = spec.split('.').collect();
    if octets.len() == 4
        && spec.contains(['-', ',', '*'])
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.chars().all(|c| c.is_ascii_digit() || "-,*".contains(c)))
    {
        let sets = octets
            .iter()
            .map(|o| parse_octet_spec(o))
            .collect::<Result<Vec<_>, _>>()?;
        let total: u64 = sets.iter().map(|s| s.len() as u64).product();
        if total > MAX_HOSTS {
            return Err(format!("'{spec}': range too large (max {MAX_HOSTS} hosts)"));
        }
        for &a in &sets[0] {
            for &b in &sets[1] {
                for &c in &sets[2] {
                    for &d in &sets[3] {
                        out.push(Target {
                            ip: Ipv4Addr::new(a, b, c, d),
                            name: None,
                        });
                    }
                }
            }
        }
        return Ok(());
    }

    let ip = resolve(spec)?;
    let name = spec.parse::<Ipv4Addr>().is_err().then(|| spec.to_string());
    out.push(Target { ip, name });
    Ok(())
}

pub fn resolve(target: &str) -> Result<Ipv4Addr, String> {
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

/// Expands every spec (whitespace/comma-free tokens), removes excluded hosts and duplicates,
/// keeping the original order.
pub fn expand(specs: &[String], exclude: &[String]) -> Result<Vec<Target>, String> {
    let mut excluded = Vec::new();
    for e in exclude
        .iter()
        .flat_map(|s| s.split([',', ' ']))
        .filter(|s| !s.is_empty())
    {
        expand_one(e, &mut excluded)?;
    }
    let excluded: HashSet<Ipv4Addr> = excluded.into_iter().map(|t| t.ip).collect();

    let mut all = Vec::new();
    for s in specs.iter().flat_map(|s| s.split_whitespace()) {
        expand_one(s, &mut all)?;
        if all.len() as u64 > MAX_HOSTS {
            return Err(format!("too many targets (max {MAX_HOSTS})"));
        }
    }
    let mut seen = HashSet::with_capacity(all.len());
    all.retain(|t| !excluded.contains(&t.ip) && seen.insert(t.ip));
    Ok(all)
}

/// Reads targets from a file (one or more per line, `#` comments allowed). `-` reads stdin.
pub fn read_list(path: &str) -> Result<Vec<String>, String> {
    let text = if path == "-" {
        std::io::read_to_string(std::io::stdin()).map_err(|e| format!("stdin: {e}"))?
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?
    };
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ips(spec: &str) -> Vec<String> {
        expand(&[spec.to_string()], &[])
            .unwrap()
            .into_iter()
            .map(|t| t.ip.to_string())
            .collect()
    }

    #[test]
    fn cidr() {
        assert_eq!(ips("10.0.0.0/30"), vec!["10.0.0.1", "10.0.0.2"]);
        assert_eq!(ips("10.0.0.7/32"), vec!["10.0.0.7"]);
        assert_eq!(ips("10.0.0.0/24").len(), 254);
    }

    #[test]
    fn ranges() {
        assert_eq!(ips("10.0.0.1-3"), vec!["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
        assert_eq!(
            ips("10.0.0.255-10.0.1.1"),
            vec!["10.0.0.255", "10.0.1.0", "10.0.1.1"]
        );
        assert_eq!(ips("10.0.1,2.5").len(), 2);
        assert_eq!(ips("10.0.0.*").len(), 256);
    }

    #[test]
    fn exclude_and_dedup() {
        let t = expand(
            &["10.0.0.1-5 10.0.0.1".into()],
            &["10.0.0.2,10.0.0.4".into()],
        )
        .unwrap();
        let v: Vec<_> = t.iter().map(|t| t.ip.to_string()).collect();
        assert_eq!(v, vec!["10.0.0.1", "10.0.0.3", "10.0.0.5"]);
    }

    #[test]
    fn too_big() {
        assert!(expand(&["0.0.0.0/0".into()], &[]).is_err());
    }
}
