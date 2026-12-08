//! Port specifications, "top ports" lists and well-known service names.

use std::collections::BTreeSet;

/// Most frequently open TCP ports, most common first.
/// The first 100 follow the classic "fast scan" list; the tail adds
/// modern services (databases, containers, message queues, IoT).
pub const TOP_TCP: &[u16] = &[
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080, 1723, 111, 995, 993,
    5900, 1025, 587, 8888, 199, 1720, 465, 548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000,
    8443, 8000, 32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666, 646, 5000, 5631,
    631, 49153, 8081, 2049, 88, 79, 5800, 106, 2121, 1110, 49155, 6000, 513, 990, 5357, 427, 49156,
    543, 544, 5101, 144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432, 1900, 3986,
    13, 1029, 9, 5051, 6646, 49157, 1028, 873, 1755, 2717, 4899, 9100, 119, 37,
    // modern extras
    6379, 27017, 9200, 9300, 11211, 5672, 15672, 1883, 8883, 9000, 9090, 9443, 2375, 2376, 2379,
    6443, 10250, 5985, 5986, 8086, 5601, 9092, 2181, 7001, 4443, 8880, 8888, 5433, 1521, 50000,
    3268, 636, 853, 5353, 1194, 51820, 25565, 27015, 8291, 8728, 10443, 20000, 7547, 37777, 554,
    8554, 1935, 5050, 8200, 9091, 3001, 4000, 4200, 5173, 8001, 8002, 8082, 8083, 8090, 8181, 8500,
    8761, 9001, 9002, 9418, 6660, 6667, 6697, 5222, 5269, 3478, 5349, 1080, 3690, 4444, 5555, 7777,
];

/// Most frequently open UDP ports, most common first.
pub const TOP_UDP: &[u16] = &[
    631, 161, 137, 123, 138, 1434, 445, 135, 67, 53, 139, 500, 68, 520, 1900, 4500, 514, 49152,
    162, 69, 5353, 111, 49154, 1701, 3283, 1812, 1813, 2049, 5060, 11211, 1194, 51820, 3478, 443,
    19, 7, 17, 389, 427, 623, 1645, 1646, 5351, 10161,
];

fn parse_port(s: &str) -> Result<u16, String> {
    match s.trim().parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("invalid port: '{s}'")),
        Ok(p) => Ok(p),
    }
}

/// Parses a port list. Items are comma separated and can be mixed:
///   `80`, `1-1024`, `8000-` (to 65535), `-1024` (from 1),
///   `all` (1-65535), `top` (the whole popular list), `top100` (the 100 most popular),
///   `default` (TCP: 1-1024 plus popular ports; UDP: the popular list).
pub fn parse_ports(spec: &str, udp: bool) -> Result<BTreeSet<u16>, String> {
    let popular = if udp { TOP_UDP } else { TOP_TCP };
    let mut ports = BTreeSet::new();
    for part in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let word = part.to_ascii_lowercase();
        if word == "all" {
            ports.extend(1..=65535);
        } else if word == "default" {
            if !udp {
                ports.extend(1..=1024);
            }
            ports.extend(popular);
        } else if let Some(n) = word.strip_prefix("top") {
            let n = if n.is_empty() {
                usize::MAX
            } else {
                n.parse::<usize>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(|| format!("invalid port item '{part}' (use e.g. top100)"))?
            };
            ports.extend(top(popular, n));
        } else if let Some((a, b)) = part.split_once('-') {
            let a = if a.trim().is_empty() {
                1
            } else {
                parse_port(a)?
            };
            let b = if b.trim().is_empty() {
                65535
            } else {
                parse_port(b)?
            };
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

/// First `n` distinct entries of a top-ports list.
pub fn top(list: &[u16], n: usize) -> BTreeSet<u16> {
    let mut seen = BTreeSet::new();
    for &p in list {
        if seen.len() >= n {
            break;
        }
        seen.insert(p);
    }
    seen
}

pub fn service_name(port: u16, udp: bool) -> &'static str {
    if udp {
        return match port {
            7 => "echo",
            17 => "qotd",
            19 => "chargen",
            53 => "domain",
            67 => "dhcps",
            68 => "dhcpc",
            69 => "tftp",
            111 => "rpcbind",
            123 => "ntp",
            135 => "msrpc",
            137 => "netbios-ns",
            138 => "netbios-dgm",
            139 => "netbios-ssn",
            161 => "snmp",
            162 => "snmptrap",
            389 => "ldap",
            427 => "svrloc",
            443 => "quic",
            445 => "microsoft-ds",
            500 => "isakmp",
            514 => "syslog",
            520 => "route",
            623 => "asf-rmcp",
            631 => "ipp",
            1194 => "openvpn",
            1434 => "ms-sql-m",
            1645 | 1812 => "radius",
            1646 | 1813 => "radacct",
            1701 => "l2tp",
            1900 => "upnp",
            2049 => "nfs",
            3283 => "netassistant",
            3478 => "stun",
            4500 => "nat-t-ike",
            5060 => "sip",
            5351 => "nat-pmp",
            5353 => "mdns",
            10161 => "snmp-tls",
            11211 => "memcache",
            51820 => "wireguard",
            _ => "",
        };
    }
    match port {
        7 => "echo",
        9 => "discard",
        13 => "daytime",
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        26 => "rsftp",
        37 => "time",
        53 => "domain",
        79 => "finger",
        80 => "http",
        81 => "hosts2-ns",
        88 => "kerberos",
        106 => "pop3pw",
        110 => "pop3",
        111 => "rpcbind",
        113 => "ident",
        119 => "nntp",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        179 => "bgp",
        199 => "smux",
        389 => "ldap",
        427 => "svrloc",
        443 => "https",
        444 => "snpp",
        445 => "microsoft-ds",
        465 => "smtps",
        513 => "login",
        514 => "shell",
        515 => "printer",
        543 => "klogin",
        544 => "kshell",
        548 => "afp",
        554 | 8554 => "rtsp",
        587 => "submission",
        631 => "ipp",
        636 => "ldaps",
        646 => "ldp",
        853 => "domain-s",
        873 => "rsync",
        990 => "ftps",
        993 => "imaps",
        995 => "pop3s",
        1080 => "socks",
        1194 => "openvpn",
        1433 => "ms-sql-s",
        1521 => "oracle",
        1720 => "h323q931",
        1723 => "pptp",
        1883 => "mqtt",
        1900 => "upnp",
        1935 => "rtmp",
        2049 => "nfs",
        2121 => "ccproxy-ftp",
        2181 => "zookeeper",
        2375 => "docker",
        2376 => "docker-tls",
        2379 => "etcd",
        3000 => "ppp",
        3128 => "squid-http",
        3268 => "globalcatLDAP",
        3306 => "mysql",
        3389 => "ms-wbt-server",
        3478 => "stun",
        3690 => "svn",
        4444 => "krb524",
        4899 => "radmin",
        5000 => "upnp",
        5060 => "sip",
        5222 => "xmpp-client",
        5269 => "xmpp-server",
        5353 => "mdns",
        5357 => "wsdapi",
        5432 | 5433 => "postgresql",
        5555 => "freeciv",
        5601 => "kibana",
        5666 => "nrpe",
        5672 => "amqp",
        5800 => "vnc-http",
        5900 => "vnc",
        5985 => "wsman",
        5986 => "wsmans",
        6000 | 6001 => "X11",
        6379 => "redis",
        6443 => "kubernetes",
        6660 | 6667 | 6697 => "irc",
        7001 => "afs3-callback",
        7070 => "realserver",
        7547 => "cwmp",
        8000 => "http-alt",
        8008 => "http",
        8009 => "ajp13",
        8080 => "http-proxy",
        8081 => "blackice-icecap",
        8086 => "influxdb",
        8291 => "winbox",
        8443 => "https-alt",
        8500 => "consul",
        8728 => "mikrotik-api",
        8883 => "secure-mqtt",
        8888 => "sun-answerbook",
        9000 => "cslistener",
        9090 => "zeus-admin",
        9092 => "kafka",
        9100 => "jetdirect",
        9200 => "elasticsearch",
        9300 => "vrace",
        9418 => "git",
        9999 => "abyss",
        10000 => "snet-sensor-mgmt",
        10250 => "kubelet",
        11211 => "memcache",
        15672 => "rabbitmq-mgmt",
        25565 => "minecraft",
        27015 => "steam",
        27017 => "mongod",
        37777 => "dahua-dvr",
        50000 => "ibm-db2",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(spec: &str, udp: bool) -> Vec<u16> {
        parse_ports(spec, udp).unwrap().into_iter().collect()
    }

    #[test]
    fn ports() {
        assert_eq!(list("80", false), vec![80]);
        assert_eq!(list("443,22,80", false), vec![22, 80, 443]);
        assert_eq!(list("20-22,22", false).len(), 3);
        assert_eq!(list("65530-", false).len(), 6);
        assert_eq!(list("-10", false).len(), 10);
        assert!(parse_ports("0", false).is_err());
        assert!(parse_ports("100-10", false).is_err());
        assert!(parse_ports("abc", false).is_err());
    }

    #[test]
    fn port_keywords() {
        assert_eq!(list("all", false).len(), 65535);
        assert_eq!(list("ALL", true).len(), 65535);
        assert_eq!(list("top100", false).len(), 100);
        assert_eq!(list("top", true).len(), top(TOP_UDP, usize::MAX).len());
        assert_eq!(list("top5", true), {
            let mut v: Vec<u16> = TOP_UDP[..5].to_vec();
            v.sort();
            v
        });
        let tcp_default = list("default", false);
        assert!(
            tcp_default.contains(&1) && tcp_default.contains(&1024) && tcp_default.contains(&27017)
        );
        assert_eq!(list("default", true), list("top", true));
        // mixed: popular list plus extras
        let mixed = list("top10,31337,40000-40001", false);
        assert_eq!(mixed.len(), 13);
        assert!(parse_ports("top0", false).is_err());
        assert!(parse_ports("topx", false).is_err());
    }

    #[test]
    fn top_lists() {
        assert_eq!(top(TOP_TCP, 100).len(), 100);
        assert!(top(TOP_TCP, 5).contains(&22));
        assert!(top(TOP_UDP, 10).contains(&53));
    }
}
