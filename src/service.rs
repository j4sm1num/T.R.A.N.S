//! Lightweight service/version detection: banner grabbing plus a few active probes
//! (HTTP request, TLS ClientHello). Runs in parallel over a small thread pool.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls: bool,
}

impl ServiceInfo {
    pub fn version_line(&self) -> String {
        let mut s = String::new();
        if let Some(p) = &self.product {
            s.push_str(p);
        }
        if let Some(t) = &self.title {
            if !s.is_empty() {
                s.push(' ');
            }
            s.push_str(&format!("(title: {t})"));
        }
        if s.is_empty()
            && let Some(b) = &self.banner
        {
            s.push_str(b);
        }
        s
    }
}

const TLS_PORTS: &[u16] = &[
    443, 465, 636, 853, 990, 993, 995, 2376, 4443, 5061, 5986, 6443, 8443, 8883, 9443, 10250, 10443,
];
const HTTP_PORTS: &[u16] = &[
    80, 81, 591, 3000, 3001, 4000, 4200, 5000, 5173, 5601, 7001, 8000, 8001, 8002, 8008, 8080,
    8081, 8082, 8083, 8086, 8090, 8181, 8200, 8500, 8888, 9000, 9001, 9090, 9091, 9200, 15672,
];

fn client_hello() -> Vec<u8> {
    let ciphers: &[u16] = &[
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    let mut body = vec![0x03, 0x03];
    body.extend((0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)));
    body.push(0); // session id
    body.extend(((ciphers.len() * 2) as u16).to_be_bytes());
    for c in ciphers {
        body.extend(c.to_be_bytes());
    }
    body.extend([1, 0]); // compression: null
    let ext: &[u8] = &[
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17, // supported_groups
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
        0x00, 0x0d, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05,
        0x01, // sig algs
    ];
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);

    let mut hs = vec![0x01];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

fn read_some(s: &mut TcpStream, deadline: Instant, buf: &mut Vec<u8>) {
    let mut chunk = [0u8; 2048];
    while buf.len() < 8192 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                // Most banners fit in one segment; give a short grace period for the rest.
                let grace = Instant::now() + Duration::from_millis(150);
                if grace < deadline {
                    return read_rest(s, grace, buf);
                }
            }
        }
    }
}

fn read_rest(s: &mut TcpStream, deadline: Instant, buf: &mut Vec<u8>) {
    let mut chunk = [0u8; 2048];
    while buf.len() < 8192 {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || s.set_read_timeout(Some(left)).is_err() {
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn exchange(
    addr: SocketAddr,
    send: Option<&[u8]>,
    wait: Duration,
    connect_timeout: Duration,
) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect_timeout(&addr, connect_timeout).ok()?;
    let _ = s.set_nodelay(true);
    if let Some(data) = send {
        let _ = s.set_write_timeout(Some(connect_timeout));
        s.write_all(data).ok()?;
    }
    let mut buf = Vec::new();
    read_some(&mut s, Instant::now() + wait, &mut buf);
    Some(buf)
}

/// Makes text received from a remote service safe to print: control characters (escape
/// sequences could otherwise drive the user's terminal) become '.', length is capped.
fn clean(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .take(max)
        .collect()
}

fn printable_line(data: &[u8]) -> Option<String> {
    let line = data.split(|&b| b == b'\n').next()?;
    let s = clean(&String::from_utf8_lossy(line), 120);
    (!s.is_empty()).then_some(s)
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .take_while(|l| !l.trim().is_empty())
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
}

fn html_title(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let start = start + lower[start..].find('>')? + 1;
    let end = start + lower[start..].find("</title")?;
    let t: String = text
        .get(start..end)?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!t.is_empty()).then(|| t.chars().take(80).collect())
}

/// Identifies a service from the bytes it sent. Every string in the result is sanitized.
pub fn identify(data: &[u8], port: u16) -> Option<ServiceInfo> {
    let mut info = identify_raw(data, port)?;
    info.product = info
        .product
        .map(|s| clean(&s, 120))
        .filter(|s| !s.is_empty());
    info.title = info.title.map(|s| clean(&s, 80)).filter(|s| !s.is_empty());
    info.banner = info.banner.map(|s| clean(&s, 120));
    Some(info)
}

fn identify_raw(data: &[u8], port: u16) -> Option<ServiceInfo> {
    if data.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(data);
    let first = printable_line(data);
    let mut info = ServiceInfo {
        banner: first.clone(),
        ..Default::default()
    };
    let rest_of = |prefix: &str| {
        first
            .as_deref()
            .and_then(|l| l.strip_prefix(prefix))
            .map(|s| s.trim().to_string())
    };

    if data.len() >= 3 && (data[0] == 0x16 || data[0] == 0x15) && data[1] == 0x03 {
        info.name = "ssl".into();
        info.tls = true;
        info.banner = None;
        if data[0] == 0x16 && data.len() >= 11 && data[5] == 0x02 {
            info.product = Some(
                match (data[9], data[10]) {
                    (3, 1) => "TLSv1.0",
                    (3, 2) => "TLSv1.1",
                    (3, 3) => "TLSv1.2+",
                    _ => "TLS",
                }
                .into(),
            );
        }
    } else if text.starts_with("SSH-") {
        info.name = "ssh".into();
        info.product = first
            .as_deref()
            .and_then(|l| l.splitn(3, '-').nth(2))
            .map(|s| s.replace('_', " "));
    } else if text.starts_with("HTTP/") {
        info.name = "http".into();
        info.product = header(&text, "server").map(str::to_string);
        info.title = html_title(&text);
    } else if text.starts_with("220") {
        let l = text.to_ascii_lowercase();
        info.name = if l.contains("ftp") || port == 21 {
            "ftp"
        } else {
            "smtp"
        }
        .into();
        info.product = rest_of("220").map(|s| s.trim_start_matches('-').trim().to_string());
    } else if text.starts_with("+OK") {
        info.name = "pop3".into();
        info.product = rest_of("+OK");
    } else if text.starts_with("* OK") {
        info.name = "imap".into();
        info.product = rest_of("* OK");
    } else if text.starts_with("-ERR")
        || text.starts_with("+PONG")
        || text.starts_with("-NOAUTH")
        || text.starts_with("-DENIED")
    {
        info.name = "redis".into();
    } else if text.starts_with("ERROR\r\n") || text.starts_with("VERSION ") {
        info.name = "memcached".into();
        info.product = rest_of("VERSION");
    } else if text.starts_with("RFB ") {
        info.name = "vnc".into();
        info.product = first.clone();
    } else if text.starts_with("AMQP") {
        info.name = "amqp".into();
    } else if data[0] == b'E' && text.contains("SFATAL") {
        info.name = "postgresql".into();
        info.banner = None;
    } else if data.len() > 5 && data[4] == 0x0a && data[3] == 0 {
        // MySQL/MariaDB handshake v10: 3-byte length, seq 0, protocol 10, NUL-terminated version
        let ver: Vec<u8> = data[5..].iter().copied().take_while(|&b| b != 0).collect();
        let ver = String::from_utf8_lossy(&ver).to_string();
        info.name = if ver.to_ascii_lowercase().contains("mariadb") {
            "mariadb"
        } else {
            "mysql"
        }
        .into();
        info.product = Some(ver);
        info.banner = None;
    } else if data.len() > 5 && data[4] == 0xff && data[3] == 0 {
        info.name = "mysql".into();
        info.product = Some("access denied for this host".into());
        info.banner = None;
    } else if text.starts_with("@RSYNCD") {
        info.name = "rsync".into();
        info.product = rest_of("@RSYNCD:");
    } else if text.contains("MongoDB") {
        info.name = "mongodb".into();
    } else {
        let plain = data
            .iter()
            .take(64)
            .all(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace());
        info.name = crate::ports::service_name(port, false).to_string();
        if info.name.is_empty() {
            info.name = "unknown".into();
        }
        if !plain {
            info.banner = Some(format!("{} bytes of binary data", data.len()));
        }
    }
    Some(info)
}

fn probe_one(ip: Ipv4Addr, port: u16, timeout: Duration) -> Option<ServiceInfo> {
    let addr = SocketAddr::from((ip, port));
    let http = format!("GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: trans\r\nAccept: */*\r\n\r\n");
    let hello = client_hello();

    if TLS_PORTS.contains(&port) {
        let data = exchange(addr, Some(&hello), timeout, timeout)?;
        if let Some(mut i) = identify(&data, port) {
            if i.tls {
                i.name = match crate::ports::service_name(port, false) {
                    "" => "ssl".into(),
                    "https-alt" => "https".into(),
                    n => n.into(),
                };
            }
            return Some(i);
        }
    }

    // NULL probe: many services greet first (SSH, FTP, SMTP, MySQL...). Skip it on HTTP ports.
    if !HTTP_PORTS.contains(&port) {
        let data = exchange(
            addr,
            None,
            timeout.min(Duration::from_millis(2500)),
            timeout,
        )?;
        if let Some(i) = identify(&data, port) {
            return Some(i);
        }
    }

    if let Some(data) = exchange(addr, Some(http.as_bytes()), timeout, timeout)
        && let Some(mut i) = identify(&data, port)
    {
        if i.tls {
            i.name = "ssl/http".into();
        }
        return Some(i);
    }

    if !TLS_PORTS.contains(&port)
        && let Some(data) = exchange(addr, Some(&hello), timeout, timeout)
        && let Some(i) = identify(&data, port)
        && i.tls
    {
        return Some(i);
    }
    None
}

/// Probes every (ip, port) in parallel and returns results in the same order.
pub fn detect(
    jobs: &[(Ipv4Addr, u16)],
    timeout: Duration,
    threads: usize,
) -> Vec<Option<ServiceInfo>> {
    let results: Vec<Mutex<Option<ServiceInfo>>> = jobs.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);
    let workers = threads.clamp(1, 128).min(jobs.len().max(1));
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(ip, port)) = jobs.get(i) else {
                        break;
                    };
                    *results[i].lock().unwrap() = probe_one(ip, port, timeout);
                }
            });
        }
    });
    results
        .into_iter()
        .map(|m| m.into_inner().unwrap())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh() {
        let i = identify(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n", 22).unwrap();
        assert_eq!(i.name, "ssh");
        assert_eq!(i.product.as_deref(), Some("OpenSSH 9.6p1 Ubuntu-3"));
    }

    #[test]
    fn http() {
        let i = identify(
            b"HTTP/1.1 200 OK\r\nServer: nginx/1.25\r\n\r\n<html><title> Hi  there </title>",
            80,
        )
        .unwrap();
        assert_eq!(i.name, "http");
        assert_eq!(i.product.as_deref(), Some("nginx/1.25"));
        assert_eq!(i.title.as_deref(), Some("Hi there"));
    }

    #[test]
    fn mysql() {
        let i = identify(b"\x4a\x00\x00\x00\x0a8.0.36\x00rest", 3306).unwrap();
        assert_eq!(i.name, "mysql");
        assert_eq!(i.product.as_deref(), Some("8.0.36"));
    }

    #[test]
    fn ftp_smtp() {
        assert_eq!(identify(b"220 ProFTPD Server\r\n", 21).unwrap().name, "ftp");
        assert_eq!(
            identify(b"220 mx.example.com ESMTP Postfix\r\n", 25)
                .unwrap()
                .name,
            "smtp"
        );
    }

    #[test]
    fn remote_strings_are_sanitized() {
        let evil = b"HTTP/1.1 200 OK\r\nServer: x\x1b[2Jy\r\n\r\n<title>a\x1b]0;pwn\x07b</title>";
        let i = identify(evil, 80).unwrap();
        assert_eq!(i.product.as_deref(), Some("x.[2Jy"));
        assert_eq!(i.title.as_deref(), Some("a.]0;pwn.b"));
        let i = identify(b"\x4a\x00\x00\x00\x0a8.0\x1b[31m\x00rest", 3306).unwrap();
        assert!(!i.product.unwrap().contains('\x1b'));
    }

    #[test]
    fn hello_is_well_formed() {
        let h = client_hello();
        assert_eq!(h[0], 0x16);
        assert_eq!(usize::from(u16::from_be_bytes([h[3], h[4]])), h.len() - 5);
        let hs_len = u32::from_be_bytes([0, h[6], h[7], h[8]]) as usize;
        assert_eq!(hs_len, h.len() - 9);
    }
}
