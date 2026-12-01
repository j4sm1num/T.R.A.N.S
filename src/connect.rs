//! TCP connect() scan: works without root. Single-threaded event loop with thousands of
//! non-blocking connects in flight (poll), instead of one blocking thread per port.

use std::io::{self, IsTerminal};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use rand::seq::SliceRandom;
use socket2::{Domain, Protocol, Socket, Type};

use crate::scan::{Adaptive, PortState, Reason, pack, unpack};

pub struct ConnectOpts {
    pub parallel: usize,
    pub timeout: Duration,
    pub retries: u32,
    pub randomize: bool,
    pub progress: bool,
    /// Connections per second, 0 = unlimited.
    pub rate: u64,
}

pub struct ConnectOutcome {
    pub nports: usize,
    pub cells: Vec<u8>,
    pub rtt: Vec<Option<Duration>>,
}

impl ConnectOutcome {
    pub fn get(&self, host: usize, port: usize) -> Option<(PortState, Reason)> {
        unpack(self.cells[host * self.nports + port])
    }
}

/// Raises the open-file limit as far as allowed; returns the resulting soft limit.
pub fn raise_nofile_limit() -> usize {
    // SAFETY: plain getrlimit/setrlimit calls on a stack struct.
    unsafe {
        let mut rl: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) != 0 {
            return 256;
        }
        for want in [rl.rlim_max.min(65536), 10240, 4096] {
            if want <= rl.rlim_cur {
                break;
            }
            let new = libc::rlimit { rlim_cur: want, rlim_max: rl.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &new) == 0 {
                rl.rlim_cur = want;
                break;
            }
        }
        rl.rlim_cur as usize
    }
}

enum Outcome {
    Pending,
    Done(PortState, Reason),
    /// No answer within the timeout (or the attempt couldn't start): retry later.
    Silent,
    /// Out of file descriptors: put the probe back.
    Requeue,
}

fn classify(err: &io::Error) -> Outcome {
    match err.raw_os_error() {
        Some(libc::ECONNREFUSED) => Outcome::Done(PortState::Closed, Reason::ConnRefused),
        Some(libc::EHOSTUNREACH) | Some(libc::EHOSTDOWN) => Outcome::Done(PortState::Filtered, Reason::HostUnreach),
        Some(libc::ENETUNREACH) => Outcome::Done(PortState::Filtered, Reason::NetUnreach),
        Some(libc::EACCES) | Some(libc::EPERM) => Outcome::Done(PortState::Filtered, Reason::AdminProhibited),
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::EADDRNOTAVAIL) | Some(libc::ENOBUFS) => Outcome::Requeue,
        _ => Outcome::Silent,
    }
}

fn start(addr: SocketAddr) -> (Option<Socket>, Outcome) {
    let sock = match Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) {
        Ok(s) => s,
        Err(e) => return (None, classify(&e)),
    };
    if sock.set_nonblocking(true).is_err() {
        return (None, Outcome::Requeue);
    }
    // RST instead of FIN on close: no TIME_WAIT pile-up, nothing half-open on the target.
    let _ = sock.set_linger(Some(Duration::ZERO));
    match sock.connect(&addr.into()) {
        Ok(()) => (Some(sock), Outcome::Done(PortState::Open, Reason::SynAck)),
        Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => (Some(sock), Outcome::Pending),
        Err(e) => (None, classify(&e)),
    }
}

/// TCP-style retransmission timeout estimate (RFC 6298): srtt + 4 * rttvar.
#[derive(Default)]
struct Rto {
    srtt: f64,
    rttvar: f64,
    samples: u32,
}

impl Rto {
    fn sample(&mut self, rtt: Duration) {
        let r = rtt.as_secs_f64();
        if self.samples == 0 {
            self.srtt = r;
            self.rttvar = r / 2.0;
        } else {
            self.rttvar = 0.75 * self.rttvar + 0.25 * (self.srtt - r).abs();
            self.srtt = 0.875 * self.srtt + 0.125 * r;
        }
        self.samples += 1;
    }

    fn timeout(&self, max: Duration) -> Duration {
        if self.samples < 3 {
            return max;
        }
        let t = Duration::from_secs_f64(self.srtt + 4.0 * self.rttvar);
        t.clamp(Duration::from_millis(100), max)
    }
}

pub fn run(hosts: &[Ipv4Addr], ports: &[u16], opts: &ConnectOpts) -> ConnectOutcome {
    use std::os::fd::AsRawFd;

    let np = ports.len();
    let total = hosts.len() * np;
    let mut cells = vec![0u8; total];
    let mut rtt_us = vec![u64::MAX; hosts.len()];

    let limit = raise_nofile_limit();
    let mut window = opts.parallel.min(limit.saturating_sub(32)).max(1);

    let mut host_order: Vec<usize> = (0..hosts.len()).collect();
    let mut port_order: Vec<usize> = (0..np).collect();
    if opts.randomize {
        let mut rng = rand::rng();
        host_order.shuffle(&mut rng);
        port_order.shuffle(&mut rng);
    }
    let progress = opts.progress && io::stderr().is_terminal();
    let mut last_report = Instant::now();
    let mut done = 0usize;

    let mut adapt = Adaptive::new(opts.rate, opts.retries);
    let mut rto = Rto::default();
    loop {
        let pass = adapt.pass;
        let rate = adapt.rate;
        let done_before = done;
        let mut todo: Vec<usize> = Vec::new();
        for &p in &port_order {
            for &h in &host_order {
                let i = h * np + p;
                if cells[i] == 0 {
                    todo.push(i);
                }
            }
        }
        if todo.is_empty() {
            break;
        }
        todo.reverse(); // pop() from the end keeps the order
        let pass_start = Instant::now();
        let mut started = 0u64;
        let mut inflight: Vec<(Socket, usize, Instant)> = Vec::with_capacity(window);
        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(window);

        while !todo.is_empty() || !inflight.is_empty() {
            // fill the window
            while inflight.len() < window {
                if rate > 0 {
                    let due = pass_start + Duration::from_secs_f64(started as f64 / rate as f64);
                    if due > Instant::now() {
                        break;
                    }
                }
                let Some(i) = todo.pop() else { break };
                let addr = SocketAddr::V4(SocketAddrV4::new(hosts[i / np], ports[i % np]));
                started += 1;
                let t0 = Instant::now();
                match start(addr) {
                    (Some(s), Outcome::Pending) => inflight.push((s, i, t0)),
                    (_, Outcome::Done(st, r)) => {
                        cells[i] = pack(st, r);
                        done += 1;
                        if st != PortState::Filtered {
                            let h = i / np;
                            rtt_us[h] = rtt_us[h].min(t0.elapsed().as_micros() as u64);
                        }
                    }
                    // Out of descriptors with nothing in flight: give up on this probe.
                    (_, Outcome::Requeue) if inflight.is_empty() => {}
                    (_, Outcome::Requeue) => {
                        todo.push(i);
                        window = (inflight.len().max(1) * 9 / 10).max(1);
                        break;
                    }
                    _ => {}
                }
            }

            fds.clear();
            fds.extend(inflight.iter().map(|(s, _, _)| libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLOUT, revents: 0 }));
            // SAFETY: fds points to fds.len() initialized pollfd structs.
            let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 5) };
            let now = Instant::now();
            // Once RTTs are known, waiting the full timeout for silent ports is wasted time.
            let timeout = rto.timeout(opts.timeout);

            let mut k = inflight.len();
            while k > 0 {
                k -= 1;
                let ready = n > 0 && fds[k].revents != 0;
                let expired = now.duration_since(inflight[k].2) >= timeout;
                if !ready && !expired {
                    continue;
                }
                let (sock, i, t0) = inflight.swap_remove(k);
                fds.swap_remove(k);
                let outcome = if ready {
                    match sock.take_error() {
                        Ok(None) => Outcome::Done(PortState::Open, Reason::SynAck),
                        Ok(Some(e)) | Err(e) => classify(&e),
                    }
                } else {
                    Outcome::Silent
                };
                match outcome {
                    Outcome::Done(st, r) => {
                        cells[i] = pack(st, r);
                        done += 1;
                        if st != PortState::Filtered {
                            let h = i / np;
                            let rtt = now.duration_since(t0);
                            rtt_us[h] = rtt_us[h].min(rtt.as_micros() as u64);
                            rto.sample(rtt);
                        }
                    }
                    Outcome::Requeue => todo.push(i),
                    _ => {}
                }
            }

            if progress && last_report.elapsed() >= Duration::from_millis(250) {
                last_report = Instant::now();
                eprint!("\r\x1b[K  pass {}: {done}/{total} answered, {} in flight", pass + 1, inflight.len());
            }
        }
        if done >= total || !adapt.after_pass(started, (done - done_before) as u64, pass_start.elapsed()) {
            break;
        }
    }
    if progress {
        eprint!("\r\x1b[K");
    }

    ConnectOutcome {
        nports: np,
        cells,
        rtt: rtt_us
            .into_iter()
            .map(|us| (us != u64::MAX).then(|| Duration::from_micros(us)))
            .collect(),
    }
}
