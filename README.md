# T.R.A.N.S - True Rust Available Network Scanner

[![CI](https://github.com/j4sm1num/T.R.A.N.S/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/j4sm1num/T.R.A.N.S/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)

A fast network scanner written in Rust, with a command line that reads like a sentence:
targets first, then what to scan, how, what to show and where to save it.

```bash
sudo trans 10.0.0.0/24 -p top100 -u 53 --speed fast --open -o scan.json
```

- **8 TCP probe methods** (`-m`): `syn`, `connect` (no root), `fin`, `null`, `xmas`, `ack`,
  `window`, `maimon`, plus **UDP** with protocol-specific payloads (`-u`)
- **Host discovery**: ICMP echo + SYN to 443 + ACK to 80 (`--ping icmp,syn,ack`), skip it with
  `--assume-up`, or only list live hosts with `--sweep`. Without root, hosts are found with
  TCP connects to ports 80, 443, 22, 445 and 3389
- **Targets**: IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`,
  `10.0.0.1-10.0.1.9`), octet ranges (`10.0.*.1`, `10.0.1,2.5`), target files (`--from`),
  `--exclude`
- **Ports**: numbers, ranges and words that mix freely: `22,80`, `1-1024`, `8000-`, `all`,
  `top`, `top100`, `default`, e.g. `-p top100,8080,9000-9100`
- **Service detection** (`--services`, open TCP ports): banners, HTTP server + page title,
  TLS, SSH/FTP/SMTP/POP3/IMAP/MySQL/MariaDB/PostgreSQL/Redis/Memcached/VNC/rsync...
- **OS guess** (`--os`) from reply TTL and TCP window; `--deep` turns on services, OS and
  reasons at once
- **Reports**: text, JSON, CSV, self-contained HTML and a one-line-per-host grep format.
  `-o FILE` picks the format from the extension; `-o scan` without one writes all five.
  Any port state other than `open` that covers more than 25 ports is folded into a
  "Not shown" line
- **Safe with hostile targets**: banners, titles and versions sent by scanned hosts are
  stripped of control characters before printing (no terminal escape injection), and CSV
  fields are protected against spreadsheet formula injection

Also built in:

- `--compare old.json`: what changed since a saved scan (ports opening/closing, version
  changes, hosts going up/down)
- `--every 5m`: rescan at an interval and print only what changed; a failed round is
  reported and retried, not fatal
- Stateless reply validation (keyed cookie in TCP sequence numbers) and per-host RTT taken
  from the cookie
- Adaptive speed: when resent probes still get answers, the target is rate-limiting replies
  (macOS does this for RSTs), so trans slows down to the rate answers actually arrive at.
  Closed ports don't show up as "filtered" because packets were dropped.
- Connect probes without root: thousands of non-blocking connects at once from one thread

## Install

The binary is called `trans`. Building needs Rust 1.88 or newer (`rustup update`).

### macOS

```bash
git clone https://github.com/j4sm1num/T.R.A.N.S.git
cd T.R.A.N.S
./install-macos.sh
```

The script checks for the Xcode Command Line Tools and Rust (offers to install
Rust via rustup), builds a release binary and copies it to `/usr/local/bin/trans`
(asks for your password only if needed). `/usr/local/bin` is already in `PATH` and is
also visible to `sudo`, so `sudo trans` works right away.

Custom location: `PREFIX=$HOME/.local ./install-macos.sh`
Uninstall: `./install-macos.sh --uninstall`

### Windows

```powershell
git clone https://github.com/j4sm1num/T.R.A.N.S.git
cd T.R.A.N.S
.\install.cmd
```

`install.cmd` runs `install.ps1` without changing the PowerShell execution policy.
The script checks for Rust (installs rustup via winget or rustup-init) and the MSVC
build tools, builds `trans.exe`, copies it to `%LOCALAPPDATA%\Programs\trans` and adds
that folder to your user `PATH`. Open a new terminal afterwards.

Custom location: `.\install.cmd -Prefix C:\Tools\trans`
Uninstall: `.\install.cmd -Uninstall`

On Windows only connect probes (`-m connect`, picked automatically) are available, because
Windows doesn't allow sending TCP over raw sockets. Host discovery, service detection, all
report formats, `--compare` and `--every` work as usual, and no administrator rights are
needed.

### Linux

```bash
./install.sh
```

Same as the macOS script without the Xcode check; `PREFIX` and `--uninstall` work too.

### cargo install

```bash
cargo install --path .
```

This puts `trans` into `~/.cargo/bin`. `sudo` doesn't search that directory,
so either call it with the full path:

```bash
sudo "$(which trans)" 192.168.1.1 -p 22
```

or add an alias to `~/.zshrc`:

```bash
alias trans='sudo ~/.cargo/bin/trans'
```

### Build only

```bash
cargo build --release
sudo ./target/release/trans 192.168.1.1 -p 22
```

## Usage

```
trans TARGETS [what to scan] [how] [what to show] [where to save]
```

Raw-packet probes (SYN, UDP, FIN, ... and ICMP discovery) need root. Without root,
trans uses connect probes automatically.

```bash
sudo trans 192.168.1.1                         # default ports (1-1024 + popular), SYN probes
sudo trans 192.168.1.0/24 -p top100 --open     # 100 most popular ports on a subnet, open only
sudo trans example.com -p all --speed fast     # every TCP port, faster
sudo trans 10.0.0.1-50 -p 22,80 -u 53,161      # TCP 22 and 80, UDP 53 and 161
sudo trans host -u top                         # popular UDP ports only
sudo trans host --deep                         # services, OS guess and reasons
     trans host -m connect -p 1-1000           # no root needed
sudo trans 10.0.0.0/24 --sweep                 # only list the hosts that are up
sudo trans host -o scan                        # scan.txt/.json/.csv/.html/.grep
sudo trans host -o scan.json --compare old.json
sudo trans host --every 5m                     # monitor, print only changes
```

Example output (illustrative):

```
T.R.A.N.S 0.4.0: scanning 192.168.1.1, 1152 tcp ports (syn)

Scan report for 192.168.1.1
Host is up, echo-reply (0.003s latency).
OS guess: Linux (initial TTL 64, 0 hops, window 64240)
Not shown: 1148 closed tcp ports (reset)
PORT      STATE  SERVICE  VERSION
22/tcp    open   ssh      OpenSSH 9.6p1 Ubuntu-3
53/tcp    open   domain
80/tcp    open   http     nginx/1.24.0 (title: Router)
443/tcp   open   https    TLSv1.2+

Done: 1 host scanned, 1 up, in 0.41s
```

### Options at a glance

| What | Option |
|------|--------|
| TCP ports | `-p, --ports 22,80` · `1-1024` · `all` · `top100` · `default` |
| UDP ports | `-u, --udp 53,161` · `top` (UDP only, unless `-p` is given too) |
| TCP probe method | `-m, --method syn\|connect\|fin\|null\|xmas\|ack\|window\|maimon` |
| Live hosts only | `--sweep` |
| Discovery probes | `--ping icmp,syn,ack` · skip discovery: `-a, --assume-up` |
| Services / OS / reasons | `-s, --services` · `--os` · `--why` · all three: `-d, --deep` |
| Speed | `-t, --speed crawl\|slow\|gentle\|normal\|fast\|max` (or `0`-`5`) |
| Fine tuning | `--rate PPS` · `--timeout 500ms` · `--retries N` · `--parallel N` · `--service-timeout 3s` · `--in-order` |
| Packets | `-i, --iface NAME` · `--source-port PORT` · `--ttl N` |
| Targets | `-f, --from FILE` (`-` = stdin) · `-x, --exclude LIST` |
| Show | `--open` · `-v, --verbose` · `--json` |
| Save | `-o, --save FILE.txt\|.json\|.csv\|.html\|.grep` (no extension: all five) |
| Compare / monitor | `--compare OLD.json` · `--every 5m` |

Durations take a unit: `500ms`, `2s`, `1.5s`, `5m`, `1h`; a bare number means seconds.

### Speed

| `--speed` | probes/s | timeout | retries | parallel connects |
|-----------|---------:|--------:|--------:|------------------:|
| `crawl` (0)  | 2         | 5 s   | 3 | 1    |
| `slow` (1)   | 20        | 3 s   | 3 | 10   |
| `gentle` (2) | 300       | 2 s   | 2 | 100  |
| `normal` (3, default) | 20 000 | 1.5 s | 1 | 1000 |
| `fast` (4)   | 100 000   | 1 s   | 1 | 3000 |
| `max` (5)    | unlimited | 0.5 s | 0 | 8000 |

`--rate`, `--timeout`, `--retries`, `--parallel` override the preset. The wait after the
last probe shrinks automatically once RTTs are known. With `max` there are no retries, so
there's no drop detection either: fast, but rate-limited hosts will show false "filtered".

### Large scans

Large target lists are scanned in host groups (a /24 with default ports is one group),
so memory stays around 100 MB even for a /16, and text results are printed as each group
finishes. A host without a route is skipped with a warning instead of stopping the scan.

### Notes

- `--iface` must be the interface that actually routes to the target: the kernel picks
  the outgoing interface and source address, and trans stops with an error instead of
  capturing on an interface where no reply would arrive.
- `--ping` needs root; without it hosts are found with TCP connects (a note says so).
- `-o` paths are checked before scanning, so a typo in the extension doesn't cost a scan.
- `--every` keeps running when a round fails (e.g. the network drops): the error is
  printed and the next round runs as scheduled.
- With `--json`, stdout holds exactly one JSON report; `--compare` and `--every` changes
  go to stderr.

Run `trans --help` for all options. Set `TRANS_DEBUG=1` to print per-pass statistics.

IPv4 only. Only scan networks you own or have permission to test.

### Coming from 0.3 (nmap-style flags)

The old flags are gone; trans recognizes them and prints what to use instead.

| 0.3 | 0.4 |
|-----|-----|
| `-sS` `-sT` `-sF` `-sN` `-sX` `-sA` `-sW` `-sM` | `-m syn` / `connect` / `fin` / `null` / `xmas` / `ack` / `window` / `maimon` |
| `-sU`, `-p T:22,U:53` | `-u PORTS`, e.g. `-p 22 -u 53` |
| `-sV`, `-O`, `--reason`, `-A` | `-s`, `--os`, `--why`, `-d` |
| `-sn`, `-Pn`, `-PE/-PS/-PA` | `--sweep`, `-a`, `--ping icmp,syn,ack` |
| `-F`, `--top-ports N`, `-p-` | `-p top100`, `-p topN`, `-p all` |
| `-T0` .. `-T5` | `-t crawl` .. `-t max` (or `-t 0` .. `-t 5`) |
| `--timeout 500` (ms) | `--timeout 500ms` |
| `-oN/-oJ/-oG/-oC/-oH FILE`, `-oA BASE` | `-o FILE.txt/.json/.grep/.csv/.html`, `-o BASE` |
| `--diff`, `--watch 300` | `--compare`, `--every 5m` |
| `-e`, `-g`, `-L`, `-r` | `-i`, `--source-port`, `-f`, `--in-order` |

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks (formatting, clippy with warnings as errors, build and tests on
Linux, macOS and Windows). Work is pushed to the `test` branch; when CI passes there,
`main` is fast-forwarded to the tested commit automatically.

## License

GPL-3.0, see [LICENSE](LICENSE).
