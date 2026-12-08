# T.R.A.N.S - True Rust Available Network Scanner

A fast network scanner written in Rust, with nmap-style flags.

- **9 scan types**: SYN (`-sS`), connect (`-sT`, no root), UDP (`-sU`), FIN (`-sF`),
  NULL (`-sN`), Xmas (`-sX`), ACK (`-sA`), Window (`-sW`), Maimon (`-sM`)
- **Host discovery**: ICMP echo + SYN 443 + ACK 80 (`-PE`, `-PS`, `-PA`, `-Pn` to skip),
  ping sweep only with `-sn`
- **Targets**: IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`,
  `10.0.0.1-10.0.1.9`), octet ranges (`10.0.*.1`, `10.0.1,2.5`), target files (`-L`),
  `--exclude`
- **Ports**: lists/ranges, `-p-` for all, `T:`/`U:` prefixes, `-F` (top 100), `--top-ports N`
- **Service detection** (`-sV`): banners, HTTP server + page title, TLS, SSH/FTP/SMTP/POP3/
  IMAP/MySQL/MariaDB/PostgreSQL/Redis/Memcached/VNC/rsync...
- **OS guess** (`-O`) from reply TTL and TCP window
- **Output**: text, JSON, grepable, CSV, self-contained HTML (`-oN/-oJ/-oG/-oC/-oH/-oA`),
  JSON to stdout (`--json`), `--reason`, `--open`

Things nmap doesn't have built in:

- `--diff old.json`: compare with a previous scan (new/closed ports, version changes,
  hosts going up/down), no separate `ndiff` needed
- `--watch N`: rescan every N seconds and print only what changed (a failed round is
  reported and retried, not fatal). With `--json`, changes go to stderr so stdout stays
  valid JSON
- JSON, CSV and HTML reports out of the box (no XSLT)
- Stateless reply validation (keyed cookie in TCP sequence numbers, like masscan) and
  per-host RTT taken from the cookie
- Adaptive speed: when retransmissions still get answers, the target is rate-limiting
  replies (macOS does this for RSTs), so trans slows down to the rate answers actually
  arrive at. Closed ports don't show up as "filtered" because packets were dropped.
- connect scan without root that runs thousands of non-blocking connects at once from one thread

## Install

The binary is called `trans`.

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

On Windows only the connect scan (`-sT`) is available, because Windows doesn't allow
sending TCP over raw sockets. Host discovery, service detection, all output formats,
`--diff` and `--watch` work as usual, and no administrator rights are needed.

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

Raw-packet scans (SYN, UDP, FIN, ... and ICMP discovery) need root. Without root,
trans falls back to a connect scan automatically.

```bash
sudo trans 192.168.1.1                         # SYN scan, ports 1-1024 + common high ports
sudo trans 192.168.1.0/24 -F --open            # top 100 ports on a subnet
sudo trans example.com -p- -T4                 # all ports, faster timing
sudo trans 10.0.0.1-50 -sS -sU -p T:22,80,U:53,161
sudo trans host -A                             # -sV -O --reason
     trans host -sT -p 1-1000                  # no root needed
sudo trans 10.0.0.0/24 -sn                     # ping sweep
sudo trans host -oA scan                       # scan.txt/.json/.gnmap/.csv/.html
sudo trans host --diff scan.json               # what changed since last time
sudo trans host --watch 300                    # monitor every 5 minutes
```

Example output (illustrative):

```
T.R.A.N.S 0.2.0: scanning 192.168.1.1, 1152 tcp ports (syn)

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

### Timing

| `-T` | rate (pkt/s) | timeout | retries | parallel connects |
|------|-------------:|--------:|--------:|------------------:|
| 0    | 2            | 5 s     | 3       | 1                 |
| 1    | 20           | 3 s     | 3       | 10                |
| 2    | 300          | 2 s     | 2       | 100               |
| 3 (default) | 20 000 | 1.5 s | 1       | 1000              |
| 4    | 100 000      | 1 s     | 1       | 3000              |
| 5    | unlimited    | 0.5 s   | 0       | 8000              |

`--rate`, `--timeout`, `--retries`, `--parallel` override the template. The wait after the
last probe shrinks automatically once RTTs are known. With `-T5` there are no retries, so
there's no drop detection either: fast, but rate-limited hosts will show false "filtered".

Large target lists are scanned in host groups (a /24 with default ports is one group),
so memory stays around 100 MB even for a /16, and text results are printed as each group
finishes.

Run `trans --help` for all options. Set `TRANS_DEBUG=1` to print per-pass statistics.

IPv4 only. Only scan networks you own or have permission to test.
