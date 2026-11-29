# T.R.A.N.S — True Rust Available Network Scanner

A simple TCP SYN (half-open) port scanner, similar to `nmap -sS`.

For each port it sends a SYN packet:

- SYN/ACK reply: the port is **open** (the connection is immediately reset with RST)
- RST reply: the port is **closed**
- no reply: the port is **filtered**

## Install

The binary is called `trans`.

### Option 1: install script (recommended)

```bash
git clone https://github.com/j4sm1num/true_rust_available_network_scanner.git
cd true_rust_available_network_scanner
./install.sh
```

This builds a release binary and copies it to `/usr/local/bin/trans`
(asks for your password). `/usr/local/bin` is already in `PATH` and is
also visible to `sudo`, so `sudo trans` works right away.

Custom location: `PREFIX=$HOME/.local ./install.sh`
Uninstall: `./install.sh --uninstall`

### Option 2: cargo install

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

### Option 3: build only

```bash
cargo build --release
sudo ./target/release/trans 192.168.1.1 -p 22
```

## Usage

Raw sockets require root:

```bash
sudo trans 192.168.1.1 -p 22
sudo trans 192.168.1.1 -p 22,80,443
sudo trans example.local -p 1-1024,8080
sudo trans 127.0.0.1 -p 1-65535 --open
```

```
Usage: trans [OPTIONS] <TARGET>

Arguments:
  <TARGET>  Target IPv4 address or hostname

Options:
  -p, --ports <PORTS>          Ports to scan, e.g. "80", "22,80,443", "1-1024", "22,8000-8100" [default: 1-1024]
  -t, --timeout <TIMEOUT>      How long to wait for replies, in milliseconds [default: 1500]
  -i, --interface <INTERFACE>  Network interface to use (auto-detected by default)
      --open                   Show only open ports
  -h, --help                   Print help
  -V, --version                Print version
```

Example output:

```
Scanning 192.168.1.1 (192.168.1.1) from 192.168.1.23 via en0, 3 ports

PORT       STATE     SERVICE
22/tcp     open      ssh
80/tcp     open      http
443/tcp    closed    https

0.31s: open 2, closed 1, filtered 0
```

IPv4 only. Only scan networks you own or have permission to test.
