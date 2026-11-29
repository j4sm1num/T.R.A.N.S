# T.R.A.N.S — True Rust Available Network Scanner

A simple TCP SYN (half-open) port scanner, similar to `nmap -sS`.

For each port it sends a SYN packet:

- SYN/ACK reply: the port is **open** (the connection is immediately reset with RST)
- RST reply: the port is **closed**
- no reply: the port is **filtered**

## Build

```bash
cargo build --release
```

## Usage

Raw sockets require root:

```bash
sudo ./target/release/true_rust_available_network_scanner 192.168.1.1 -p 22
sudo ./target/release/true_rust_available_network_scanner 192.168.1.1 -p 22,80,443
sudo ./target/release/true_rust_available_network_scanner example.local -p 1-1024,8080
sudo ./target/release/true_rust_available_network_scanner 127.0.0.1 -p 1-65535 --open
```

```
Options:
  -p, --ports <PORTS>          Ports to scan, e.g. "80", "22,80,443", "1-1024" [default: 1-1024]
  -t, --timeout <TIMEOUT>      How long to wait for replies, in milliseconds [default: 1500]
  -i, --interface <INTERFACE>  Network interface to use (auto-detected by default)
      --open                   Show only open ports
  -h, --help                   Print help
  -V, --version                Print version
```

IPv4 only. Only scan networks you own or have permission to test.
