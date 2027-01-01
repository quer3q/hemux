A compact, fast DNS resolver for home routers and servers, built with [Blood](https://github.com/anomalyco/blood).

It answers your network over plain DNS, sends queries on over encrypted DNS, blocks ads and trackers, and shows what is going on in a built-in dashboard. All of it is one binary.

<p align="center">
  <img src="docs/overview.webp" width="830" alt="The hemux dashboard: queries from six devices flow to the cache, the blocklist and four upstream servers">
</p>
<p align="center"><sub>The real dashboard, fed by six simulated devices.</sub></p>

- No DNS library: every DNS protocol in it is [written by hand](#written-by-hand) in Blood.
- Encrypted upstreams: DNS over HTTP/3, HTTP/2, HTTP/1.1, QUIC, DNSCrypt and Oblivious DoH, with ordered failover. Plain DNS works too.
- Blocklists in AdGuard or hosts format, downloaded and refreshed by hemux itself. A list of 242,000 rules takes about 1.3 MB of memory.
- Your own rules: block, allow, fixed addresses, and rules per device.
- Optional recursion from the root servers and DNSSEC validation, both off by default.
- A dashboard in WebAssembly for statistics, the query log and every setting. Turn it off and its thread and memory are gone.
- Scales with the load on Linux: one DNS thread while it is quiet, more as queries per second grow, eight threads at most.
- Runs on a small router with little memory as well as on a server with many cores.

## Benchmarks

hemux, [dnsproxy](https://github.com/AdguardTeam/dnsproxy) 0.87.2 and [numa](https://github.com/razvandimescu/numa) 0.26.0, each with the HaGeZi Pro blocklist (242,394 rules) and the same four upstreams over DNS over HTTPS (HTTP/2). Median of 3 rounds in Docker on an Apple M3 Max.

| | hemux | dnsproxy | numa |
|---|---:|---:|---:|
| **Speed** | | | |
| Cached queries per second, 1 CPU | **432,681** | 59,489 | 135,741 |
| Cached queries per second, 4 CPUs | **1,100,503** † | 179,942 | 475,744 |
| Blocked queries per second, 1 CPU | **471,494** | 69,122 | 151,033 |
| Cached answer, median at 1,000 queries/s | **0.19 ms** | 0.28 ms | 0.20 ms |
| Uncached answer, median at 200 queries/s | **11.8 ms** | 12.3 ms | 12.0 ms |
| **RAM during the run** | | | |
| 1,000 cached queries/s | **5.7 MB** | 273.5 MB | 26.1 MB |
| 200 uncached queries/s | **6.1 MB** | 276.4 MB | 28.2 MB |
| Full load, 1 CPU | **5.7 MB** | 486.0 MB | 27.1 MB |
| Full load, 4 CPUs | **5.9 MB** | 490.2 MB | 34.9 MB |
| **Size** | | | |
| Binary | **4.7 MB** | 11.5 MB | 11.2 MB |

† The load generator was at its limit, so the real figure is higher. With 8 CPUs that was true for all three, so those results are only in [`bench/results.md`](bench/results.md).

How to read it:

- The upstreams are local servers with a fixed delay of 10 ms. Uncached answers show what each program adds to that, not internet speed.
- hemux ran with `rate_limit = 0` and without its dashboard. numa's web API and its log of the last 1,000 queries cannot be turned off.
- dnsproxy does not read AdGuard lists, so it got the same names as a hosts file with two lines for each. That costs it memory, and it blocks the exact names only, not their subdomains.

`sh bench/run.sh ./hemux` runs it again. All figures with their ranges, the CPU time per query and every setting are in [`bench/results.md`](bench/results.md).

## Written by hand

hemux uses no DNS library. Parsing, caching, recursion, validation and the encrypted DNS protocols are its own code, written in Blood from the RFCs:

| Part | Specification |
|---|---|
| Messages, names, TCP | RFC 1034, 1035, 7766 |
| EDNS, answer size, `ANY` queries | RFC 6891, 9715, 8482 |
| Negative caching | RFC 2308 |
| Special names | RFC 6761 (`localhost`), 9462 |
| DNSSEC | RFC 4033, 4034, 4035, 4509, 5155, 5702, 6605, 6840, 8080 |
| DNS64 | RFC 6147 |
| DNS over HTTPS, over QUIC, Oblivious DoH | RFC 8484, 9250, 9230 |
| DNSCrypt | protocol version 2 |

It covers what a forwarder and a validating resolver need from these, not every option in them. The layers below DNS come from libraries: HTTP and QUIC from Blood's packages and ngtcp2, TLS and cryptography from [AWS-LC](https://github.com/aws/aws-lc).

## Download

The [latest release](https://github.com/quer3q/hemux/releases/latest) has a binary for each of these. Their checksums are in `SHA256SUMS`:

| System | File | Needs |
|---|---|---|
| Linux, 64-bit ARM | `hemux-linux-aarch64.tar.gz` | any ARMv8 CPU |
| Linux, x86-64 | `hemux-linux-x86_64.tar.gz` | a CPU with x86-64-v2; AVX2 is not needed |
| macOS, Apple silicon | `hemux-macos-aarch64.tar.gz` | macOS 15 |
| macOS, Intel | `hemux-macos-x86_64.tar.gz` | macOS 15 |
| Windows, x86-64 | `hemux-windows-x86_64.zip` | the Microsoft Visual C++ runtime |

The Linux binaries are static and run on any distribution. They are also in a [Docker image](#with-docker). There are none for 32-bit ARM or MIPS, because Blood cannot compile for them yet.

For OpenWrt 25.12 or newer, [hemux-openwrt](https://github.com/quer3q/hemux-openwrt) has signed packages for 64-bit ARM and x86-64, with an optional LuCI page.

On macOS and Windows hemux uses one DNS thread, and the dashboard shows no CPU use. Windows support is experimental, in Blood too. hemux takes the CA certificates from the Windows store there; if an encrypted upstream is refused because a root certificate is missing, set `SSL_CERT_FILE` to a bundle file.

The binaries are not signed. If macOS refuses to start a downloaded one, run `xattr -d com.apple.quarantine hemux`.

## Build

You need Docker; it holds the compilers. The first build also compiles the crypto libraries and takes a few minutes.

```sh
sh scripts/build.sh ./hemux          # for this machine's architecture
sh scripts/build.sh ./hemux amd64    # or arm64, amd64
```

The result is a static Linux binary. The macOS and Windows binaries are built on those systems, without Docker: [`build.yml`](.github/workflows/build.yml) has the steps.

## Run

```sh
cp hemux.example.toml hemux.toml     # set the addresses, data_dir and the password
./hemux hemux.toml
dig @127.0.0.1 -p 5353 example.com
```

hemux answers private, loopback and link-local addresses only. It is for your own network, on a router or a server, and cannot become an open resolver by accident.

## Configuration

Everything is in one TOML file, and [`hemux.example.toml`](hemux.example.toml) explains each key. The dashboard writes to the same file and keeps your comments. A short one:

```toml
[server]
bind_addr = "192.168.1.1:53"
data_dir = "/etc/hemux/data"
rate_limit = 100

[upstream]
address = ["h3://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"]

[dashboard]
enabled = true
bind_addr = "192.168.1.1:8054"
password = "change-me"

[lists]
blocklists = ["https://adguardteam.github.io/HostlistsRegistry/assets/filter_48.txt"]
block = ["ads.example.com"]
```

> [!IMPORTANT]
> `rate_limit` counts the queries of all clients together. Above it, queries get no answer. The default of 100 a second suits a small network. On a server, raise it or set 0 for no limit: extra threads start only at far higher rates.

### Upstream addresses

| Form | Protocol |
|---|---|
| `h3://8.8.8.8/dns-query` | DNS over HTTP/3 |
| `https://1.1.1.1/dns-query` | DNS over HTTP/2 or HTTP/1.1 |
| `quic://94.140.14.14` | DNS over QUIC |
| `sdns://...` | DNSCrypt |
| `odoh://target/path?ip=1.2.3.4&relay=host/path&relay_ip=5.6.7.8` | Oblivious DoH |
| `udp://192.168.1.1:53` | plain DNS, with TCP for long answers |

To use a name, add its address, as in `https://dns.example/dns-query#1.2.3.4`. hemux then needs no other resolver to start.

Servers in `address` are asked in order, and `fallback` is a second group for when they fail. If the first server has not answered after `hedge_ms`, the next one is asked too.

## On a server

With systemd, create a user (`useradd -r -s /usr/sbin/nologin hemux`), copy the binary to `/usr/local/bin/hemux` and your config to `/etc/hemux/hemux.toml`, and give the folder to that user (`chown -R hemux: /etc/hemux && chmod 700 /etc/hemux`). Set `data_dir = "/var/lib/hemux"` and `rate_limit = 0`, or a limit that fits your traffic, and raise `max_entries` under `[cache]`. Then save this as `/etc/systemd/system/hemux.service`:

```ini
[Unit]
Description=hemux DNS resolver
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/hemux /etc/hemux/hemux.toml
User=hemux
StateDirectory=hemux
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/etc/hemux
ProtectHome=true
Restart=always

[Install]
WantedBy=multi-user.target
```

`systemctl enable --now hemux` starts it. If something already listens on port 53, such as systemd-resolved on `127.0.0.53`, set `bind_addr` to the server's own address.

Encrypted DNS needs a correct system clock. If the machine finds its time servers by name, give it one by address too, or the clock waits for DNS and DNS for the clock.

hemux logs errors only. Everything else is in the dashboard's event list.

### With Docker

`ghcr.io/quer3q/hemux` is a distroless image for arm64 and x86-64 Linux. It runs as the user 65532, without root.

Put your config into a folder, here `/etc/hemux`, as `hemux.toml`. In it set `bind_addr = "0.0.0.0:53"` and `data_dir = "/etc/hemux/data"` under `[server]`, and `bind_addr = "0.0.0.0:8054"` under `[dashboard]`. Then:

```sh
chown -R 65532:65532 /etc/hemux && chmod 700 /etc/hemux
docker run -d --name hemux --restart unless-stopped \
  -p 127.0.0.1:53:53/udp -p 127.0.0.1:53:53/tcp -p 127.0.0.1:8054:8054 \
  -v /etc/hemux:/etc/hemux ghcr.io/quer3q/hemux
```

Mount the folder and not the file alone: hemux replaces the file when you save in the dashboard.

> [!WARNING]
> Name an address in each `-p`: `127.0.0.1` for the server itself, or its VPN address. A plain `-p 53:53` opens the port to the internet, past firewalls such as ufw, and Docker can hide where a client comes from, so hemux may answer strangers.

## Not included

DNS over TLS, encrypted DNS for clients, sending single domains to another server, names from DHCP, and EDNS client subnet. The dashboard speaks plain HTTP, so keep it on a network you trust.

## Development

```sh
sh scripts/check.sh    # type check and unit tests
sh scripts/e2e.sh      # end-to-end tests in a container without network, about 6 minutes
```

[`DESIGN.md`](DESIGN.md) explains how hemux works and why. [`AGENTS.md`](AGENTS.md) has the rules for changing it.

## License

[MIT](LICENSE)
