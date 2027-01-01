# Working on hemux

A DNS resolver in Blood for home routers and servers: it has to be fast on many cores and small on a device with little memory. Read [DESIGN.md](DESIGN.md) before you change how something works, and update it in the same change.

## Commands

Everything runs in Docker; nothing is installed on the host.

| Command | Does |
|---|---|
| `sh scripts/check.sh [blood test arguments]` | type check and unit tests |
| `sh scripts/build.sh OUT [arm64\|amd64]` | static Linux binary |
| `sh scripts/e2e.sh [-b BINARY] [test_h3 ...]` | end-to-end tests without network; all of them take about 6 minutes |
| `sh bench/run.sh BINARY` | comparison with two other DNS forwarders (arm64), writes `bench/results.md` |

- `HEMUX_NATIVE=1` before `scripts/check.sh` or `scripts/build.sh` on macOS (arm64) or Windows (Git's shell) works on the machine itself, for that system: `scripts/native.sh` says what it needs. `python3 test/smoke.py BINARY` then runs the result against real upstreams.
- `.github/workflows/build.yml` does both for each row of its matrix and keeps the packed binaries. This Mac stays Docker only.
- For a second checkout set `HEMUX_STORE=<name>`: a Blood store belongs to one tree.
- `scripts/toolchain.sh` pins Blood, AWS-LC and ngtcp2 by checksum. Raise `rev` there when `scripts/ngtcp2_ossl.c` changes.
- `test/tls_asan.c` runs `src/net/tls.c` under AddressSanitizer; its command is in the first line. Run it after a change to `tls.c`.

## Layout

| Path | Job |
|---|---|
| `src/server/` | event loop, query order, open questions, extra threads, reload |
| `src/config/` | the TOML file, upstream addresses |
| `src/rules/`, `src/lists/` | rules and list index; download and refresh |
| `src/dns/` | messages, cache |
| `src/upstream/` | `link.blood` is one upstream of any protocol, one file for each protocol |
| `src/net/` | TLS, signatures and HPKE over AWS-LC (`tls.c`); `win/` holds the POSIX headers that the `quic` package's C file needs on Windows |
| `src/resolve/` | recursion, DNSSEC, DNS64 |
| `src/dashboard/` | statistics, log, HTTP server; `API.md` is the contract with the page |
| `web/` | the page: a Blood package for WebAssembly, `loader.js`, `style.css` |

All of `src/` is one namespace, `hemux`; folders only sort the files.

## Rules

- Make the smallest complete change. No options, wrappers or dependencies that nobody asked for.
- No DNS library. DNS protocols are written here from the RFCs; name the RFC and section in a comment where the rule is not obvious.
- Prefer Blood. C is only for AWS-LC and ngtcp2 calls that Blood cannot make.
- A trap ends the process and the network's DNS with it. Check every length that comes from a packet, a list or a request. Subtract times with `saturating_sub`.
- The DNS thread never blocks and never waits for the dashboard's thread.
- Memory counts. Measure `RssAnon` before and after, with a full CA bundle and a real list.
- The hot path is receive, parse, rules, cache, send. Do not allocate there without need, and measure CPU per query when you touch it.
- The system log is for errors. Everything else goes to the event list of the dashboard.
- A certificate check is never relaxed, also not for a wrong clock.
- Settings live in the one config file. A new key needs `config.blood`, `edit.blood`, `API.md`, `hemux.example.toml` and a row in the page.
- Comments are short and say why. A known limit is written `// shortcut: <limit>, <when to change it>`.
- Tests cover what can break DNS, security or the config file. Texts and looks are not tested.

## Traps

- Linux is what hemux is made for; macOS and Windows must keep building and passing the workflow. What differs there is in DESIGN.md, Platforms. Ask `std.os.target()` only off the hot path.
- `blood build --target windows-x64` in the builder image stops at the C files, but first refuses every call that Windows lacks (`setsockopt`): try it before a push.
- Before a TCP connection is up, `send` and `recv` fail with `WouldBlock` on Linux and with `std.os.ENOTCONN` on macOS and Windows.
- Blood takes the C headers of a package only from the package itself and from `/usr/local`, and follows links.
- `SecureMap.remove` moves the last entry into the free place: look indexes up again after a removal.
- Names collide across files of a namespace, also `priv` ones.
- `provide { std.sys.Host }` belongs in `main` and tests only.
- `std.sys.Net.recv_from` fails with `EMSGSIZE` for a datagram that is too long, and has consumed it.
- A link's `ask` returns `.None` only for "no room now". A request that can never be sent is a `.Failed` event.
- All end-to-end tests share one container: give each its own loopback addresses and ports.
- `src/dashboard/stats.blood` and `data.blood` are also compiled into the page's tests, so they use only std.
- The page's files together are limited to 400 KB compressed; the build fails above that.
