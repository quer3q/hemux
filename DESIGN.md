# Design of hemux

What hemux does, how it is built and why. Keep this file in step with the code.

State: forwarding, blocking, dashboard, recursion, DNSSEC, DNS64, rules per device, thread scaling and the query limit are done. Recursion and DNSSEC have only run against offline test servers. Blood is before 1.0 and pinned at 0.0.30; an upgrade is a task of its own. Linux is the system hemux is made and measured for; macOS and Windows builds exist, see Platforms.

## Goals

- All DNS code is our own, from the RFCs. Libraries are used only below DNS: TLS, QUIC, HTTP, and TOML for the config.
- One program for a router with a few MB to spare and for a server under heavy load. Nothing to install beside it but a CA bundle.
- Throughput grows with the load and the CPUs. A quiet hemux costs one thread and no wake-ups.
- Encrypted upstreams of every kind, in the order the config gives.
- Everything in one config file and visible in one page.

Not goals: DNS over TLS, encrypted DNS for clients, sending single domains to another server, DHCP names, EDNS client subnet, working around a wrong system clock.

## One query

1. Read the datagram or TCP frame. Clients with public addresses get no answer.
2. `rate_limit`: one bucket for all clients and threads that holds one second's worth. Over it there is no answer, and the event list gets one line a minute with the count. hemux's own questions do not pass it.
3. Parse. A broken question gets FORMERR.
4. Rules, first match wins: overrides, special names (`localhost`, private reverse zones), the client's `[[device]]` (its `allow`, then its `block`), `allow`, `block`, exceptions in the blocklists, blocklists, `filter_aaaa`.
5. Cache.
6. Upstream. Equal questions share one request.

Blocked names get `0.0.0.0` or `::` with a TTL of 60 s, other types an empty answer. A name in `block` or `allow` means the domain and all below it.

## Threads

- The main DNS thread owns the listeners, TCP, upstreams, open questions, lists, prefetch and settings. It has one event loop and never blocks.
- The dashboard has its own thread for HTTP, statistics and config text. Queries reach it in batches; when its queue is full a batch is dropped and counted. It does not exist while the dashboard is off.
- Extra DNS threads come with the load and do steps 1 to 5 only. What needs an upstream goes to the main thread.

How many run (`scale.blood`):

- The load is measured every 250 ms. A thread should be busy 70% of the time, and one more starts above that; when all are busy all the time, the count doubles. Below 2,000 queries a second there is always one.
- A thread ends after 30 s in which the others could do its work and stay under 50%.
- At most 8 with the dashboard's thread, and never more than the CPUs hemux may use, a cgroup limit included.
- On an Apple M-series CPU the second thread starts between 100,000 and 200,000 queries a second.

How they share (`worker.blood`):

- **Sockets.** Each extra thread has its own UDP socket on the DNS address (`SO_REUSEPORT`), and Linux spreads clients over them by address and port. The first socket is bound plainly and joins the group when a second thread is needed. So a second hemux on the same address fails with "address in use", and only a program of the same user that sets `SO_REUSEPORT` itself could join after a burst. If the kernel refuses, hemux stays at one thread.
- **No socket is closed while its address is in use.** When a thread ends, the main thread reads its socket and the next thread takes it, so nothing that waits in it is lost.
- **One client address and port** lands in one socket, as with another resolver in front. A thread that has more there than it can take names the socket, and a sleeping thread reads it too.
- **The blocklist is read without a lock.** It changes only while the main thread is alone: the extra threads end before a list is built and start again after it. For those few seconds there is one DNS thread.
- **The cache has a lock for each of its parts**, see below. A thread that finds one taken tries again 200 times before it sleeps.
- **Settings:** the extra threads end before a change and the load starts them again.
- `recvmmsg` and `sendmmsg` are not used: entering and leaving system calls is 7% of the CPU time under full load.

## Upstreams

- Every usable server of `address` comes before any of `fallback`; in each group the failed ones come last. A good answer clears the mark, and 1 question in 20 also goes to a failed server to notice its return.
- `hedge_ms` after a question without an answer, the next server is asked too.
- At most 256 questions are open, 64 of them asked at once. Up to 32 clients wait for one question and 1,024 in all.
- An outage under 3 s is not an event: servers close idle connections every few minutes.
- A dead QUIC path is noticed 1 s after a request without any valid packet. HTTP/2 gets a PING after 2.5 s of silence, so a slow name does not end a good connection.
- A connection that fails at once is tried again after 1 s, doubling to 60 s; a waiting client shortens that to 1 s.
- Names need their address in the URL, so there is no bootstrap resolver.
- ODoH: the target's keys are kept for a day and fetched again after an answer that does not open. DNSCrypt: certificates of version 2 only, refreshed hourly.

## TLS

- AWS-LC does all of it: QUIC, TLS over TCP, DNSSEC signatures, HPKE. Blood's own TLS is not used: `tls` is not audited, and `tls.awslc` does not cover QUIC and does not link into a static musl binary.
- Blood's `quic` expects ngtcp2's OpenSSL backend. `scripts/ngtcp2_ossl.c` maps its few calls to the BoringSSL one. Check that file after a Blood upgrade.
- CA certificates are read from the bundle only when a server's chain names them, which saves about 900 KB. For QUIC the `quic` package gets a placeholder certificate that can vouch for nothing, and `hx_lazy_ca` drops the store that holds it before the first handshake. If that fails, the connection fails.
- X25519MLKEM768 is offered first without a setting.
- A certificate refused for its dates gives a log line with the system time, because the clock is the usual cause.

## Blocklists

- Sources are https links or absolute paths, in AdGuard or hosts syntax. Rules that only make sense in a browser are ignored and counted.
- A download is written to disk through one 16 KB buffer, at most 64 MB. Local files are copied into `data_dir` when they change.
- An index is built on disk in small steps between queries: sorted runs of hashes, then a merge.
- In memory a rule is 48 bits of a 64-bit hash, in 256 parts by the first byte, about 5.5 bytes a rule. At a million rules the chance that an unlisted name is blocked is about 4 in a billion.
- A refresh replaces one part at a time, so there are never two lists in memory. A name that both lists have as a plain rule stays blocked throughout; one that only a `*` pattern covers in one of them can pass for a moment.
- Limits: 1,000,000 rules, 1,000 patterns with `*` (each costs time on every query), 32,768 exceptions.
- A failed download keeps the old list and is tried again after 1 minute, doubling to an hour.

## Cache

- At most `max_entries` answers, in up to 16 parts by key: one for every 64 entries, a single one under 128. When a part is full, 10 random entries are compared and the one that is dead or longest unused goes. Parts fill unevenly, so this can start at about 90% of `max_entries`.
- A hit in the last 10% of the TTL asks again in the background.
- `serve_stale` (off): an answer is served for an hour past its TTL while it is asked again, never a checked one.
- `prefetch` (off): names with that many recent hits are asked again shortly before they end. Hits are halved at each refresh, so unused names drop out. In simulations it saved 0.4 points of misses for 5% more upstream questions.

## Recursion and DNSSEC

- Limits for one question: 10 referrals, 8 aliases, 48 queries, 128 signature checks, 400 ms per server.
- A referral counts only when its zone is below the current one and contains the name. Glue counts only inside that zone.
- Trust starts at root key 38696. Algorithms 8, 13, 14, 15; digests SHA-256 and SHA-384. A zone is unsigned only with a signed proof from its parent. NSEC3 over 100 iterations counts as unsigned.
- 64 zones are remembered, replaced in turn. Replacing the one that ends first made two zones of one answer push each other out.
- Wrong signatures give SERVFAIL. A client that sets CD gets the answer unchecked.

## Config changes

- The dashboard edits the text of the file, so comments stay. Each change carries the hash of the file it was made from, and a different file on disk refuses it.
- Rules, lists, limits and looks are live at once. Changes of sockets or upstreams first open the new ones beside the old, test the upstreams, switch, and go back after 60 s unless the page confirms. Until then the new text is only in `<config>.new`.
- `password` is required when the dashboard is not on loopback.

## Dashboard

- The page is WebAssembly with a fixed loader in JavaScript, because a module cannot touch the page itself. All page files are in the binary, 400 KB compressed at most.
- hemux sends counters and the browser draws them. Nothing is computed for the page while no page is open.
- Statistics live in memory only and have a fixed size: 10 s slots fold into minutes, quarter hours and 2 hours; top names, 32 clients, histograms per upstream (95 KB each).
- One token for all sessions, in the `Authorization` header. It ends with a restart or a new password, not with "Log out". Five wrong passwords, each within a minute of the last, block an address for a minute. 64 addresses are counted; while that many have failed, others cannot log in.
- Known limit: four very slow connections can keep the page busy. DNS is not affected.

## Memory

Measured on arm64 with 242,394 rules, four HTTP/2 upstreams and the dashboard off:

- 5.5 MB resident with the list loaded, 1.8 MB of it private (`RssAnon`); the rest is the binary's own pages, which the system can drop. After heavy load 6.5 MB and 2.9 MB.
- The list is the largest part, about 1.3 MB.
- An extra DNS thread costs about 58 KB, so eight add 0.4 MB.
- Buffers have fixed limits: open questions, waiting clients, statistics and the log do not grow with the load.

## Build

- Static musl binaries for arm64 (ARMv8.0, so that Cortex-A53 and A72 run it) and x86-64 (`x86-64-v2`, because small routers lack AVX2), cross-compiled in Docker. Newer instructions, AES and SHA among them, are used only after a check at run time.
- `--opt 2`: 8% less CPU per query than `--opt s` for 250 KB. Link-time optimisation made the binary larger. AWS-LC's small mode would save 624 KB and make P-256 checks four times slower, so it is off.
- Unwind tables are dropped at link time (200 KB); nothing unwinds.
- Blood wants Clang 18 or newer for arm64 (Apple's 17 on a Mac); the builder image has Debian's 19.
- The Docker image is the static binary on Red Hat's distroless `hi/static`, which brings the CA bundle and a user without rights. It is made from the binaries of a release when that release is published, so both are the same bytes.
- macOS and Windows builds are made on such a machine (`HEMUX_NATIVE=1`), from the same pinned sources of Blood, AWS-LC and ngtcp2. They are not static: see Platforms.

## Platforms

A workflow on GitHub's machines builds each target, runs the unit tests where Blood has a compiler for the machine, and runs the binary: an override, the dashboard, a name through `https://` and `h3://` upstreams with the system's CA certificates, and a server whose certificate is for another name, which must get no answer. Speed and memory are measured on Linux only.

| | Linux arm64, x86-64 | macOS arm64, x86-64 | Windows x86-64 |
|---|---|---|---|
| Binary | static, any kernel Blood supports | needs macOS 15, which is what Blood links for; only system libraries | needs `vcruntime140.dll` (Visual C++ runtime), which Blood links |
| Tested | unit and end-to-end tests in Docker | arm64: unit tests and the run above. x86-64: built on arm64, since Blood has no compiler for Intel Macs, and run under Rosetta, never on an Intel CPU | unit tests and the run above |
| DNS threads | up to 8 | 1 | 1 |
| Dashboard: CPU | from `/proc` | always 0 | always 0 |
| CA certificates | `SSL_CERT_FILE`, else the bundle `/etc/ssl/cert.pem` and the folder `/etc/ssl/certs`, read when needed | the same; macOS has that bundle file | `SSL_CERT_FILE`, read when needed; else the system's ROOT store, read whole for each TLS context, without the roots that Windows disallows or limits to other uses than servers. Never the library's own `\etc\ssl`, where any user may put files |

- **One DNS thread** outside Linux: macOS gives all datagrams of a shared UDP port to one socket, and Windows has no such sharing. `thread_limit` returns 1 there.
- **Certificates on Windows.** Windows downloads some roots only when one of its own programs first needs them, so a new system can lack one; `SSL_CERT_FILE` with a bundle file is the way out. A store without any certificate is an error line and no TLS; nothing is trusted without a root on any system.
- **Memory** on the dashboard comes from Blood's `std.perf` everywhere. CPU use has no reader outside Linux yet.
- **The `quic` package** of Blood builds its C file for Linux and macOS only. For Windows hemux compiles that file itself, with the four POSIX headers it wants in `src/net/win/`. hemux moves all datagrams in Blood, so that file's own socket calls are never reached.
- **Saving the config** replaces the file by a rename on every system; a unit test holds Windows to it. The file's mode is carried over where the system has modes.
- On Windows hemux is a console program: nothing installs it as a service.
