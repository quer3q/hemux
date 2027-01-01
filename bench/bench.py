"""Runs inside the bench container, started by run.sh. Writes /b/results.md."""
import asyncio, base64, hashlib, os, random, re, shutil, socket, statistics, subprocess, sys, threading, time
import dns.message, dns.query, dns.rcode, dns.rdatatype

PORT = 5353
UPSTREAMS = [f"127.0.10.{i}" for i in range(1, 5)]
URLS = [f"https://{ip}/dns-query" for ip in UPSTREAMS]
DELAY = 0.010  # seconds the origin waits before each answer
NAMES = ["hemux", "dnsproxy", "numa"]
ROUNDS, SECS = int(os.environ["ROUNDS"]), int(os.environ["SECS"])
assert SECS >= 3, "SECS below 3 leaves no time to sample CPU use"


def cpus(spec):
    out = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        out += range(int(a), int(b or a) + 1)
    return out


SCPUS, GCPUS = cpus(os.environ["SCPUS"]), cpus(os.environ["GCPUS"])
assert not set(SCPUS) & set(GCPUS), "server and generator CPUs overlap"
COUNTS = [n for n in (1, 4, 8) if n <= len(SCPUS)]
TICK = os.sysconf("SC_CLK_TCK")


def sh(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def origin():
    """The plain DNS server behind the 4 DoH upstreams: A/AAAA after DELAY, TTL 3600."""
    class P(asyncio.DatagramProtocol):
        def connection_made(self, t):
            self.t = t

        def datagram_received(self, wire, peer):
            end = 12
            while wire[end]:
                end += wire[end] + 1
            kind = int.from_bytes(wire[end + 1:end + 3], "big")
            data = {1: bytes([192, 0, 2, 7]), 28: bytes.fromhex("20010db8" + "0" * 23 + "7")}.get(kind)
            rr = b"\xc0\x0c" + kind.to_bytes(2, "big") + b"\0\1\0\0\x0e\x10" + len(data).to_bytes(2, "big") + data if data else b""
            reply = wire[:2] + b"\x81\x80\0\1" + bytes([0, bool(data)]) + b"\0\0\0\0" + wire[12:end + 5] + rr
            asyncio.get_running_loop().call_later(DELAY, self.t.sendto, reply, peer)

    async def main():
        await asyncio.get_running_loop().create_datagram_endpoint(P, local_addr=("127.0.0.1", 5301))
        await asyncio.Event().wait()

    asyncio.run(main())


def certs():
    """A local CA and a server certificate for the upstreams. numa trusts only the Mozilla roots built into it,
    so its copy gets one of them (ISRG Root X1) overwritten by this CA, made to exactly the same DER length."""
    pem = open("/etc/ssl/certs/ISRG_Root_X1.pem").read()
    root = base64.b64decode("".join(pem.split("-----")[2].split()))
    pad = 200
    for _ in range(20):
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-keyout", "/t/ca.key", "-out", "/t/ca.pem",
           "-subj", "/CN=bench ca", "-addext", "nsComment=" + "x" * pad)
        sh("openssl", "x509", "-in", "/t/ca.pem", "-outform", "DER", "-out", "/t/ca.der")
        der = open("/t/ca.der", "rb").read()
        if len(der) == len(root):
            break
        pad += len(root) - len(der)
    assert len(der) == len(root), "could not size the CA"
    numa = open("/in/numa", "rb").read()
    assert numa.count(root) >= 1, "ISRG Root X1 is not in the numa binary"
    with open("/t/numa", "wb") as f:
        f.write(numa.replace(root, der))
    for src in ("hemux", "dnsproxy"):
        shutil.copy(f"/in/{src}", f"/t/{src}")
    for f in ("numa", "hemux", "dnsproxy"):
        os.chmod(f"/t/{f}", 0o755)
    open("/t/bundle.pem", "w").write(open("/etc/ssl/certs/ca-certificates.crt").read() + open("/t/ca.pem").read())
    open("/t/ext", "w").write("subjectAltName=" + ",".join(f"IP:{ip}" for ip in UPSTREAMS) + "\nbasicConstraints=CA:FALSE\n")
    sh("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", "/t/up.key",
       "-out", "/t/up.csr", "-subj", "/CN=upstream")
    sh("openssl", "x509", "-req", "-in", "/t/up.csr", "-CA", "/t/ca.pem", "-CAkey", "/t/ca.key", "-CAcreateserial",
       "-days", "30", "-extfile", "/t/ext", "-out", "/t/up.pem")


def blocklist():
    """Returns the listed domains and writes them as a hosts file for dnsproxy, which has no adblock syntax."""
    rules = [l.strip() for l in open("/in/filter_48.txt") if l.strip() and not l.startswith(("!", "#"))]
    domains = [m[1] for r in rules if (m := re.fullmatch(r"\|\|([a-z0-9._-]+)\^", r, re.I))]
    assert len(domains) > 100_000 and len(domains) >= 0.999 * len(rules), f"unexpected list syntax: {len(domains)} of {len(rules)}"
    with open("/t/hosts.txt", "w") as f:
        # Both lines: with 0.0.0.0 alone dnsproxy sends the AAAA question upstream.
        f.writelines(f"0.0.0.0 {d}\n:: {d}\n" for d in domains)
    shutil.copy("/in/filter_48.txt", "/t/filter_48.txt")
    return domains, len(rules)


def config(name, port):
    d = f"/t/{name}-{port}"
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    urls = ", ".join(f'"{u}"' for u in URLS)
    if name == "hemux":
        open(f"{d}/c.toml", "w").write(f'''[server]
bind_addr = "127.0.0.1:{port}"
data_dir = "{d}"
filter_aaaa = false
rate_limit = 0
[upstream]
address = [{urls}]
timeout_ms = 4000
hedge_ms = 200
[cache]
max_entries = 10000
[blocking]
enabled = true
[dashboard]
enabled = false
[lists]
blocklists = ["/t/filter_48.txt"]
''')
        return ["/t/hemux", f"{d}/c.toml"]
    if name == "numa":
        open(f"{d}/c.toml", "w").write(f'''[server]
bind_addr = "127.0.0.1:{port}"
api_port = {port + 100}
data_dir = "{d}"
filter_aaaa = false
[upstream]
mode = "forward"
address = [{urls}]
timeout_ms = 4000
hedge_ms = 200
[cache]
max_entries = 10000
min_ttl = 0
[blocking]
enabled = true
lists = ["/t/filter_48.txt"]
[proxy]
enabled = false
[dot]
enabled = false
[mobile]
enabled = false
[lan]
enabled = false
''')
        return ["/t/numa", "-c", f"{d}/c.toml"]
    # dnsproxy's cache is sized in bytes: 4 MiB holds well over the 10,000 entries of the other two.
    return ["/t/dnsproxy", "-l", "127.0.0.1", "-p", str(port), *[a for u in URLS for a in ("-u", u)],
            "--cache", "--cache-size=4194304", "--ratelimit=0", "--hosts-files=/t/hosts.txt"]


class Server:
    def __init__(self, name, probes, ncpu=None, port=PORT):
        self.name, self.port, self.logfile = name, port, f"/t/{name}-{port}.log"
        self.cpus = SCPUS[:ncpu or len(SCPUS)]
        env = {**os.environ, "SSL_CERT_FILE": "/t/bundle.pem", "RUST_LOG": "warn"}
        cmd = ["taskset", "-c", ",".join(map(str, self.cpus)), *config(name, port)]
        start = time.monotonic()
        self.p = subprocess.Popen(cmd, stdout=open(self.logfile, "w"), stderr=subprocess.STDOUT, env=env)
        left = list(probes)
        while left:
            if self.p.poll() is not None or time.monotonic() - start > 60:
                self.stop()
                sys.exit(f"{name} did not load the list:\n{open(self.logfile).read()[-3000:]}")
            a = self.ask(left[-1], timeout=0.2)
            if a is not None and blocked(a):
                left.pop()
            else:
                time.sleep(0.02)
        self.ready = time.monotonic() - start

    def ask(self, name, kind="A", timeout=3):
        try:
            return dns.query.udp(dns.message.make_query(name, kind), "127.0.0.1", timeout, self.port)
        except (dns.exception.Timeout, OSError):
            return None

    def mem(self):
        s = open(f"/proc/{self.p.pid}/status").read()
        return {k: int(re.search(rf"{k}:\s+(\d+)", s)[1]) for k in ("VmRSS", "RssAnon", "VmHWM")}

    def cpu(self):
        return cpu_of(self.p.pid)

    def stop(self):
        if self.p.poll() is None:
            self.p.kill()
        elif self.p.returncode != -9:
            print(f"warning: {self.name} exited by itself: {self.p.returncode}", flush=True)
        self.p.wait()


def blocked(a):
    """NXDOMAIN, NODATA without the origin, or the null address."""
    data = [d.to_text() for rr in a.answer for d in rr]
    return a.rcode() == dns.rcode.NXDOMAIN or (a.rcode() == 0 and all(d in ("0.0.0.0", "::") for d in data))


def percentiles(samples):
    s = sorted(samples)
    return [s[min(len(s) - 1, int(len(s) * p))] for p in (0.50, 0.95, 0.99)]


assert percentiles(range(1, 101)) == [51, 96, 100]


def cpu_of(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / TICK


def dnsperf(srv, names, *args, verbose=False, window=0):
    """One load run. Returns q/s, completed, lost, latencies in µs, server and generator CPU seconds,
    and the most memory the server had while the load ran."""
    with open("/t/q.txt", "w") as f:
        f.writelines(f"{n} A\n" for n in names)
    cmd = ["taskset", "-c", ",".join(map(str, GCPUS)), "dnsperf", "-s", "127.0.0.1", "-p", str(srv.port), "-d", "/t/q.txt",
           "-t", "3", *args, *(["-v"] if verbose else [])]
    cpu0 = srv.cpu()
    with open("/t/perf.out", "w") as out:
        p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
        killer = threading.Timer(120, p.kill)
        killer.start()
        ram = []

        def watch():
            while p.poll() is None:
                ram.append(srv.mem()["VmRSS"] / 1024)
                time.sleep(0.2)

        watcher = threading.Thread(target=watch)
        watcher.start()
        # CPUs busy, taken inside the run: its start and the wait for lost queries at its end would distort it.
        srv_cores = gen_cores = 0
        if window:
            time.sleep(1)
            a, b, t = srv.cpu(), cpu_of(p.pid), time.monotonic()
            time.sleep(window)
            dt = time.monotonic() - t
            srv_cores, gen_cores = (srv.cpu() - a) / dt, (cpu_of(p.pid) - b) / dt
        status = p.wait()
        killer.cancel()
        watcher.join()
    cpu = srv.cpu() - cpu0
    text = open("/t/perf.out").read()
    assert status == 0, text[-2000:]
    num = lambda label: float(re.search(rf"{label}:\s+([\d.]+)", text)[1])
    lat = [float(x) * 1e6 for x in re.findall(r"^> \S+ \S+ \S+ ([\d.]+)$", text, re.M)] if verbose else []
    done = int(num("Queries completed"))
    assert done, f"{srv.name} answered nothing:\n{text[-2000:]}"
    return {"qps": num("Queries per second"), "done": done, "lost": int(num("Queries lost")), "lat": lat,
            "cpu": cpu, "srv_cores": srv_cores, "gen_cores": gen_cores, "ram": max(ram)}


def upstreams(debug=False):
    env = {**os.environ, **({"GODEBUG": "http2debug=1"} if debug else {})}
    procs = [subprocess.Popen(["taskset", "-c", ",".join(map(str, GCPUS)), "/t/dnsproxy", "-l", ip, "-p", "5300",
                               "--https-port=443", "--tls-crt=/t/up.pem", "--tls-key=/t/up.key", "-u", "127.0.0.1:5301"],
                              stdout=open(f"/t/up-{ip}.log", "w"), stderr=subprocess.STDOUT, env=env) for ip in UPSTREAMS]
    for ip in UPSTREAMS:
        for _ in range(100):
            try:
                socket.create_connection((ip, 443), 0.2).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            sys.exit(f"upstream {ip} did not start:\n{open(f'/t/up-{ip}.log').read()[-2000:]}")
    return procs


def stop(procs):
    for p in procs:
        p.kill()
        p.wait()


def correctness(domains, probes):
    """Same questions to all three: rcode and record types; listed names blocked; HTTP/2 to the upstreams."""
    rng = random.Random(1)
    listed = rng.sample(domains, 200)
    listed_set = set(domains)
    sub = [n for n in (f"zz-bench.{d}" for d in listed) if n not in listed_set][:20]
    asks = [(f"ok{i}.fine.test", k) for i in range(20) for k in ("A", "AAAA", "TXT")]
    asks += [(d, k) for d in listed for k in ("A", "AAAA")] + [(n, "A") for n in sub]
    got, h2, subs = {}, {}, {}
    for name in NAMES:
        ups = upstreams(debug=True)
        srv = Server(name, probes)
        answers = {}
        for q in asks:
            a = srv.ask(*q)
            answers[q] = a
        miss = [srv.ask(f"h2-{i}.fine.test") for i in range(100)]
        srv.stop()
        stop(ups)
        lost = sum(a is None for a in [*answers.values(), *miss])
        assert not lost, f"{name}: {lost} queries without an answer in the correctness check"
        not_blocked = [q for q, a in answers.items() if q[0] in listed_set and not blocked(a)]
        assert not not_blocked, f"{name} does not block {not_blocked[:5]}"
        subs[name] = sum(blocked(answers[(n, "A")]) for n in sub)
        got[name] = {q: (dns.rcode.to_text(a.rcode()), tuple(sorted({dns.rdatatype.to_text(r.rdtype) for r in a.answer})))
                     for q, a in answers.items()}
        logs = [open(f"/t/up-{ip}.log").read() for ip in UPSTREAMS]
        reqs = [len(re.findall(r"http2: server read frame HEADERS", t)) for t in logs]
        # The 60 allowed questions and 100 more names must all have gone upstream as HTTP/2.
        assert sum(reqs) >= 160, f"{name}: only {sum(reqs)} HTTP/2 requests reached the upstreams"
        h2[name] = reqs
    diff = {}
    for q in asks:
        if q[0] in sub:
            continue
        if len({got[n][q] for n in NAMES}) > 1:
            group = ("listed " if q[0] in listed_set else "allowed ") + q[1]
            diff.setdefault(group, [0, q, {n: got[n][q] for n in NAMES}])[0] += 1
    return {"h2": h2, "sub": subs, "nsub": len(sub), "diff": diff, "asked": len(asks) - len(sub)}


def one_round(name, rnd, domains, probes):
    rng = random.Random(rnd)
    cached = [f"c{i}.fine.test" for i in range(1000)]
    listed = rng.sample(domains, 1000)
    r = {}

    def prime(srv):
        dnsperf(srv, cached, "-n", "1", "-Q", "2000")
        dnsperf(srv, listed, "-n", "1", "-Q", "5000")

    def maximum(srv, n):
        for kind, names in (("cached", cached), ("blocked", listed)):
            m = dnsperf(srv, names, "-l", str(SECS), "-c", "200", "-T", str(len(GCPUS)), "-q", "400", window=SECS - 2)
            r[f"max {kind} {n}"] = m["qps"]
            r[f"cores {kind} {n}"] = m["srv_cores"]
            r[f"gen {kind} {n}"] = m["gen_cores"]
            r[f"lost max {kind} {n}"] = m["lost"]
            r[f"ram max {kind} {n}"] = m["ram"]
            r[f"us max {kind} {n}"] = m["cpu"] * 1e6 / m["done"]

    srv = Server(name, probes)
    try:
        r["ready"] = srv.ready
        time.sleep(2)
        r.update({f"{k} loaded": v for k, v in srv.mem().items()})
        prime(srv)
        for kind, names, rate in (("cached", cached, 1000), ("blocked", listed, 1000),
                                  ("uncached", [f"u{rnd}-{i}.fine.test" for i in range(SECS * 200)], 200)):
            m = dnsperf(srv, names, "-l", str(SECS), "-Q", str(rate), "-c", "20", *(["-n", "1"] if kind == "uncached" else []),
                        verbose=True)
            r[f"p {kind}"] = percentiles(m["lat"])
            r[f"lost {kind}"] = m["lost"]
            r[f"rate {kind}"] = m["qps"]
            r[f"ram {kind}"] = m["ram"]
            r[f"us {kind}"] = m["cpu"] * 1e6 / m["done"]
        if len(SCPUS) in COUNTS:
            maximum(srv, len(SCPUS))
        time.sleep(2)
        r.update({f"{k} after": v for k, v in srv.mem().items()})
    finally:
        srv.stop()
    for n in COUNTS:
        if n == len(SCPUS):
            continue
        srv = Server(name, probes, n)
        try:
            prime(srv)
            maximum(srv, n)
        finally:
            srv.stop()
    return r


def table(results, check, sizes, versions, nrules, ndomains):
    def cell(name, key, fmt, i=None):
        v = [r[key] if i is None else r[key][i] for r in results[name]]
        mid = fmt.format(statistics.median(v))
        return mid if len(v) == 1 else f"{mid} ({fmt.format(min(v))}–{fmt.format(max(v))})"

    def row(label, key, fmt="{:,.0f}", i=None):
        out.append(f"| {label} | " + " | ".join(cell(n, key, fmt, i) for n in NAMES) + " |")

    out = ["# hemux, dnsproxy and numa", "", f"Median of {ROUNDS} rounds (min–max), order rotated each round. {versions}",
           f"Server CPUs {os.environ['SCPUS']}, generator and upstreams on {os.environ['GCPUS']}, kernel {os.uname().release}, {os.uname().machine}.",
           f"List: HaGeZi Pro (filter_48.txt), {nrules:,} rules. Upstreams: 4 local DoH servers (dnsproxy), origin delay {DELAY * 1000:.0f} ms.", "",
           "| | " + " | ".join(NAMES) + " |", "|---|---:|---:|---:|",
           "| binary size, bytes | " + " | ".join(f"{sizes[n]:,}" for n in NAMES) + " |"]
    row("start until the list blocks, s", "ready", "{:.2f}")
    for when, label in (("loaded", "list loaded"), ("after", "after load")):
        row(f"RSS, {label}, KB", f"VmRSS {when}")
        row(f"anonymous, {label}, KB", f"RssAnon {when}")
        row(f"peak RSS, {label}, KB", f"VmHWM {when}")
    for kind, rate in (("cached", "1,000"), ("blocked", "1,000"), ("uncached", "200")):
        for i, p in enumerate(("p50", "p95", "p99")):
            row(f"{kind} {p} at {rate} q/s, µs", f"p {kind}", i=i)
        row(f"{kind} CPU per query at {rate} q/s, µs", f"us {kind}", "{:.1f}")
        row(f"{kind} RAM during the run, MB", f"ram {kind}", "{:.1f}")
        row(f"{kind} q/s reached", f"rate {kind}")
        row(f"{kind} lost", f"lost {kind}")
    limited = False
    for n in COUNTS:
        for kind in ("cached", "blocked"):
            label = f"max {kind} q/s, {n} server CPU"
            cells = []
            for name in NAMES:
                gen = statistics.median(r[f"gen {kind} {n}"] for r in results[name])
                used = statistics.median(r[f"cores {kind} {n}"] for r in results[name])
                # Server not busy, or generator near its CPUs: the number is a lower bound.
                mark = " †" if used < 0.9 * n or gen > 0.85 * len(GCPUS) else ""
                limited |= bool(mark)
                cells.append(cell(name, f"max {kind} {n}", "{:,.0f}") + mark)
            out.append(f"| {label} | " + " | ".join(cells) + " |")
            row(f"– RAM during the run, MB", f"ram max {kind} {n}", "{:.1f}")
            row(f"– server CPUs used", f"cores {kind} {n}", "{:.2f}")
            row(f"– generator CPUs used", f"gen {kind} {n}", "{:.2f}")
            row(f"– CPU per query, µs", f"us max {kind} {n}", "{:.2f}")
            row(f"– lost", f"lost max {kind} {n}")
    skipped = [n for n in (1, 4, 8) if n not in COUNTS]
    if skipped:
        out.append(f"\nNot measured: maximum throughput with {skipped} server CPUs (the server set has {len(SCPUS)}).")
    if limited:
        out.append(f"\n† lower bound: the server used under 90% of its CPUs or the generator over 85% of its {len(GCPUS)}: "
                   "the load generator or socket spread was the limit, not only the server.")
    out += ["", "## Correctness", "",
            f"{check['asked']} questions (allowed A/AAAA/TXT, listed A/AAAA) asked of all three; no answer lost; every listed name blocked by all three.", ""]
    for group, (count, q, answers) in check["diff"].items():
        out.append(f"- Differs, {group}: {count} questions, e.g. `{q[0]}`: " + "; ".join(f"{n} {a[0]} {','.join(a[1]) or 'no records'}" for n, a in answers.items()))
    if not check["diff"]:
        out.append("- Same rcode and record types everywhere.")
    out.append("- Unlisted subdomains of a listed name blocked: " + ", ".join(f"{n} {check['sub'][n]}/{check['nsub']}" for n in NAMES) + ".")
    out.append("- HTTP/2 requests seen by each of the 4 upstreams in the check (Go's http2debug): "
               + "; ".join(f"{n} {check['h2'][n]}" for n in NAMES) + ". All three have the same 4 upstreams configured.")
    out += ["", "## What each was given", "",
            f"- hemux: the list file as is; cache 10,000 entries; `rate_limit = 0`; dashboard off (no statistics, no log); hedge 200 ms.",
            f"- numa: the list file as is; cache 10,000 entries, min_ttl 0; proxy, DoT, mobile API, LAN off; `RUST_LOG=warn`; hedge 200 ms. "
            "Its HTTP API and in-memory 1,000-entry query log and statistics cannot be turned off.",
            f"- dnsproxy: no adblock syntax, so the {ndomains:,} `||domain^` rules as a hosts file (`0.0.0.0 domain` and `:: domain`; with the first alone AAAA goes upstream), which matches exact names only, "
            "not subdomains; cache 4 MiB (sized in bytes); `--ratelimit=0`; no query log; default load_balance.",
            "- TLS: hemux and dnsproxy read the system CA bundle plus the local CA (`SSL_CERT_FILE`). numa trusts only roots built into it: "
            "the copy run here has ISRG Root X1 overwritten by the local CA of the same length (no other change).",
            "- The upstreams are local, so uncached latency is forwarding cost plus the fixed delay, not internet latency."]
    return "\n".join(out) + "\n"


def main():
    threading.Thread(target=origin, daemon=True).start()
    certs()
    domains, nrules = blocklist()
    probes = [domains[0], domains[len(domains) // 2], domains[-1]]
    sizes = {n: os.path.getsize(f"/in/{f}") for n, f in zip(NAMES, ("hemux", "dnsproxy", "numa"))}
    versions = (f"hemux sha256 {hashlib.sha256(open('/in/hemux', 'rb').read()).hexdigest()[:12]}, "
                f"dnsproxy {sh('/t/dnsproxy', '--version').split()[-1]}, {subprocess.run(['/t/numa', '--version'], capture_output=True, text=True).stderr.strip()}, "
                f"{sh('dpkg-query', '-W', '-f=dnsperf ${Version}', 'dnsperf')}.")
    print(versions, flush=True)
    check = correctness(domains, probes)
    print("correctness ok", check["h2"], flush=True)
    ups = upstreams()
    results = {n: [] for n in NAMES}
    for rnd in range(ROUNDS):
        for name in NAMES[rnd % 3:] + NAMES[:rnd % 3]:
            t = time.monotonic()
            results[name].append(one_round(name, rnd, domains, probes))
            print(f"round {rnd + 1} {name} done in {time.monotonic() - t:.0f} s", flush=True)
            print(results[name][-1], flush=True)  # the raw numbers, in case a later run fails
    stop(ups)
    text = table(results, check, sizes, versions, nrules, len(domains))
    open("/b/results.md", "w").write(text)
    print(text)


main()
