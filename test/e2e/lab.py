"""Helpers for the end to end tests. Everything runs on loopback inside one container."""
import atexit, os, re, shutil, socket, ssl, subprocess, tempfile, threading, time
import dns.exception, dns.flags, dns.message, dns.query, dns.rcode, dns.rrset

HEMUX, DOH_SERVER = "/w/hemux", "/usr/bin/doh-server"
TMP = tempfile.mkdtemp(dir="/t")
PORT = 15353
_children = []


def _stop_children():
    for p in _children:
        p.kill()


atexit.register(_stop_children)


def sh(*args, **kw):
    return subprocess.run(args, check=True, capture_output=True, **kw).stdout


def _make_ca():
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "30",
       "-keyout", f"{TMP}/ca.key", "-out", f"{TMP}/ca.pem", "-subj", "/CN=test ca")


def cert(tag, *san, start=None, end=None, ca=True):
    """Makes TMP/tag.pem and TMP/tag.key. start and end are YYYYMMDDHHMMSSZ; ca=False makes it self-signed."""
    key, pem = f"{TMP}/{tag}.key", f"{TMP}/{tag}.pem"
    dates = ["-not_before", start or "20250101000000Z", "-not_after", end or "20400101000000Z"]
    signer = ["-CA", f"{TMP}/ca.pem", "-CAkey", f"{TMP}/ca.key"] if ca else []
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", *dates, *signer,
       "-keyout", key, "-out", pem, "-subj", f"/CN={tag}", "-addext", "subjectAltName=" + ",".join(san),
       "-addext", "basicConstraints=critical,CA:FALSE")
    return pem, key


_make_ca()
os.environ["SSL_CERT_FILE"] = f"{TMP}/ca.pem"
GOOD = cert("good", *[f"IP:127.0.0.{i}" for i in range(2, 20)], "DNS:dns.test", "DNS:lists.test")


def server_tls(pair=GOOD, alpn=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(*pair)
    if alpn:
        c.set_alpn_protocols(alpn)
    return c


class Answers:
    """A plain DNS server on UDP and TCP. handler(query, tcp) returns a dns.message.Message, bytes, None or a list of them."""

    def __init__(self, ip="127.0.0.1", port=5301, handler=None):
        self.seen = []
        self.handler = handler or fixed_answer
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp = socket.socket()
        self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.udp.bind((ip, port))
        self.tcp.bind((ip, port))
        self.tcp.listen(64)
        threading.Thread(target=self._serve_udp, daemon=True).start()
        threading.Thread(target=self._serve_tcp, daemon=True).start()

    def _reply(self, wire, tcp):
        q = dns.message.from_wire(wire)
        self.seen.append((q.question[0].name.to_text().lower(), q.question[0].rdtype, tcp))
        r = self.handler(q, tcp)
        return [m.to_wire(max_size=65535) if isinstance(m, dns.message.Message) else m for m in (r if isinstance(r, list) else [r]) if m]

    def _serve_udp(self):
        while True:
            try:
                wire, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            threading.Thread(target=self._one_udp, args=(wire, peer), daemon=True).start()

    def _one_udp(self, wire, peer):
        for r in self._reply(wire, False):
            self.udp.sendto(r, peer)

    def _serve_tcp(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            threading.Thread(target=self._one_tcp, args=(c,), daemon=True).start()

    def _one_tcp(self, c):
        with c, c.makefile("rb") as f:
            while head := f.read(2):
                rs = self._reply(f.read(int.from_bytes(head, "big")), True)
                if not rs:
                    return
                for r in rs:
                    c.sendall(len(r).to_bytes(2, "big") + r)

    def close(self):
        self.udp.close()
        self.tcp.close()


def fixed_answer(q, tcp=False):
    """192.0.2.7 or 2001:db8::7 for every name, NXDOMAIN below nx.test, TTL 300."""
    r = dns.message.make_response(q)
    name, kind = q.question[0].name, q.question[0].rdtype
    if name.to_text().endswith("nx.test."):
        r.set_rcode(dns.rcode.NXDOMAIN)
        r.authority.append(dns.rrset.from_text("test.", 300, "IN", "SOA", "ns.test. root.test. 1 1 1 1 300"))
    elif kind in (1, 28):
        r.answer.append(dns.rrset.from_text(name, 300, "IN", kind, "192.0.2.7" if kind == 1 else "2001:db8::7"))
    return r


def spawn(*args, log=None):
    out = open(log, "ab") if log else subprocess.DEVNULL
    p = subprocess.Popen(args, stdout=out, stderr=out)
    _children.append(p)
    return p


def doh(ip, *extra, pair=GOOD, upstream="127.0.0.1:5301"):
    """A server on ip:443 for DoH (HTTP/1.1, 2 and, with --http3, 3); pass more ports as extra arguments."""
    p = spawn(DOH_SERVER, "-l", ip, "-p", "5300", "--https-port=443", f"--tls-crt={pair[0]}", f"--tls-key={pair[1]}",
              "-u", upstream, *extra)
    wait_for(lambda: _connects(ip, 443))
    return p


def _connects(ip, port):
    try:
        socket.create_connection((ip, port), 0.2).close()
        return True
    except OSError:
        return False


def wait_for(check, seconds=8, step=0.05):
    end = time.time() + seconds
    while time.time() < end:
        r = check()
        if r:
            return r
        time.sleep(step)
    raise AssertionError(f"not true within {seconds} s")


def ask(name, kind="A", tcp=False, port=PORT, timeout=6, **kw):
    """Asks hemux; the answer is a dns.message.Message."""
    q = dns.message.make_query(name, kind, **kw)
    return (dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", timeout, port)


def texts(answer):
    """The record data of the answer section as a list of strings."""
    return [d.to_text() for rr in answer.answer for d in rr]


class Hemux:
    """Runs hemux with TOML text; `with Hemux(toml) as h:`. [server] is written here."""

    def __init__(self, toml, server="", env=None, name="h"):
        self.dir = f"{TMP}/{name}"
        self.data = f"{self.dir}/data"
        os.makedirs(self.data, exist_ok=True)
        self.path, self.logfile, self.env = f"{self.dir}/hemux.toml", f"{self.dir}/log", env
        with open(self.path, "w") as f:
            # The tests send more than a home does: no query limit unless a test sets one.
            limit = "" if "rate_limit" in server else "rate_limit = 0\n"
            f.write(f'[server]\nbind_addr = "127.0.0.1:{PORT}"\ndata_dir = "{self.data}"\n{limit}{server}\n{toml}')
        open(self.logfile, "w").close()

    def start(self, wait=" up"):
        """Starts hemux and waits for `wait` in the log: an upstream that is up unless told otherwise.
        HEMUX_VERBOSE=1 makes hemux log every event; without it only errors are logged."""
        self.mark = len(self.log())
        self.p = subprocess.Popen([HEMUX, self.path], stderr=open(self.logfile, "ab"), env={**os.environ, "HEMUX_VERBOSE": "1", **(self.env or {})})
        _children.append(self.p)
        if wait:
            self.wait_log(wait)
        return self

    def log(self):
        with open(self.logfile, errors="replace") as f:
            return f.read()

    def wait_log(self, pattern, seconds=8):
        """Waits for a pattern in the log since the last start."""
        try:
            return wait_for(lambda: re.search(pattern, self.log()[self.mark:]), seconds)
        except AssertionError:
            raise AssertionError(f"no {pattern!r} in the log:\n{self.log()[-3000:]}") from None

    def rss_kb(self, field="VmRSS"):
        with open(f"/proc/{self.p.pid}/status") as f:
            return int(re.search(rf"{field}:\s+(\d+)", f.read())[1])

    def kill(self):
        self.p.kill()
        self.p.wait()

    def __enter__(self):
        return self.start()

    def __exit__(self, *_):
        dead = self.p.poll()
        self.kill()
        shutil.rmtree(self.data, ignore_errors=True)
        assert dead is None, f"hemux exited with {dead}:\n{self.log()[-3000:]}"
