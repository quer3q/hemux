import socket, struct, threading, time, unittest
import dns.exception, dns.message
import lab

DOH = b"application/dns-message"


def toml(*urls):
    return "[upstream]\naddress = [%s]\n[blocking]\nenabled = false\n" % ", ".join(f'"{u}"' for u in urls)


def ask_many(names):
    """Asks all names at the same time; the answers in the same order."""
    out = [None] * len(names)

    def one(i):
        out[i] = lab.texts(lab.ask(names[i]))

    threads = [threading.Thread(target=one, args=(i,)) for i in range(len(names))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


class TlsServer:
    """Accepts TLS connections on ip:443 and runs serve(connection, number) for each in a thread."""

    def __init__(self, ip, alpn):
        self.conns = 0
        self.ctx = lab.server_tls(alpn=alpn)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((ip, 443))
        self.sock.listen(16)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            raw, _ = self.sock.accept()
            threading.Thread(target=self._one, args=(raw,), daemon=True).start()

    def _one(self, raw):
        try:
            with self.ctx.wrap_socket(raw, server_side=True) as c:
                self.conns += 1
                self.serve(c, self.conns)
        except OSError:
            pass


class Http1(TlsServer):
    """DoH over HTTP/1.1 only. close: "said" closes after each answer with `Connection: close`, "quiet" without it."""

    def __init__(self, ip, close=None, delay=0, single=False):
        self.close, self.delay, self.single, self.busy, self.most, self.refused = close, delay, single, 0, 0, 0
        super().__init__(ip, ["http/1.1"])

    def _one(self, raw):
        if self.single and self.conns:
            self.refused += 1
            raw.close()
        else:
            super()._one(raw)

    def serve(self, c, _):
        f = c.makefile("rb")
        while f.readline():
            length = 0
            while (h := f.readline()) not in (b"\r\n", b""):
                if h.lower().startswith(b"content-length:"):
                    length = int(h.split(b":")[1])
            q = dns.message.from_wire(f.read(length))
            self.busy += 1
            self.most = max(self.most, self.busy)
            time.sleep(self.delay)
            self.busy -= 1
            body = lab.fixed_answer(q).to_wire()
            said = b"Connection: close\r\n" if self.close == "said" else b""
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n%s\r\n" % (DOH, len(body), said) + body)
            if self.close:
                return


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + struct.pack(">I", stream) + payload


class Http2(TlsServer):
    """A minimal DoH server over HTTP/2. script(connection number) says what a connection does with its
    first request: "answer"; "goaway": GOAWAY that covers this stream, its answer 0.2 s later, nothing for
    later streams; "refuse": GOAWAY that does not cover the stream, then close; "reset": answers it and
    refuses every later stream with RST_STREAM."""

    def __init__(self, ip, script=lambda n: "answer"):
        self.script, self.pings, self.refused = script, 0, 0
        super().__init__(ip, ["h2"])

    def serve(self, c, n):
        f = c.makefile("rb")
        if f.read(24) != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
            return
        c.sendall(frame(4, 0, 0))
        what, bodies, last = self.script(n), {}, None
        while len(head := f.read(9)) == 9:
            kind, flags, stream = head[3], head[4], int.from_bytes(head[5:], "big")
            payload = f.read(int.from_bytes(head[:3], "big"))
            if kind == 4 and not flags & 1:
                c.sendall(frame(4, 1, 0))
            elif kind == 6 and not flags & 1:
                self.pings += 1
                c.sendall(frame(6, 1, 0, payload))
            elif kind == 0:
                bodies[stream] = bodies.get(stream, b"") + payload
                if not flags & 1 or last is not None:
                    continue
                if what == "reset" and stream > 1:
                    self.refused += 1
                    c.sendall(frame(3, 0, stream, struct.pack(">I", 7)))
                    continue
                if what == "refuse":
                    c.sendall(frame(7, 0, 0, struct.pack(">II", max(stream - 2, 0), 0)))
                    return
                if what == "goaway":
                    last = stream
                    c.sendall(frame(7, 0, 0, struct.pack(">II", stream, 0)))
                    time.sleep(0.2)
                q = dns.message.from_wire(bodies.pop(stream))
                if q.question[0].name.to_text().startswith("slow"):
                    continue
                body = lab.fixed_answer(q).to_wire()
                # :status 200, content-type and content-length without Huffman coding
                fields = b"\x88\x0f\x10" + bytes([len(DOH)]) + DOH + b"\x0f\x0d" + bytes([len(str(len(body)))]) + str(len(body)).encode()
                c.sendall(frame(1, 4, stream, fields) + frame(0, 1, stream, body))


class Proxy:
    """TCP from ip:443 to `to`:443. Connections with a number below `silent` forward nothing any more."""

    def __init__(self, ip, to):
        self.to, self.conns, self.silent = to, 0, 0
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((ip, 443))
        self.sock.listen(16)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            a, _ = self.sock.accept()
            b = socket.create_connection((self.to, 443))
            for x, y in ((a, b), (b, a)):
                threading.Thread(target=self._pipe, args=(x, y, self.conns), daemon=True).start()
            self.conns += 1

    def _pipe(self, a, b, n):
        try:
            while data := a.recv(65536):
                if n >= self.silent:
                    b.sendall(data)
        except OSError:
            pass


class Certificates(unittest.TestCase):
    def test_refused_certificates(self):
        lab.Answers(port=5331)
        lab.doh("127.0.1.11", upstream="127.0.0.1:5331")
        lab.doh("127.0.1.12", upstream="127.0.0.1:5331", pair=lab.cert("https-old", "IP:127.0.1.12", start="20200101000000Z", end="20210101000000Z"))
        lab.doh("127.0.1.13", upstream="127.0.0.1:5331", pair=lab.cert("https-future", "IP:127.0.1.13", start="20390101000000Z"))
        lab.doh("127.0.1.14", upstream="127.0.0.1:5331", pair=lab.cert("https-alone", "IP:127.0.1.14", ca=False))
        clock = r"; system clock says \d{4}-\d\d-\d\d \d\d:\d\d UTC, is it right\?"
        cases = [
            ("https://127.0.1.12/dns-query", "certificate expired", True),
            ("https://127.0.1.13/dns-query", "certificate not valid yet", True),
            ("https://other.test/dns-query#127.0.1.11", "certificate is for another name", False),
            ("https://127.0.1.14/dns-query", "certificate not trusted", False),
        ]
        for i, (url, why, dates) in enumerate(cases):
            with self.subTest(why):
                h = lab.Hemux(toml(url), name=f"cert{i}").start(wait=None)
                h.wait_log(f"down: {why}")
                h.kill()
                self.assertNotRegex(h.log(), r" up\b")
                if dates:
                    h.wait_log(why + clock)
                else:
                    self.assertNotIn("system clock", h.log())
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.11"), name="named"):
            self.assertEqual(lab.texts(lab.ask("named.test")), ["192.0.2.7"])


class Https(unittest.TestCase):
    def test_answers_over_http2(self):
        def slow(q, tcp):
            time.sleep(0.3)
            return lab.fixed_answer(q)

        lab.Answers(port=5332, handler=slow)
        lab.doh("127.0.0.15", upstream="127.0.0.1:5332")
        with lab.Hemux(toml("https://127.0.0.15/dns-query"), name="h2") as h:
            start = time.time()
            self.assertEqual(ask_many([f"m{i}.test" for i in range(8)]), [["192.0.2.7"]] * 8)
            self.assertLess(time.time() - start, 0.9, "eight queries share one HTTP/2 connection")
            self.assertEqual(lab.ask("x.nx.test").rcode(), 3)
            self.assertNotIn("down", h.log())

    def test_http11_only_server(self):
        server = Http1("127.0.1.22", delay=0.2)
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.22"), name="h1") as h:
            self.assertEqual(ask_many([f"q{i}.test" for i in range(5)]), [["192.0.2.7"]] * 5)
            self.assertEqual(server.most, 2, "one request at a time on two connections")
            self.assertEqual(server.conns, 2)
            self.assertNotIn("down", h.log())

    def test_server_that_closes_after_each_answer(self):
        for i, close in enumerate(["said", "quiet"]):
            server = Http1(f"127.0.1.{23 + i}", close=close)
            with self.subTest(close), lab.Hemux(toml(f"https://dns.test/dns-query#127.0.1.{23 + i}"), name=f"close{i}") as h:
                for n in range(3):
                    self.assertEqual(lab.texts(lab.ask(f"s{n}.test")), ["192.0.2.7"])
                    time.sleep(0.05)
                self.assertEqual(ask_many([f"c{n}.test" for n in range(4)]), [["192.0.2.7"]] * 4)
                self.assertGreaterEqual(server.conns, 7)
                self.assertNotIn("down", h.log())

    def test_goaway_in_mid_query(self):
        server = Http2("127.0.1.25", script=lambda n: "goaway" if n == 1 else "answer")
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.25"), name="goaway") as h:
            self.assertEqual(ask_many([f"g{i}.test" for i in range(3)]), [["192.0.2.7"]] * 3)
            self.assertEqual(server.conns, 2)
            self.assertNotIn("down", h.log())
        refusing = Http2("127.0.1.26", script=lambda n: "refuse" if n == 1 else "answer")
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.26"), name="refuse") as h:
            self.assertEqual(lab.texts(lab.ask("r.test")), ["192.0.2.7"])
            self.assertEqual(refusing.conns, 2)
            self.assertNotIn("down", h.log())

    def test_server_that_refuses_every_stream(self):
        server = Http2("127.0.1.27", script=lambda n: "reset")
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.27"), name="reset"):
            self.assertEqual(lab.texts(lab.ask("first.test")), ["192.0.2.7"])
            start = time.time()
            self.assertEqual(lab.ask("refused.test").rcode(), 2)
            self.assertLess(time.time() - start, 2, "it fails at once, not at the deadline")
            self.assertEqual(server.refused, 2, "a refused request is sent once more, not again and again")

    def test_connection_that_goes_silent(self):
        def answered():
            try:
                return lab.texts(lab.ask(f"s{time.time()}.test")) == ["192.0.2.7"]
            except dns.exception.Timeout:
                return False

        for i, server in enumerate([Http2, Http1]):
            server(f"127.0.1.{28 + 2 * i}")
            proxy = Proxy(f"127.0.1.{29 + 2 * i}", f"127.0.1.{28 + 2 * i}")
            with self.subTest(server.__name__), lab.Hemux(toml(f"https://dns.test/dns-query#127.0.1.{29 + 2 * i}"), name=f"silent{i}") as h:
                self.assertTrue(answered())
                proxy.silent = proxy.conns
                # Each query is given up after 4 s, before the 5 s that show a dead connection.
                lab.wait_for(answered, 12)
                h.wait_log("down: no answer from the server")

    def test_slow_names_do_not_end_a_good_connection(self):
        server = Http2("127.0.1.40")
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.40"), name="slow") as h:
            # Two names that never get an answer, 2 s apart: together no bytes for more than 5 s.
            asks = [threading.Timer(2 * i, lab.ask, (f"slow{i}.test",)) for i in range(2)]
            for t in asks: t.start()
            for t in asks: t.join()
            self.assertEqual(lab.texts(lab.ask("quick.test")), ["192.0.2.7"])
            self.assertEqual(server.conns, 1)
            self.assertNotIn("down", h.log())

    def test_server_that_takes_one_connection(self):
        server = Http1("127.0.1.41", delay=0.1, single=True)
        with lab.Hemux(toml("https://dns.test/dns-query#127.0.1.41"), name="single") as h:
            self.assertEqual(ask_many([f"o{i}.test" for i in range(6)]), [["192.0.2.7"]] * 6)
            self.assertGreater(server.refused, 0)
            self.assertNotIn("down", h.log())
