import http.client, os, socket, stat, struct, subprocess, time, unittest
import dns.exception, dns.message, dns.rcode
import lab

WEB = 8154
PASSWORD = "secret-password"


def call(method, path, body=None, token=None, port=WEB, src="127.0.0.1"):
    """One request to the dashboard: (status, body, headers)."""
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15, source_address=(src, 0))
    try:
        c.request(method, path, body, {"Authorization": token} if token else {})
        r = c.getresponse()
        return r.status, r.read(), dict(r.getheaders())
    finally:
        c.close()


def tables(data):
    """The tables of a /data answer: (id, span) -> (record size, bytes)."""
    out, at = {}, 12
    while at < len(data):
        size, length = struct.unpack_from("<HI", data, at + 2)
        out[data[at], data[at + 1]] = (size, data[at + 8:at + 8 + length])
        at += 8 + length
    return out


def config(up, extra=""):
    return (f'[upstream]\naddress = ["udp://127.0.0.1:{up}"]\ntimeout_ms = 1000\n'
            f'[dashboard]\nenabled = true\nbind_addr = "127.0.0.1:{WEB}"\npassword = "{PASSWORD}"\n{extra}'
            '# ---- lists ----\n[lists]\nblock = [\n  "old.test", # mine\n]\n')


class Page:
    """A logged in page: it keeps the token and the hash of the config it saw last."""

    def __init__(self, port=WEB):
        self.port = port
        status, token, _ = call("POST", "/login", PASSWORD, port=port)
        assert status == 200, (status, token)
        self.token = token.decode()
        self.read()

    def read(self):
        status, body, _ = call("GET", "/config", token=self.token, port=self.port)
        assert status == 200, (status, body)
        return self.take(body)

    def take(self, body):
        self.form = body.decode()
        self.hash = [l for l in self.form.split("\n") if l.startswith("hash ")][0]
        return self.form

    def post(self, path, body):
        status, answer, _ = call("POST", path, body, self.token, self.port)
        return status, answer.decode()

    def edit(self, lines, path="/edit"):
        status, answer = self.post(path, f"{self.hash}\n{lines}")
        if status == 200:
            self.take(answer.encode())
        return status, answer


def blocked(name, port=lab.PORT):
    return lab.texts(lab.ask(name, port=port)) == ["0.0.0.0"]


def answers(port):
    try:
        return lab.texts(lab.ask("up.test", port=port, timeout=0.5)) == ["192.0.2.7"]
    except (dns.exception.Timeout, OSError):
        return False


def refuses(q, tcp):
    r = dns.message.make_response(q)
    r.set_rcode(dns.rcode.REFUSED)
    return r


class Dashboard(unittest.TestCase):
    def test_login_edits_and_actions(self):
        up = lab.Answers(port=5371)
        with lab.Hemux(config(5371), name="dash") as h:
            os.chmod(h.path, 0o640)
            before = open(h.path).read()
            status, body, head = call("GET", "/")
            self.assertEqual((status, head["Content-Encoding"], body[:2]), (200, "gzip", b"\x1f\x8b"))
            self.assertIn("wasm-unsafe-eval", head["Content-Security-Policy"])
            self.assertEqual(call("GET", "/app.wasm")[0], 200)
            for token in (None, "0" * 32):
                for method, path in (("GET", "/data?tables=info"), ("GET", "/config"), ("POST", "/edit"), ("POST", "/action")):
                    self.assertEqual(call(method, path, "resume" if method == "POST" else None, token)[0], 401, path)
            # Five wrong tries lock that address out, with the right password too; another address is not held up.
            for _ in range(5):
                self.assertEqual(call("POST", "/login", "wrong", src="127.0.3.1")[0], 401)
            self.assertEqual(call("POST", "/login", PASSWORD, src="127.0.3.1")[0], 429)
            page = Page()
            for line in ("set dashboard.bind_addr", "set dashboard.enabled true", "item lists.block old.test", f"path {h.path}", "\ntoml\n[server]"):
                self.assertIn(line, page.form)

            # Refused edits leave the file as it is.
            self.assertEqual(call("POST", "/edit", "hash 1\nset dashboard.theme light", page.token)[0], 409)
            status, why = page.edit("this is [not toml\n", "/config")
            self.assertEqual(status, 400)
            self.assertIn("line 1", why)
            self.assertEqual(page.edit("set cache.min_ttl many")[0], 400)
            self.assertEqual(open(h.path).read(), before)

            # A new rule works at once; comments and the file mode stay.
            self.assertFalse(blocked("new.test"))
            self.assertEqual(page.edit("list lists.block 2\nold.test\nnew.test\nset dashboard.theme light\noverride nas.home 192.168.99.10")[0], 200)
            self.assertTrue(blocked("a.new.test"))
            self.assertEqual(lab.texts(lab.ask("nas.home")), ["192.168.99.10"])
            text = open(h.path).read()
            for kept in ("# ---- lists ----", '"new.test",', 'theme = "light"', '[overrides]\n"nas.home" = "192.168.99.10"'):
                self.assertIn(kept, text)
            self.assertEqual(stat.S_IMODE(os.stat(h.path).st_mode), 0o640)
            self.assertNotIn("confirm", page.form.split("\ntoml\n")[0])
            self.assertEqual(page.edit("unoverride nas.home\nlist lists.block 1\nnew.test")[0], 200)
            self.assertNotIn("nas.home", open(h.path).read())

            # Pause and resume.
            self.assertEqual(page.post("/action", "pause=5")[0], 200)
            self.assertFalse(blocked("b.new.test"))
            self.assertEqual(page.post("/action", "resume")[0], 200)
            self.assertTrue(blocked("b.new.test"))

            # The cache: one name, then all of it.
            for name in ("one.test", "two.test"):
                lab.ask(name)
            seen = len(up.seen)
            lab.ask("one.test")
            self.assertEqual(len(up.seen), seen)
            status, cache, _ = call("GET", "/cache?from=0", token=page.token)
            self.assertEqual((status, cache[:4]), (200, b"HXD1"))
            self.assertIn(b"one.test", cache)
            self.assertEqual(page.post("/action", "flush-cache=one.test")[0], 200)
            lab.ask("one.test")
            lab.ask("two.test")
            self.assertEqual(len(up.seen), seen + 1)
            self.assertEqual(page.post("/action", "flush-cache")[0], 200)
            lab.ask("two.test")
            self.assertEqual(len(up.seen), seen + 2)

            asked = "info,ups,heat,total,count.15m,count.1d,count.1w,bands.1h,rt.1h,sum.1d,sum.all,names.15m,names.all,map.1w,events,lists"
            status, data, _ = call("GET", f"/data?tables={asked},day,count.1m&log=0", token=page.token)
            self.assertEqual((status, data[:4]), (200, b"HXD1"))
            for shown in (b"two.test", b"udp://127.0.0.1:5371", b"blocking paused"):
                self.assertIn(shown, data)
            self.assertLessEqual(len(data), 65536)
            # Every table asked for is there, a removed one and a removed span are not; the spans agree.
            got = tables(data)
            spans = {"": 0, "15m": 1, "1h": 2, "1d": 3, "1w": 4, "all": 5}
            ids = {"info": 1, "ups": 2, "heat": 4, "total": 21, "count": 15, "bands": 16, "rt": 17, "sum": 18, "names": 19, "map": 19, "events": 8, "lists": 10}
            wanted = {(ids[n], 5 if n == "total" else spans[s]) for n, _, s in (t.partition(".") for t in asked.split(","))} | {(9, 0)}
            self.assertEqual(set(got), wanted)
            total = struct.unpack("<8Q", got[21, 5][1])
            self.assertGreater(total[0], 10)
            for span, slots in ((3, 96), (4, 84)):
                size, count = got[15, span]
                self.assertEqual((size, len(count)), (32, slots * 32))
                sums = [sum(struct.unpack_from("<I", count, at + 4 * k)[0] for at in range(0, len(count), 32)) for k in range(7)]
                self.assertEqual(sums, list(total[:7]))
            # The one upstream: what it answered, and how fast, in both spans and in at least one slot.
            for span in (3, 5):
                answers, nx, bad, failed, sent, p50, p99, _ = struct.unpack("<8I", got[18, span][1])
                self.assertEqual(answers, total[0] - sum(total[1:5]))
                self.assertTrue(0 < answers <= sent and 0 < p50 <= p99 < 1_000_000, (answers, sent, p50, p99))
            self.assertGreaterEqual(len(got[17, 2][1]), 16)
            sites = {r[20:20 + r[2]]: struct.unpack_from("<4I", r, 4) for r in (got[19, 5][1][i:i + 76] for i in range(0, len(got[19, 5][1]), 76)) if r[0] == 0}
            self.assertEqual(sites[b"two.test"][3], 0)
            self.assertGreaterEqual(sites[b"two.test"][0], 2)
            for action in ("clear-stats", "refresh-lists"):
                self.assertEqual(page.post("/action", action)[0], 200)
            self.assertEqual(page.post("/action", "format-disk")[0], 400)
            # Too large, and bytes that are no request.
            self.assertEqual(call("POST", "/config", "x" * 80000, page.token)[0], 413)
            with socket.create_connection(("127.0.0.1", WEB)) as s:
                s.sendall(b"\x00\x01garbage\r\n\r\n")
                self.assertIn(b" 400 ", s.recv(200))
            self.assertTrue(blocked("still.new.test"))
            for secret in (PASSWORD, page.token):
                self.assertNotIn(secret, h.log())
            # Many addresses do not get more tries: with 64 of them counted, a new one is refused before its password is looked at.
            for i in range(64):
                call("POST", "/login", "wrong", src=f"127.0.5.{i + 1}")
            self.assertEqual(call("POST", "/login", PASSWORD, src="127.0.5.99")[0], 429)

    def test_changes_that_wait_for_confirm(self):
        lab.Answers(port=5372)
        lab.Answers(port=5373)
        new, taken = 15354, 5372
        with lab.Hemux(config(5372), name="dashc") as h:
            before = open(h.path).read()
            page = Page()
            moved = f"set server.bind_addr 127.0.0.1:{new}"

            # Refused: an address in use and an upstream that does not answer. Nothing changes.
            status, why = page.edit(f"set server.bind_addr 127.0.0.1:{taken}")
            self.assertEqual(status, 400, why)
            self.assertIn("Cannot listen on", why)
            status, why = page.edit("list upstream.address 2\nudp://127.0.0.1:5372\nudp://127.0.0.1:5399")
            self.assertEqual(status, 400, why)
            self.assertIn("test query", why)
            # So is one that answers, but only with an error.
            lab.Answers(port=5374, handler=refuses)
            status, why = page.edit("list upstream.address 2\nudp://127.0.0.1:5372\nudp://127.0.0.1:5374")
            self.assertEqual(status, 400, why)
            self.assertIn("with REFUSED", why)
            self.assertEqual(open(h.path).read(), before)
            self.assertFalse(os.path.exists(h.path + ".new"))
            self.assertTrue(answers(lab.PORT))

            # A long list: the page still gets the whole form.
            names = [f"blocked-name-{i}.example.com" for i in range(1500)]
            status, form = page.edit(f"list lists.block {len(names)}\n" + "\n".join(names))
            self.assertEqual(status, 200, form[:200])
            self.assertGreater(len(form), 65_536)
            self.assertEqual(page.edit("list lists.block 0")[0], 200)
            before = open(h.path).read()

            # A new address and a new upstream: in use at once, in the file only after /confirm.
            status, form = page.edit(moved + "\nlist upstream.address 2\nudp://127.0.0.1:5372\nudp://127.0.0.1:5373")
            self.assertEqual(status, 200, form)
            self.assertTrue(form.startswith("confirm 60 \n"), form[:40])
            self.assertTrue(answers(new))
            self.assertFalse(answers(lab.PORT))
            self.assertEqual(open(h.path).read(), before)
            self.assertEqual(page.edit("set dashboard.theme light")[0], 409)
            self.assertIn(f'bind_addr = "127.0.0.1:{new}"', page.read())
            status, form = page.post("/confirm", "undo")
            self.assertEqual(status, 200)
            self.assertNotIn(str(new), form)
            self.assertTrue(answers(lab.PORT))
            self.assertFalse(answers(new))

            page.read()
            self.assertEqual(page.edit(moved)[0], 200)
            # An edit by hand in that minute is not overwritten.
            with open(h.path, "a") as f: f.write("# by hand\n")
            self.assertEqual(page.post("/confirm", "keep")[0], 409)
            with open(h.path, "w") as f: f.write(before)
            status, form = page.post("/confirm", "keep")
            self.assertEqual(status, 200)
            self.assertFalse(form.startswith("confirm"))
            self.assertIn(str(new), open(h.path).read())
            self.assertFalse(os.path.exists(h.path + ".new"))
            self.assertTrue(answers(new))

            # Not confirmed: the old settings return after a minute. Here the dashboard moves too.
            kept = open(h.path).read()
            page.read()
            status, form = page.edit(f"set server.bind_addr 127.0.0.1:{lab.PORT}\nset dashboard.bind_addr 127.0.0.1:{WEB + 1}")
            self.assertEqual(status, 200, form)
            self.assertTrue(form.startswith(f"confirm 60 http://127.0.0.1:{WEB + 1}/\n"), form[:60])
            self.assertTrue(answers(lab.PORT))
            self.assertIn("confirm ", Page(WEB + 1).form)
            # While the old dashboard address is taken, going back fails: the change stays open and is tried again.
            started = time.time()
            with socket.socket() as squatter:
                squatter.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                squatter.bind(("127.0.0.1", WEB))
                squatter.listen()
                h.wait_log("Cannot go back to the old settings", 70)
                self.assertGreater(time.time() - started, 50)
                late = Page(WEB + 1)
                self.assertIn("confirm ", late.form)
                status, why = late.post("/confirm", "undo")
                self.assertEqual(status, 500, why)
                self.assertIn("tries again", why)
                self.assertTrue(answers(lab.PORT))
            lab.wait_for(lambda: answers(new), 15, 0.5)
            self.assertEqual(open(h.path).read(), kept)
            self.assertNotIn("confirm ", Page().form)

            # Killed in that minute: it starts with the old settings.
            page = Page()
            self.assertEqual(page.edit(f"set server.bind_addr 127.0.0.1:{lab.PORT}")[0], 200)
            self.assertTrue(answers(lab.PORT))
            h.kill()
            h.start()
            self.assertTrue(answers(new))
            self.assertFalse(os.path.exists(h.path + ".new"))

            # Off needs no /confirm: the port closes and stays closed.
            page = Page()
            status, form = page.edit("set dashboard.enabled false")
            self.assertEqual(status, 200, form)
            self.assertIn("set dashboard.enabled false", form)
            for _ in range(2):
                lab.wait_for(lambda: not lab._connects("127.0.0.1", WEB))
                self.assertTrue(answers(new))
                self.assertIn("enabled = false", open(h.path).read())
                h.kill()
                h.start()

    def test_config_file_that_cannot_be_replaced(self):
        # The config belongs to root in a sticky folder: hemux, as another user, can write beside it but not over it.
        lab.Answers(port=5375)
        folder = "/t/dashro"
        os.makedirs(folder)
        os.chmod(folder, 0o1777)
        path = f"{folder}/hemux.toml"
        before = f'[server]\nbind_addr = "127.0.0.1:{lab.PORT}"\ndata_dir = "{folder}"\n{config(5375)}'
        with open(path, "w") as f:
            f.write(before)
        p = subprocess.Popen([lab.HEMUX, path], stderr=subprocess.DEVNULL, user="nobody")
        try:
            lab.wait_for(lambda: lab._connects("127.0.0.1", WEB))
            page = Page()
            # A live change, and turning the dashboard off, which must not stop the listener first.
            for lines in ("set dashboard.theme light", "set dashboard.enabled false"):
                status, why = page.edit(lines)
                self.assertEqual(status, 500, why)
                self.assertIn("Cannot replace", why)
                time.sleep(0.3)
                self.assertIn("set dashboard.theme dark\n", Page().form)
                self.assertEqual(open(path).read(), before)
                self.assertFalse(os.path.exists(path + ".new"))
            self.assertIsNone(p.poll())
        finally:
            p.kill()
            p.wait()
