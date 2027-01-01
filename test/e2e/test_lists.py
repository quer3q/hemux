import os, socket, threading, time, unittest
import dns.rrset
import lab
from test_dashboard import Page, PASSWORD

IP = "127.0.2.3"


def ok(body, head=b""):
    return b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n%s" % (len(body), head, body)


def chunked(body):
    parts = b"".join(b"%x\r\n%s\r\n" % (len(body[i:i + 7]), body[i:i + 7]) for i in range(0, len(body), 7))
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + parts + b"0\r\n\r\n"


def moved(to, status=302):
    return b"HTTP/1.1 %d Moved\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n" % (status, to.encode())


class Site:
    """HTTPS on IP:port; pages maps a path to the whole reply, sent before the connection is closed."""

    def __init__(self, port, pair=lab.GOOD):
        self.pages, self.asked = {}, []
        self.ctx = lab.server_tls(pair)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((IP, port))
        self.sock.listen(16)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            raw, _ = self.sock.accept()
            threading.Thread(target=self._one, args=(raw,), daemon=True).start()

    def _one(self, raw):
        try:
            with self.ctx.wrap_socket(raw, server_side=True) as c, c.makefile("rb") as f:
                path = f.readline().split()[1].decode()
                while f.readline() not in (b"\r\n", b""):
                    pass
                self.asked.append(path)
                c.sendall(self.pages.get(path, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"))
        except (OSError, IndexError):
            pass


def resolve(q, tcp):
    r = lab.fixed_answer(q)
    if q.question[0].name.to_text() == "lists.test." and q.question[0].rdtype == 1:
        r.answer = [dns.rrset.from_text("lists.test.", 300, "IN", "A", IP)]
    return r


def setUpModule():
    global site, untrusted
    lab.Answers(port=5341, handler=resolve)
    lab.doh("127.0.2.2", "--http3", upstream="127.0.0.1:5341", pair=lab.cert("lists-dns", "IP:127.0.2.2"))
    site = Site(8443)
    untrusted = Site(8444, lab.cert("lists-alone", "DNS:lists.test", ca=False))


def toml(*sources):
    return ('[upstream]\naddress = "h3://127.0.2.2/dns-query"\n[lists]\nblocklists = [%s]\n'
            % ", ".join(f'"{s}"' for s in sources))


def url(path, port=8443):
    return f"https://lists.test:{port}{path}"


def blocked(name):
    return lab.texts(lab.ask(name)) == ["0.0.0.0"]


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)


def saved(h):
    """The downloaded copies: name to contents."""
    out = {}
    for name in os.listdir(h.data):
        if name.startswith("blocklist-"):
            with open(f"{h.data}/{name}", "rb") as f:
                out[name] = f.read()
    return out


class Lists(unittest.TestCase):
    def test_downloads_failures_and_restart(self):
        site.pages.update({
            "/good": ok(b"||good.example^\n"),
            "/moved": moved("next", 301),
            "/next": moved(url("/chunked"), 307),
            "/chunked": chunked(b"! list\n||chunk.example^\n0.0.0.0 last.chunk.example\n"),
            "/exceptions": ok(b"@@||fine.good.example^\n"),
        })
        bad = {
            "/missing": (None, "the server answered 404"),
            "/short": (b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n||short.example^\n", "cut short"),
            "/halfchunk": (chunked(b"||halfchunk.example^\n")[:-12], "cut short"),
            "/nolength": (b"HTTP/1.1 200 OK\r\n\r\n||nolength.example^\n", "does not say how long"),
            "/huge": (b"HTTP/1.1 200 OK\r\nContent-Length: 67108865\r\n\r\n", "larger than 64 MB"),
            "/gzip": (ok(b"||gzip.example^\n", b"Content-Encoding: gzip\r\n"), "sent it compressed"),
            "/page": (ok(b"<html>\n<body>Sorry</body>\n</html>\n"), "no usable rule"),
            "/plain": (moved("http://lists.test/good"), "not https"),
            "/loop": (moved("/loop"), "more than 5 redirects"),
        }
        site.pages.update({path: page for path, (page, _) in bad.items() if page})
        untrusted.pages["/list"] = ok(b"||untrusted.example^\n")
        sources = [url("/good"), url("/moved"), url("/exceptions"), *map(url, bad), url("/list", 8444)]
        with lab.Hemux(toml(*sources), name="lists") as h:
            for path, (_, why) in bad.items():
                h.wait_log(rf"cannot download \S+{path}: .*{why}", 20)
            h.wait_log(r"/list: certificate not trusted; trying again in \d+ s", 20)
            h.wait_log(r"lists loaded: 4 rules", 20)
            self.assertEqual(site.asked.count("/loop"), 6, "five redirects are followed")
            for name in ["good.example", "chunk.example", "last.chunk.example"]:
                self.assertTrue(blocked(name), name)
            for name in ["fine.good.example", "short.example", "halfchunk.example", "nolength.example", "gzip.example", "untrusted.example"]:
                self.assertFalse(blocked(name), name)
            self.assertEqual(len(saved(h)), 3)
            self.assertEqual([n for n in os.listdir(h.data) if n.endswith(".tmp")], [])

            # A list that goes bad keeps its good copy, and an index that is cut short is built again.
            copies = saved(h)
            h.kill()
            site.pages["/good"] = ok(b"nothing here\n")
            with open(f"{h.data}/index", "r+b") as f:
                f.truncate(os.path.getsize(f"{h.data}/index") - 1)
            h.start()
            h.wait_log(r"/good: it has no usable rule", 20)
            h.wait_log(r"lists loaded: 4 rules", 20)
            self.assertTrue(blocked("good.example"))
            self.assertEqual(saved(h), copies)
            self.assertEqual([n for n in os.listdir(h.data) if n.endswith(".tmp")], [])

            # A list taken out of the config loses its copy; files that are not hemux's stay.
            h.kill()
            for name in ["blocklist-1.txt.tmp", "blocklist-mine.txt"]:
                write(f"{h.data}/{name}", b"x")
            with open(h.path) as f:
                config = f.read()
            write(h.path, config.replace(f'"{url("/moved")}", ', "").encode())
            h.start()
            self.assertEqual(len(saved(h)), 3, saved(h).keys())
            self.assertIn("blocklist-mine.txt", saved(h))
            self.assertNotIn(b"chunk.example", b"".join(saved(h).values()))

    def test_new_data_dir_keeps_the_rules(self):
        site.pages["/kept"] = ok(b"||kept.example^\n")
        dash = f'[dashboard]\nenabled = true\nbind_addr = "127.0.0.1:8164"\npassword = "{PASSWORD}"\n'
        with lab.Hemux(dash + toml(url("/kept")), name="moved") as h:
            h.wait_log("lists loaded: 1 rules", 20)
            # Nothing can be downloaded into the new folder: the rules in memory go on.
            del site.pages["/kept"]
            os.makedirs(f"{h.dir}/data2")
            status, why = Page(8164).edit(f"set server.data_dir {h.dir}/data2")
            self.assertEqual(status, 200, why)
            h.wait_log(r"/kept: the server answered 404", 20)
            time.sleep(0.5)
            self.assertTrue(blocked("kept.example"))

    def test_local_file_changes_and_disappears(self):
        mine = f"{lab.TMP}/local.txt"
        write(mine, b"||first.example^\n")
        with lab.Hemux(toml(mine), name="local") as h:
            h.wait_log("lists loaded: 1 rules")
            self.assertTrue(blocked("first.example"))
            write(mine, b"||second.example^\n||third.example^\n")
            h.wait_log("lists loaded: 2 rules", 65)
            self.assertTrue(blocked("second.example"))
            self.assertFalse(blocked("first.example"))
            os.remove(mine)
            h.wait_log(r"local\.txt: cannot read it, the loaded rules stay", 65)
            self.assertTrue(blocked("second.example"))

    def test_refresh_in_place(self):
        def big(tag):
            return ok(b"||both.example^\n" + b"".join(b"||host%d.%s.example^\n" % (i, tag) for i in range(241_999)))

        site.pages["/big"] = big(b"old")
        with lab.Hemux(toml(url("/big")), name="big") as h:
            h.wait_log("lists loaded: 242000 rules", 60)
            h.kill()
            # The first try after the restart fails: it sets up TLS, the retry a minute later is measured.
            del site.pages["/big"]
            h.start()
            h.wait_log(r"/big: the server answered 404", 20)
            h.wait_log("lists loaded: 242000 rules", 60)
            site.pages["/big"] = big(b"new")
            lab.ask("cached.test")
            time.sleep(1)
            # Own memory only: the kernel drops and reloads pages of the program file as it likes.
            idle = h.rss_kb("RssAnon")
            peak, waits, stop = [idle], [0.0], threading.Event()

            def sample():
                while not stop.wait(0.02):
                    peak[0] = max(peak[0], h.rss_kb("RssAnon"))

            sampler = threading.Thread(target=sample)
            sampler.start()
            mark = len(h.log())
            end = time.time() + 120
            try:
                while "lists loaded" not in h.log()[mark:]:
                    self.assertLess(time.time(), end, h.log()[-2000:])
                    self.assertTrue(blocked("both.example"), "in the old and in the new list")
                    start = time.perf_counter()
                    self.assertEqual(lab.texts(lab.ask("cached.test")), ["192.0.2.7"])
                    waits[0] = max(waits[0], time.perf_counter() - start)
                    time.sleep(0.002)
            finally:
                stop.set()
                sampler.join()
            print(f"\nrefresh of 242000 rules: idle {idle} kB, peak {peak[0]} kB, longest cached query {waits[0] * 1000:.1f} ms")
            self.assertTrue(blocked("host7.new.example"))
            self.assertFalse(blocked("host7.old.example"))
            self.assertLessEqual(peak[0] - idle, 1024)
