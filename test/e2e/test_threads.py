import os, socket, struct, threading, time, unittest
import dns.exception, dns.message
import lab
from test_dashboard import PASSWORD, Page, call, tables

WEB = 8174


def config(upstream):
    return (f'[upstream]\naddress = ["{upstream}"]\ntimeout_ms = 1000\n[blocking]\nenabled = false\n'
            f'[dashboard]\nenabled = true\nbind_addr = "127.0.0.1:{WEB}"\npassword = "{PASSWORD}"\n')


def events(page):
    status, data, _ = call("GET", "/data?tables=events", token=page.token, port=WEB)
    assert status == 200, status
    return tables(data)[8, 0][1]


def answered(name):
    try:
        return lab.texts(lab.ask(name, timeout=1.5)) == ["192.0.2.7"]
    except (dns.exception.Timeout, OSError):
        return False


class Threads(unittest.TestCase):
    def test_the_system_log_is_empty_in_normal_use(self):
        lab.Answers("127.0.0.1", 5511)
        up = lab.doh("127.0.0.14", "--http3", upstream="127.0.0.1:5511")
        h = lab.Hemux(config("h3://127.0.0.14/dns-query"), env={"HEMUX_VERBOSE": "0"}, name="quiet").start(wait=None)
        try:
            lab.wait_for(lambda: answered("first.test"))
            page = Page(WEB)
            self.assertEqual(page.edit("set upstream.hedge_ms 150")[0], 200)
            self.assertEqual(page.post("/action", "pause=1")[0], 200)
            self.assertEqual(page.post("/action", "resume")[0], 200)
            # The server goes away and is back at once, as when it closes an idle connection: no event.
            up.kill()
            up = lab.doh("127.0.0.14", "--http3", upstream="127.0.0.1:5511")
            n = [0]

            def again():
                n[0] += 1
                return answered(f"again{n[0]}.test")

            lab.wait_for(again)
            shown = events(page)
            self.assertIn(b"config changed", shown)
            self.assertIn(b"blocking paused", shown)
            self.assertNotIn(b"down", shown)
            self.assertNotIn(b" up", shown)
            # A real outage is one event, and its end another.
            up.kill()
            answered("lost.test")
            lab.wait_for(lambda: b"127.0.0.14 down: " in events(page), 12)
            lab.doh("127.0.0.14", "--http3", upstream="127.0.0.1:5511")
            lab.wait_for(again, 15)
            shown = events(page)
            self.assertEqual(shown.count(b"127.0.0.14 down: "), 1)
            self.assertEqual(shown.count(b"127.0.0.14 up"), 1)
            self.assertEqual(h.log(), "")
        finally:
            h.kill()

    def test_every_query_is_counted_while_settings_change(self):
        lab.Answers("127.0.6.1", 5512)
        lab.Answers("127.0.6.2", 5513)
        sent, got, stop = [0], [0], threading.Event()

        def load():
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                while not stop.is_set():
                    for i in range(20):
                        s.sendto(dns.message.make_query(f"n{(sent[0] + i) % 40}.test", "A").to_wire(), ("127.0.0.1", lab.PORT))
                    sent[0] += 20
                    for _ in range(20):
                        try:
                            s.recv(4096)
                            got[0] += 1
                        except OSError:
                            return

        with lab.Hemux(config("udp://127.0.6.1:5512"), name="load") as h:
            page = Page(WEB)
            t = threading.Thread(target=load)
            t.start()
            try:
                for i in range(5):
                    self.assertEqual(page.edit(f"set upstream.hedge_ms {100 + i}")[0], 200)
                    call("GET", "/data?tables=info,names.15m,count.15m&log=0", token=page.token, port=WEB)
                # New upstreams: tested beside the old one, then the page keeps them.
                status, form = page.edit("list upstream.address 2\nudp://127.0.6.2:5513\nudp://127.0.6.1:5512")
                self.assertEqual((status, form[:8]), (200, "confirm "))
                self.assertEqual(page.post("/confirm", "keep")[0], 200)
                self.assertEqual(page.edit("set upstream.hedge_ms 300")[0], 200)
                time.sleep(0.3)
            finally:
                stop.set()
                t.join()
            self.assertGreater(sent[0], 2000)
            self.assertEqual(got[0], sent[0], "a query went unanswered during a change")
            status, data, _ = call("GET", "/data?tables=info", token=page.token, port=WEB)
            self.assertEqual(struct.unpack_from("<Q", tables(data)[1, 0][1], 24)[0], sent[0], "queries in the statistics")
            self.assertIn("hedge_ms = 300", page.read())


def burst(name, n, tcp=False):
    """Sends n queries for name at once and returns how many answers came."""
    wires = [dns.message.make_query(name, "A", id=i + 1).to_wire() for i in range(n)]
    kind = socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM
    with socket.socket(socket.AF_INET, kind) as s:
        s.connect(("127.0.0.1", lab.PORT))
        if tcp:
            s.sendall(b"".join(len(w).to_bytes(2, "big") + w for w in wires))
        else:
            for w in wires:
                s.send(w)
        s.settimeout(0.4)
        got = b""
        try:
            while chunk := s.recv(65535):
                got += chunk if tcp else b"\0"
        except OSError:
            pass
    return len(got) // (len(wires[0]) + 16 + 2) if tcp else len(got)


def flood(seconds, out):
    """Asks cached names 8 at a time and waits for every answer, so that the socket of hemux never overflows."""
    wires = [dns.message.make_query(f"n{i}.test", "A").to_wire() for i in range(40)]
    sent = got = 0
    end = time.monotonic() + seconds
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("127.0.0.1", lab.PORT))
        s.settimeout(3)
        while time.monotonic() < end:
            for i in range(8):
                s.send(wires[(sent + i) % 40])
            sent += 8
            # Now and then a name nobody asked before: whichever thread reads it, the upstream is asked.
            if sent % 16000 == 0:
                s.send(dns.message.make_query(f"new{sent}-{os.getpid()}.test", "A").to_wire())
                s.recv(4096)
                sent, got = sent + 1, got + 1
            try:
                for _ in range(8):
                    s.recv(4096)
                    got += 1
            except OSError:
                break
    out.send((sent, got))


class Scale(unittest.TestCase):
    def test_rate_limit(self):
        lab.Answers("127.0.6.4", 5515)
        with lab.Hemux(config("udp://127.0.6.4:5515"), server="rate_limit = 20", name="limit") as h:
            self.assertTrue(answered("limit.test"))
            time.sleep(1.1)
            # A full bucket holds one second's worth; the rest gets no answer, on UDP and on TCP.
            self.assertIn(burst("limit.test", 100), (20, 21))
            h.wait_log(r"\d+ queries got no answer: more than the limit of 20 a second")
            time.sleep(1.1)
            self.assertIn(burst("limit.test", 100, tcp=True), (20, 21))
            page = Page(WEB)
            self.assertIn(b"queries got no answer", events(page))
            # At most one line a minute.
            self.assertEqual(h.log().count("queries got no answer"), 1)
            self.assertEqual(page.edit("set server.rate_limit 0")[0], 200)
            self.assertEqual(burst("limit.test", 100), 100)
            self.assertEqual(burst("limit.test", 100, tcp=True), 100)

    def test_threads_follow_the_load(self):
        import multiprocessing
        if len(os.sched_getaffinity(0)) < 4:
            self.skipTest("needs 4 CPUs")
        lab.Answers("127.0.6.5", 5516)
        with lab.Hemux(config("udp://127.0.6.5:5516"), name="scale") as h:
            def threads():
                return len(os.listdir(f"/proc/{h.p.pid}/task"))

            for i in range(40):
                self.assertTrue(answered(f"n{i}.test"))
            page = Page(WEB)
            base = threads()
            self.assertEqual(base, 2, "one DNS thread and the dashboard's")

            def refused():
                """Nobody else gets the DNS port, with one socket on it or with several: not a second hemux, not a plain socket."""
                second = lab.Hemux('[upstream]\naddress = ["udp://127.0.6.5:5516"]\n[dashboard]\nenabled = false\n', name="second")
                second.start(wait=None)
                self.assertEqual(second.p.wait(10), 1)
                self.assertRegex(second.log(), rf"cannot start on 127.0.0.1:{lab.PORT}: .*in use")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                    self.assertRaises(OSError, other.bind, ("127.0.0.1", lab.PORT))

            refused()
            ends, most = [], base
            full = overflows()
            for _ in range(8):
                here, there = multiprocessing.Pipe(False)
                multiprocessing.Process(target=flood, args=(6, there), daemon=True).start()
                ends.append(here)
            until = time.monotonic() + 6
            changed = False
            while time.monotonic() < until:
                most = max(most, threads())
                # New settings end the extra threads in the middle of their work; the load starts new ones.
                if not changed and most > base and until - time.monotonic() < 3:
                    self.assertEqual(page.edit("set upstream.hedge_ms 250")[0], 200)
                    changed = True
                time.sleep(0.05)
            self.assertTrue(changed)
            sent = got = 0
            for e in ends:
                self.assertTrue(e.poll(10))
                a, b = e.recv()
                sent, got = sent + a, got + b
            self.assertGreater(most, base, f"no thread started under {sent // 6} queries a second")
            self.assertGreater(sent, 50_000)
            self.assertEqual(got, sent, f"a query went unanswered while threads started; {overflows() - full} did not fit into a socket")

            def counted():
                data = call("GET", "/data?tables=info", token=page.token, port=WEB)[1]
                return struct.unpack_from("<Q", tables(data)[1, 0][1], 24)[0]

            # Every thread's queries are in the statistics, those that were dropped by a busy dashboard too.
            lab.wait_for(lambda: counted() + lost(events(page)) == sent + 40, 5)
            # The threads end when they were not needed for half a minute, and answers go on. Two steps at most:
            # the first keeps what the end of the load still asked for.
            lab.wait_for(lambda: threads() == base, 75, 0.5)
            # Their sockets stay and are read by the one thread: a client gets its answer whichever socket it falls on.
            for i in range(40):
                self.assertTrue(answered(f"n{i}.test"))
            refused()
            self.assertEqual(h.log().count("fail"), 0)


def lost(shown):
    """Records the event list says were not counted."""
    import re
    return sum(int(n) for n in re.findall(rb"(\d+) records were not counted", shown))


def overflows():
    """Datagrams the system dropped because a socket was full."""
    with open("/proc/net/snmp") as f:
        names, values = [line.split() for line in f if line.startswith("Udp:")]
    return int(values[names.index("RcvbufErrors")])
