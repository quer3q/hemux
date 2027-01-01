import socket, time, unittest
import dns.message, dns.rcode, dns.rrset
import lab


def frame(name):
    wire = dns.message.make_query(name, "A").to_wire()
    return len(wire).to_bytes(2, "big") + wire


def read_answer(f):
    """The next answer on a TCP connection: (name, message)."""
    head = f.read(2)
    assert len(head) == 2, "hemux closed the connection"
    m = dns.message.from_wire(f.read(int.from_bytes(head, "big")))
    return m.question[0].name.to_text(), m


class TcpClients(unittest.TestCase):
    def test_pipelined_and_unanswered(self):
        def handler(q, tcp):
            name = q.question[0].name.to_text()
            if name == "never.test.":
                return None
            if name == "slow.test.":
                time.sleep(1.2)
            return lab.fixed_answer(q)

        lab.Answers(port=5381, handler=handler)
        toml = '[upstream]\naddress = ["udp://127.0.0.1:5381"]\ntimeout_ms = 3000\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="tcp"):
            lab.ask("cached.test")
            with socket.create_connection(("127.0.0.1", lab.PORT)) as two, socket.create_connection(("127.0.0.1", lab.PORT)) as lost:
                two.settimeout(8)
                lost.settimeout(8)
                started = time.time()
                # The cached answer leaves at once; the connection stays for the slow one.
                two.sendall(frame("slow.test") + frame("cached.test"))
                lost.sendall(frame("never.test"))
                with two.makefile("rb") as f:
                    name, m = read_answer(f)
                    self.assertEqual((name, lab.texts(m)), ("cached.test.", ["192.0.2.7"]))
                    self.assertLess(time.time() - started, 1)
                    name, m = read_answer(f)
                    self.assertEqual((name, lab.texts(m)), ("slow.test.", ["192.0.2.7"]))
                    self.assertGreater(time.time() - started, 1)
                with lost.makefile("rb") as f:
                    name, m = read_answer(f)
                    self.assertEqual((name, m.rcode()), ("never.test.", dns.rcode.SERVFAIL))
            time.sleep(0.3)
            self.assertEqual(lab.texts(lab.ask("after.test")), ["192.0.2.7"])

    def test_a_client_that_never_reads_cannot_grow_memory(self):
        def big(q, tcp):
            r = dns.message.make_response(q)
            r.answer.append(dns.rrset.from_text(q.question[0].name, 300, "IN", "A", *[f"192.0.2.{i}" for i in range(20)]))
            return r

        lab.Answers(port=5382, handler=big)
        toml = '[upstream]\naddress = ["udp://127.0.0.1:5382"]\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="deaf") as h:
            lab.ask("big.test")
            start = peak = h.rss_kb("RssAnon")
            chunk = frame("big.test") * 1000
            live = []
            for _ in range(64):
                c = socket.socket()
                c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 2048)
                c.connect(("127.0.0.1", lab.PORT))
                c.setblocking(False)
                live.append(c)
            end = time.time() + 6
            # Each sends cached questions and reads nothing, until hemux closes it.
            while live and time.time() < end:
                for c in list(live):
                    try:
                        c.send(chunk)
                    except BlockingIOError:
                        pass
                    except OSError:
                        live.remove(c)
                        c.close()
                peak = max(peak, h.rss_kb("RssAnon"))
            for c in live:
                c.close()
            self.assertLess(peak - start, 3000, "kB of memory for 64 clients that do not read")
            self.assertEqual(len(lab.ask("big.test").answer[0]), 20)
