import socket, time, unittest
import dns.flags, dns.message, dns.rcode, dns.rrset
import lab


class PlainDns(unittest.TestCase):
    def test_truncated_wrong_id_late(self):
        slow = []

        def handler(q, tcp):
            name = q.question[0].name.to_text()
            right = lab.fixed_answer(q)
            if name == "big.test." and not tcp:
                r = dns.message.make_response(q)
                r.flags |= dns.flags.TC
                return r
            if name == "forged.test.":
                wrong_id = lab.fixed_answer(q)
                wrong_id.id ^= 1
                other = dns.message.make_query("other.test", "A")
                other.id = q.id
                wrong_question = dns.message.make_response(other)
                for r in (wrong_id, wrong_question):
                    r.answer = [dns.rrset.from_text(r.question[0].name, 300, "IN", "A", "192.0.2.66")]
                return [wrong_id, wrong_question, right]
            if name == "late.test." and not slow:
                slow.append(1)
                time.sleep(1.2)
            return right

        server = lab.Answers("127.0.0.6", 5306, handler)
        toml = '[upstream]\naddress = ["udp://127.0.0.6:5306"]\ntimeout_ms = 600\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="udp"):
            self.assertEqual(lab.texts(lab.ask("a.test")), ["192.0.2.7"])
            self.assertEqual(lab.texts(lab.ask("big.test")), ["192.0.2.7"])
            self.assertIn(("big.test.", 1, True), server.seen, "the truncated answer is asked again over TCP")
            self.assertEqual(lab.texts(lab.ask("forged.test")), ["192.0.2.7"])
            self.assertEqual(lab.ask("late.test").rcode(), dns.rcode.SERVFAIL)
            time.sleep(1)
            self.assertEqual(lab.texts(lab.ask("late.test")), ["192.0.2.7"], "the late answer went to a closed socket")
            self.assertEqual(lab.texts(lab.ask("b.test")), ["192.0.2.7"])

    def test_100_names_at_once(self):
        def slow(q, tcp):
            time.sleep(0.3)
            return lab.fixed_answer(q)

        lab.Answers("127.0.0.8", 5308, slow)
        toml = '[upstream]\naddress = ["udp://127.0.0.8:5308"]\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="many"), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(4)
            for i in range(100):
                s.sendto(dns.message.make_query(f"n{i}.test", "A").to_wire(), ("127.0.0.1", lab.PORT))
            answers = [dns.message.from_wire(s.recv(4096)) for _ in range(100)]
            self.assertEqual(sum(lab.texts(a) == ["192.0.2.7"] for a in answers), 100)

    def test_hedge_ms(self):
        first = lab.Answers("127.0.0.9", 5309, lambda q, tcp: None)
        second = lab.Answers("127.0.0.10", 5310)
        toml = '[upstream]\naddress = ["udp://127.0.0.9:5309", "udp://127.0.0.10:5310"]\nhedge_ms = %d\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml % 50, name="hedge"):
            started = time.time()
            self.assertEqual(lab.texts(lab.ask("quick.test")), ["192.0.2.7"])
            self.assertLess(time.time() - started, 1)
        with lab.Hemux(toml % 0, name="hedge"):
            started = time.time()
            # A silent udp upstream has failed after 2 s; only then the second one is asked.
            self.assertEqual(lab.texts(lab.ask("patient.test")), ["192.0.2.7"])
            self.assertGreater(time.time() - started, 1.5)
            self.assertEqual(len(second.seen), 2)

    def test_many_askers_of_many_long_names_take_little_memory(self):
        lab.Answers("127.0.0.13", 5312, lambda q, tcp: None)
        toml = '[upstream]\naddress = ["udp://127.0.0.13:5312"]\ntimeout_ms = 1500\n[blocking]\nenabled = false\n'
        names = [".".join([f"{i:03d}" + "a" * 60] * 3) + "." + "b" * 55 + ".test" for i in range(256)]
        with lab.Hemux(toml, name="askers") as h, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            start = peak = h.rss_kb("RssAnon")
            for _ in range(32):
                for i, name in enumerate(names):
                    s.sendto(dns.message.make_query(name, "A").to_wire(), ("127.0.0.1", lab.PORT))
                    if i % 32 == 31:
                        time.sleep(0.002)
                peak = max(peak, h.rss_kb("RssAnon"))
            # 256 questions with 32 askers each would be 8 MB.
            self.assertLess(peak - start, 2500)
