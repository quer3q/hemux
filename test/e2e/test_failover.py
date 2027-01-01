import time, unittest
import lab


class Failover(unittest.TestCase):
    def test_address_is_tried_before_fallback_and_a_failed_mark_heals(self):
        quiet = {"b"}

        def handler(tag):
            def h(q, tcp):
                name = q.question[0].name.to_text()
                if tag == "a" and name == "mark.test.":
                    r = lab.fixed_answer(q)
                    r.answer = []
                    r.set_rcode(5)
                    return r
                if tag in quiet:
                    return None
                if tag == "a":
                    time.sleep(0.05)
                return lab.fixed_answer(q)
            return h

        a = lab.Answers("127.0.5.1", 5501, handler("a"))
        b = lab.Answers("127.0.5.2", 5502, handler("b"))
        c = lab.Answers("127.0.5.3", 5503, handler("c"))
        toml = ('[upstream]\naddress = ["udp://127.0.5.1:5501", "udp://127.0.5.2:5502"]\nfallback = ["udp://127.0.5.3:5503"]\n'
                'timeout_ms = 5500\nhedge_ms = 0\n[blocking]\nenabled = false\n')
        with lab.Hemux(toml, name="failover"):
            # The first refuses, the second is silent for 2 s and is marked failed, the fallback answers.
            self.assertEqual(lab.texts(lab.ask("mark.test")), ["192.0.2.7"])
            self.assertEqual(len(c.seen), 1)
            # The second answers again. 1 question in 20 also goes to it, though it is not before the
            # one that was asked, and its answer clears the mark.
            quiet.clear()
            asked = len(b.seen)
            for i in range(60):
                self.assertEqual(lab.texts(lab.ask(f"n{i}.test")), ["192.0.2.7"])
            self.assertGreaterEqual(len(b.seen) - asked, 1)
            quiet.add("a")
            self.assertEqual(lab.texts(lab.ask("order.test")), ["192.0.2.7"])
            self.assertIn(("order.test.", 1, False), b.seen, "the second of address comes before the fallback")
            started = time.time()
            self.assertEqual(lab.texts(lab.ask("next.test")), ["192.0.2.7"])
            self.assertLess(time.time() - started, 1, "the one that works is asked first")
            self.assertEqual(len(c.seen), 1, "the fallback was asked while an upstream of address worked")
