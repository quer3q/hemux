import unittest
import lab


class Doq(unittest.TestCase):
    def test_answers_and_reconnects(self):
        lab.Answers(port=5451)
        # The certificate is for the name only, not for this address.
        server = lab.doh("127.0.4.1", "--quic-port=853", upstream="127.0.0.1:5451")
        toml = '[upstream]\naddress = ["quic://dns.test#127.0.4.1"]\ntimeout_ms = 1500\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="doq") as h:
            for i in range(5):
                self.assertEqual(lab.texts(lab.ask(f"q{i}.test")), ["192.0.2.7"])
            self.assertEqual(lab.texts(lab.ask("q.test", "AAAA", tcp=True)), ["2001:db8::7"])
            self.assertEqual(lab.ask("x.nx.test").rcode(), 3)
            self.assertNotIn("down", h.log())
            server.kill()
            server.wait()
            self.assertEqual(lab.ask("lost.test").rcode(), 2)
            h.wait_log("down: no reply")
            lab.doh("127.0.4.1", "--quic-port=853", upstream="127.0.0.1:5451")
            lab.wait_for(lambda: h.log().count("quic://dns.test up") == 2, 20)
            self.assertEqual(lab.texts(lab.ask("again.test")), ["192.0.2.7"])
