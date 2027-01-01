import os, socket, time, unittest
import dns.message, dns.rcode
import lab


class Http3(unittest.TestCase):
    def test_forward_cache_and_failover(self):
        dns = lab.Answers()
        first = lab.doh("127.0.0.2", "--http3")
        lab.doh("127.0.0.3", "--http3")
        toml = '[upstream]\naddress = ["h3://127.0.0.2/dns-query", "h3://127.0.0.3/dns-query"]\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml) as h:
            h.wait_log("127.0.0.3 up")
            self.assertEqual(lab.texts(lab.ask("a.test")), ["192.0.2.7"])
            seen = len(dns.seen)
            self.assertEqual(lab.texts(lab.ask("a.test", tcp=True)), ["192.0.2.7"])
            self.assertEqual(len(dns.seen), seen, "the second answer comes from the cache")
            first.kill()
            self.assertEqual(lab.texts(lab.ask("b.test")), ["192.0.2.7"])

    def test_a_question_asked_after_the_only_connection_died_is_answered(self):
        lab.Answers(port=5454)
        up = lab.doh("127.0.0.7", "--http3", upstream="127.0.0.1:5454")
        toml = '[upstream]\naddress = ["h3://127.0.0.7/dns-query"]\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="h3-kill"):
            lab.ask("warm.test")
            # Only a connection that lived 5 s is opened again at once.
            time.sleep(5.2)
            up.kill()
            up.wait()
            lab.doh("127.0.0.7", "--http3", upstream="127.0.0.1:5454")
            # The question goes into the dead connection, which is found out while it waits.
            self.assertEqual(lab.texts(lab.ask("q.test")), ["192.0.2.7"])

    def test_after_a_burst_on_a_dead_connection_a_new_question_waits_for_the_next_one(self):
        def slow(q, tcp):
            time.sleep(0.25)
            return lab.fixed_answer(q)

        lab.Answers(port=5455, handler=slow)
        up = lab.doh("127.0.0.12", "--http3", upstream="127.0.0.1:5455")
        toml = '[upstream]\naddress = ["h3://127.0.0.12/dns-query"]\ntimeout_ms = 2000\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="h3-burst"), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            lab.ask("warm.test")
            for i in range(300):
                s.sendto(dns.message.make_query(f"n{i}.test", "A").to_wire(), ("127.0.0.1", lab.PORT))
            time.sleep(0.15)
            up.kill()
            up.wait()
            lab.doh("127.0.0.12", "--http3", upstream="127.0.0.1:5455")
            # The burst ends at its deadline and leaves the dead connection, noticed 1 s later, without a free stream.
            s.settimeout(3)
            for _ in range(300):
                s.recv(4096)
            started = time.time()
            answer = lab.ask("later.test")
            self.assertEqual(lab.texts(answer), ["192.0.2.7"], f"{dns.rcode.to_text(answer.rcode())} after {time.time() - started:.2f} s")

    def test_a_dead_connection_is_replaced_after_its_questions_ended(self):
        def slow(q, tcp):
            time.sleep(0.5)
            return lab.fixed_answer(q)

        lab.Answers(port=5456, handler=slow)
        up = lab.doh("127.0.0.19", "--http3", upstream="127.0.0.1:5456")
        toml = '[upstream]\naddress = ["h3://127.0.0.19/dns-query"]\ntimeout_ms = 1000\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="h3-gone") as h, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            lab.ask("warm.test")
            s.sendto(dns.message.make_query("lost.test", "A").to_wire(), ("127.0.0.1", lab.PORT))
            # The server confirms the request and is gone before it answers.
            time.sleep(0.15)
            up.kill()
            up.wait()
            lab.doh("127.0.0.19", "--http3", upstream="127.0.0.1:5456")
            # The question ends at its deadline; nobody confirms that it was cancelled, which shows the dead connection.
            h.wait_log("down: no reply", 3)
            lab.wait_for(lambda: h.log().count("127.0.0.19 up") == 2, 2)


class QuicCertificates(unittest.TestCase):
    """HTTP/3 and DNS over QUIC share the TLS setup; CA certificates are read when a chain names them."""

    def test_certificates(self):
        lab.Answers(port=5457)
        dates = {"31": {"start": "20200101000000Z", "end": "20210101000000Z"}, "32": {"start": "20390101000000Z"}, "33": {"ca": False}}
        lab.doh("127.0.4.30", "--http3", "--quic-port=853", upstream="127.0.0.1:5457", pair=lab.cert("quic-good", "IP:127.0.4.30", "DNS:dns.test"))
        for n, how in dates.items():
            lab.doh(f"127.0.4.{n}", "--http3", "--quic-port=853", upstream="127.0.0.1:5457", pair=lab.cert(f"quic-{n}", f"IP:127.0.4.{n}", **how))
        # The CA as a directory entry, for a start without the file.
        hashed = f"{lab.TMP}/quic-cadir"
        os.mkdir(hashed)
        name = lab.sh("openssl", "x509", "-noout", "-hash", "-in", f"{lab.TMP}/ca.pem").decode().strip()
        os.symlink(f"{lab.TMP}/ca.pem", f"{hashed}/{name}.0")
        no_file = {"SSL_CERT_FILE": "/nowhere"}
        refused = [("expired", "127.0.4.31", "", None), ("not valid yet", "127.0.4.32", "", None), ("unknown issuer", "127.0.4.33", "", None),
                   ("another name", "other.test", "#127.0.4.30", None), ("no CA file", "127.0.4.30", "", no_file)]
        good = [("by IP", "127.0.4.30", "", None), ("by name", "dns.test", "#127.0.4.30", None),
                ("CA from the directory", "dns.test", "#127.0.4.30", {**no_file, "SSL_CERT_DIR": hashed})]
        for i, (scheme, path) in enumerate([("h3", "/dns-query"), ("quic", "")]):
            toml = lambda host, at: f'[upstream]\naddress = ["{scheme}://{host}{path}{at}"]\n[blocking]\nenabled = false\n'
            for j, (what, host, at, env) in enumerate(refused):
                with self.subTest(f"{scheme}: {what}"):
                    h = lab.Hemux(toml(host, at), env=env, name=f"quic-no{i}{j}").start(wait=None)
                    try:
                        h.wait_log("certificate refused")
                        self.assertNotRegex(h.log(), r" up\b")
                    finally:
                        h.__exit__()
            for j, (what, host, at, env) in enumerate(good):
                with self.subTest(f"{scheme}: {what}"), lab.Hemux(toml(host, at), env=env, name=f"quic-ok{i}{j}"):
                    self.assertEqual(lab.texts(lab.ask(f"good{i}{j}.test")), ["192.0.2.7"])
