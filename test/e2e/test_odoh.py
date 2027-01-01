import hmac, http.client, http.server, os, ssl, threading, unittest, urllib.parse
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import dns.message
import lab

ODOH = "application/oblivious-dns-message"
KEM, SUITE = b"KEM\x00\x20", b"HPKE\x00\x20\x00\x01\x00\x01"


def u16(n):
    return n.to_bytes(2, "big")


def extract(salt, ikm):
    return hmac.new(salt or bytes(32), ikm, "sha256").digest()


def expand(prk, info, n):
    return hmac.new(prk, info + b"\x01", "sha256").digest()[:n]


def labeled_extract(suite, salt, label, ikm):
    return extract(salt, b"HPKE-v1" + suite + label + ikm)


def labeled_expand(suite, prk, label, info, n):
    return expand(prk, u16(n) + b"HPKE-v1" + suite + label + info, n)


def hpke_open(key, enc, info, aad, sealed, label, n):
    """RFC 9180 base mode with X25519, HKDF-SHA256 and AES-128-GCM: the plaintext and the value exported for label."""
    dh = key.exchange(X25519PublicKey.from_public_bytes(enc))
    shared = labeled_expand(KEM, labeled_extract(KEM, b"", b"eae_prk", dh), b"shared_secret", enc + key.public_key().public_bytes_raw(), 32)
    context = b"\x00" + labeled_extract(SUITE, b"", b"psk_id_hash", b"") + labeled_extract(SUITE, b"", b"info_hash", info)
    secret = labeled_extract(SUITE, shared, b"secret", b"")
    plain = AESGCM(labeled_expand(SUITE, secret, b"key", context, 16)).decrypt(labeled_expand(SUITE, secret, b"base_nonce", context, 12), sealed, aad)
    return plain, labeled_expand(SUITE, labeled_expand(SUITE, secret, b"exp", context, 32), b"sec", label, n)


class Server(http.server.ThreadingHTTPServer):
    """An HTTP/1.1 server over TLS on ip:443; get(path) and post(path, body) return (status, body)."""
    daemon_threads = True

    def __init__(self, ip, pair):
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def reply(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", ODOH if self.command == "POST" else "application/odohconfigs")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.reply(*outer.get(self.path))

            def do_POST(self):
                assert self.headers["Content-Type"] == ODOH
                self.reply(*outer.post(self.path, self.rfile.read(int(self.headers["Content-Length"]))))

            def log_message(self, *_):
                pass

        super().__init__((ip, 443), Handler)
        self.socket = lab.server_tls(pair).wrap_socket(self.socket, server_side=True)
        threading.Thread(target=self.serve_forever, daemon=True).start()


class Target(Server):
    def __init__(self, ip, pair):
        self.gets = 0
        self.new_key()
        super().__init__(ip, pair)

    def new_key(self):
        self.key = X25519PrivateKey.generate()
        self.config = b"\x00\x20\x00\x01\x00\x01\x00\x20" + self.key.public_key().public_bytes_raw()
        self.key_id = expand(extract(b"", self.config), b"odoh key id", 32)

    def get(self, path):
        assert path == "/.well-known/odohconfigs"
        self.gets += 1
        # A config of a version nobody knows comes first and must be skipped.
        configs = b"\xff\x00" + u16(3) + b"abc" + b"\x00\x01" + u16(len(self.config)) + self.config
        return 200, u16(len(configs)) + configs

    def post(self, path, msg):
        assert path == "/dns-query" and msg[0] == 1 and msg[1:3] == u16(32)
        if msg[3:35] != self.key_id:
            return 401, b""
        plain, secret = hpke_open(self.key, msg[37:69], b"odoh query", msg[:35], msg[69:], b"odoh response", 16)
        size = int.from_bytes(plain[:2], "big")
        assert len(plain) % 64 == 0 and not any(plain[4 + size:])
        answer = lab.fixed_answer(dns.message.from_wire(plain[2:2 + size])).to_wire()
        head = b"\x02" + u16(16) + os.urandom(16)
        prk = extract(plain + head[1:], secret)
        sealed = AESGCM(expand(prk, b"odoh key", 16)).encrypt(expand(prk, b"odoh nonce", 12), u16(len(answer)) + answer + u16(3) + bytes(3), head)
        return 200, head + u16(len(sealed)) + sealed


class Relay(Server):
    """Passes every message on to the target and keeps what it saw."""

    def __init__(self, ip, pair, target_ip):
        self.target_ip, self.seen = target_ip, []
        super().__init__(ip, pair)

    def post(self, path, body):
        url = urllib.parse.urlsplit(path)
        args = urllib.parse.parse_qs(url.query)
        assert url.path == "/proxy" and args["targethost"] == ["target.test"], path
        self.seen.append(body)
        c = http.client.HTTPSConnection(self.target_ip, context=ssl._create_unverified_context())
        c.request("POST", args["targetpath"][0], body, {"Content-Type": ODOH})
        r = c.getresponse()
        return r.status, r.read()


class Odoh(unittest.TestCase):
    def test_answers_through_the_relay_and_follows_a_key_change(self):
        pair = lab.cert("odoh", "DNS:target.test", "DNS:relay.test")
        target = Target("127.0.4.5", pair)
        relay = Relay("127.0.4.6", pair, "127.0.4.5")
        toml = ('[upstream]\naddress = ["odoh://target.test/dns-query?ip=127.0.4.5&relay=relay.test/proxy&relay_ip=127.0.4.6"]\n'
                '[blocking]\nenabled = false\n')
        with lab.Hemux(toml, name="odoh") as h:
            for i in range(3):
                self.assertEqual(lab.texts(lab.ask(f"hidden{i}.test")), ["192.0.2.7"])
            self.assertEqual(lab.ask("x.nx.test").rcode(), 3)
            self.assertEqual(target.gets, 1, "the keys are fetched once")
            target.new_key()
            self.assertEqual(lab.ask("old-key.test").rcode(), 2)
            lab.wait_for(lambda: target.gets == 2)
            lab.wait_for(lambda: lab.texts(lab.ask("new-key.test")) == ["192.0.2.7"])
            self.assertEqual(target.gets, 2, "one refused answer fetches the keys again, once")
            self.assertEqual(len(relay.seen), 6)
            self.assertFalse([m for m in relay.seen if b"hidden" in m or b"key" in m], "the relay sees no names")
            self.assertNotIn("down", h.log())
