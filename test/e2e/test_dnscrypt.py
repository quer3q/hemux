import base64, unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
import dns.flags, dns.message, dns.rrset
import lab

PROVIDER = "2.dnscrypt-cert.test"


def server(ip, es_version):
    """Starts a DNSCrypt server with new keys on ip:5443; the stamp of it."""
    sign, box = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
    public = sign.public_key().public_bytes_raw()
    path = f"{lab.TMP}/dnscrypt{es_version}.yaml"
    with open(path, "w") as f:
        f.write(f"provider_name: {PROVIDER}\npublic_key: {public.hex()}\nprivate_key: {(sign.private_bytes_raw() + public).hex()}\n"
                f"resolver_secret: {box.private_bytes_raw().hex()}\nresolver_public: {box.public_key().public_bytes_raw().hex()}\n"
                f"es_version: {es_version}\ncertificate_ttl: 0s\n")
    lab.doh(ip, "--dnscrypt-port=5443", f"--dnscrypt-config={path}", upstream="127.0.0.1:5452")
    addr = f"{ip}:5443".encode()
    stamp = b"\x01" + bytes(8) + bytes([len(addr)]) + addr + bytes([32]) + public + bytes([len(PROVIDER)]) + PROVIDER.encode()
    return "sdns://" + base64.urlsafe_b64encode(stamp).decode().rstrip("=")


def answer(q, tcp):
    if q.question[0].name.to_text() != "big.test.":
        return lab.fixed_answer(q)
    r = dns.message.make_response(q)
    if tcp:
        r.answer.append(dns.rrset.from_text("big.test.", 300, "IN", "A", *[f"192.0.{i // 250}.{i % 250}" for i in range(300)]))
    else:
        r.flags |= dns.flags.TC
    return r


class Dnscrypt(unittest.TestCase):
    def test_answers_and_truncated_over_tcp(self):
        backend = lab.Answers(port=5452, handler=answer)
        toml = '[upstream]\naddress = ["%s"]\n[blocking]\nenabled = false\n' % server("127.0.4.2", 2)
        with lab.Hemux(toml, name="dnscrypt") as h:
            for i in range(3):
                self.assertEqual(lab.texts(lab.ask(f"c{i}.test")), ["192.0.2.7"])
            self.assertEqual(lab.ask("x.nx.test").rcode(), 3)
            # 4.8 KB is more than the server sends over UDP: that answer is cut short, and hemux asks again over TCP.
            self.assertEqual(len(lab.texts(lab.ask("big.test", tcp=True))), 300)
            self.assertEqual(backend.seen.count(("big.test.", 1, True)), 2, "once for UDP, once for TCP")
            self.assertNotIn("down", h.log())
