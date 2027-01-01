import struct, subprocess, unittest
import dns.message, dns.query
import lab
from test_dashboard import Page, call, tables

WEB = 8192
KID, TV, OTHER = "192.168.99.50", "192.168.99.51", "192.168.98.7"


def asks(name, src, kind="A", tcp=False):
    q = dns.message.make_query(name, kind)
    return lab.texts((dns.query.tcp if tcp else dns.query.udp)(q, "127.0.0.1", 6, lab.PORT, source=src))


class Devices(unittest.TestCase):
    def test_rules_and_statistics_per_client(self):
        for ip in (KID, TV, OTHER):
            subprocess.run(["ip", "addr", "add", f"{ip}/32", "dev", "lo"], check=True)
        lab.Answers(port=5395)
        toml = ('[upstream]\naddress = ["udp://127.0.0.1:5395"]\n[cache]\nprefetch = 0\n'
                f'[dashboard]\nenabled = true\nbind_addr = "127.0.0.1:{WEB}"\npassword = "secret-password"\n'
                '[lists]\nblock = ["ads.test"]\n# ---- devices ----\n'
                f'[[device]]\nname = "kids"\nfrom = ["{KID}"]\nblock = ["video.test"]\n'
                '[[device]]\nname = "tv"\nfrom = ["192.168.99.0/24"]\nblocking = false\n')
        with lab.Hemux(toml, name="devices") as h:
            page = Page(WEB)
            # Loopback only so far: no client table.
            self.assertEqual(lab.texts(lab.ask("video.test")), ["192.0.2.7"])
            info = tables(call("GET", "/data?tables=info,clients", token=page.token, port=WEB)[1])
            self.assertEqual((info[1, 0][1][76], info[13, 0][1]), (0, b""))
            # The listed device gets the extra block, over UDP and TCP, also for a name another client put in the cache.
            for tcp in (False, True):
                self.assertEqual(asks("video.test", KID, tcp=tcp), ["0.0.0.0"])
                self.assertEqual(asks("video.test", TV, tcp=tcp), ["192.0.2.7"])
                self.assertEqual(asks("video.test", OTHER, tcp=tcp), ["192.0.2.7"])
                # `blocking = false` really unblocks, for that device only.
                self.assertEqual(asks("ads.test", TV, tcp=tcp), ["192.0.2.7"])
                self.assertEqual(asks("ads.test", KID, tcp=tcp), ["0.0.0.0"])
                self.assertEqual(asks("ads.test", OTHER, tcp=tcp), ["0.0.0.0"])
            status, data, _ = call("GET", f"/data?tables=info,clients,ctop,who.1h,who.all&log=0&client={KID}", token=page.token, port=WEB)
            got = tables(data)
            self.assertEqual((status, got[1, 0][1][76], got[13, 0][0], len(got[13, 0][1])), (200, 1, 40, 120))
            clients = {}
            for at in range(0, 120, 40):
                rec = got[13, 0][1][at:at + 40]
                self.assertEqual(rec[:12], bytes(10) + b"\xff\xff")
                clients[".".join(map(str, rec[12:16]))] = struct.unpack_from("<II", rec, 16) + (rec[32],)
            self.assertEqual(clients, {KID: (4, 4, 0), TV: (4, 0, 1), OTHER: (4, 2, 255)})
            names = {(r[0], r[8:8 + r[2]].decode()): struct.unpack_from("<I", r, 4)[0] for r in (got[14, 0][1][i:i + 64] for i in range(0, len(got[14, 0][1]), 64))}
            self.assertEqual(names, {(1, "video.test"): 2, (1, "ads.test"): 2})
            # Per span: upstream, cached, own, blocked of each client.
            for span in (2, 5):
                who = {".".join(map(str, r[12:16])): struct.unpack_from("<4I", r, 16) for r in (got[20, span][1][i:i + 32] for i in range(0, 96, 32))}
                self.assertEqual((who[KID], who[OTHER][3], sum(who[TV][:2]), who[TV][2:]), ((0, 0, 0, 4), 2, 4, (0, 0)))
            # The last log record names its client: an old reader still finds the name.
            rec = got[9, 0][1][-136:]
            self.assertEqual((rec[27:27 + rec[26]], rec[120:136]), (b"ads.test", bytes(10) + b"\xff\xff" + bytes(map(int, OTHER.split(".")))))
            # A change of a device is live at once and keeps the rest of the file; first the form shows both.
            self.assertIn(f"\ndevice kids\nfrom {KID}\nblock video.test\nblocking true\ndevice tv\nfrom 192.168.99.0/24\nblocking false\ntoml\n", page.form)
            status, answer = page.edit(f"device 4\nname kids\nfrom {KID}\nblock video.test\nallow ads.test\ndevice 2\nname guest\nfrom {OTHER}\nundevice tv")
            self.assertEqual((status, answer.count("\nconfirm ")), (200, 0), answer)
            self.assertEqual(asks("ads.test", KID), ["192.0.2.7"])
            self.assertEqual(asks("ads.test", TV), ["0.0.0.0"])
            with open(h.path) as f:
                text = f.read()
            self.assertIn("# ---- devices ----\n[[device]]\nname = \"kids\"", text)
            self.assertTrue(text.endswith('[[device]]\nname = "guest"\nfrom = [\n  "192.168.98.7",\n]\nblock = []\nallow = []\n'), text)
            self.assertEqual(page.edit("device 2\nname bad\nfrom nowhere")[0], 400)
            self.assertEqual(asks("video.test", KID), ["0.0.0.0"])


if __name__ == "__main__":
    unittest.main()
