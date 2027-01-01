import unittest
import lab


class Rules(unittest.TestCase):
    def test_block_allow_override(self):
        lab.Answers(port=5311)
        lab.doh("127.0.0.4", "--http3", upstream="127.0.0.1:5311")
        mine = f"{lab.TMP}/mine.txt"
        with open(mine, "w") as f:
            f.write("0.0.0.0 listed.test\n@@||fine.listed.test^\n")
        toml = ('[upstream]\naddress = "h3://127.0.0.4/dns-query"\ntimeout_ms = 2000\n'
                '[cache]\nmax_entires = 10\n'
                f'[lists]\nblocklists = ["{mine}"]\nblock = ["blocked.test"]\nallow = ["ok.blocked.test"]\n'
                '[overrides]\n"nas.home" = ["192.168.99.10", "fd00::10"]\n')
        with lab.Hemux(toml, name="rules") as h:
            h.wait_log(r"unknown key 'cache\.max_entires'")
            self.assertEqual(lab.texts(lab.ask("a.blocked.test")), ["0.0.0.0"])
            self.assertEqual(lab.texts(lab.ask("blocked.test", "AAAA")), ["::"])
            self.assertEqual(lab.texts(lab.ask("listed.test")), ["0.0.0.0"])
            self.assertEqual(lab.texts(lab.ask("fine.listed.test")), ["192.0.2.7"])
            self.assertEqual(lab.texts(lab.ask("ok.blocked.test")), ["192.0.2.7"])
            self.assertEqual(lab.texts(lab.ask("nas.home")), ["192.168.99.10"])
            self.assertEqual(lab.texts(lab.ask("nas.home", "AAAA")), ["fd00::10"])
