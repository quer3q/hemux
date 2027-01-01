import time, unittest
import dns.message, dns.rrset
import lab
from test_dashboard import Page, config


def short(q, tcp=False):
    """Every name for 4 s."""
    r = dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text(q.question[0].name, 4, "IN", "A", "192.0.2.7"))
    return r


class Prefetch(unittest.TestCase):
    def asked(self, up, name):
        return sum(1 for seen in up.seen if seen[0] == name)

    def test_popular_names_are_asked_again_before_their_end(self):
        up = lab.Answers(port=5390, handler=short)
        with lab.Hemux(config(5390, "[cache]\nprefetch = 4\n"), name="prefetch"):
            for _ in range(8):
                lab.ask("popular.test")
                lab.ask("gone.test")
            lab.ask("rare.test")
            lab.ask("rare.test")
            # Live at once: the rule decides again before the refresh.
            self.assertEqual(Page().edit("list lists.block 1\ngone.test")[0], 200)
            time.sleep(1.7)
            self.assertEqual(self.asked(up, "popular.test."), 1)
            time.sleep(1.7)
            self.assertEqual(self.asked(up, "popular.test."), 2, "no client asked, and the answer was not over yet")
            self.assertEqual((self.asked(up, "rare.test."), self.asked(up, "gone.test.")), (1, 1))
            # 7 hits became 3: without new questions it stops.
            time.sleep(4.5)
            self.assertEqual(self.asked(up, "popular.test."), 2)

    def test_prefetch_0_is_off(self):
        up = lab.Answers(port=5391, handler=short)
        with lab.Hemux(config(5391, "[cache]\nprefetch = 0\n"), name="prefetch"):
            for _ in range(8):
                lab.ask("popular.test")
            time.sleep(4.5)
            self.assertEqual(self.asked(up, "popular.test."), 1)
