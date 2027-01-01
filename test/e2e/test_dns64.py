import unittest
import dns.flags, dns.message, dns.name, dns.rcode, dns.rdatatype as T, dns.reversename, dns.rrset
import lab

UPSTREAM = ("127.0.32.1", 5332)
SOA = "ns.test. hostmaster.test. 1 3600 600 86400 60"
# name: (A records, AAAA records, SOA in an empty answer)
NAMES = {
    "v4only.test.": (["192.0.2.1"], [], True),
    "two.test.": (["192.0.2.1", "192.0.2.2"], [], True),
    "nosoa.test.": (["192.0.2.3"], [], False),
    "both.test.": (["192.0.2.4"], ["2001:db8::4"], True),
    "none.test.": ([], [], True),
}


def handler(q, tcp):
    name, kind = q.question[0].name, q.question[0].rdtype
    text = name.to_text()
    r = dns.message.make_response(q)
    if text == "afail.test." and kind == T.AAAA:
        r.authority.append(dns.rrset.from_text("test.", 60, "IN", "SOA", SOA))
    elif text == "afail.test.":
        r.set_rcode(dns.rcode.SERVFAIL)
    elif text == "fail.test.":
        r.set_rcode(dns.rcode.SERVFAIL)
    elif kind == T.PTR:
        if text == "1.2.0.192.in-addr.arpa.":
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "PTR", "host.test."))
        else:
            r.set_rcode(dns.rcode.NXDOMAIN)
    elif text not in NAMES and text != "alias.test.":
        r.set_rcode(dns.rcode.NXDOMAIN)
        r.authority.append(dns.rrset.from_text("test.", 60, "IN", "SOA", SOA))
    elif kind in (T.A, T.AAAA):
        owner = name
        if text == "alias.test.":
            owner = dns.name.from_text("v4only.test.")
            r.answer.append(dns.rrset.from_text(name, 300, "IN", "CNAME", owner.to_text()))
        a, aaaa, soa = NAMES[owner.to_text()]
        found = a if kind == T.A else aaaa
        if found:
            r.answer.append(dns.rrset.from_text(owner, 3600, "IN", kind, *found))
        elif soa:
            r.authority.append(dns.rrset.from_text("test.", 60, "IN", "SOA", SOA))
    return r


class Dns64(unittest.TestCase):
    def test_addresses_made_from_ipv4(self):
        upstream = lab.Answers(*UPSTREAM, handler)
        toml = f'[upstream]\naddress = ["udp://{UPSTREAM[0]}:{UPSTREAM[1]}"]\n[blocking]\nenabled = false\n'
        ok, nx = dns.rcode.NOERROR, dns.rcode.NXDOMAIN
        cases = [
            # what is tested, name, rcode, answer data, highest TTL
            ("no AAAA: made from A, TTL of the SOA", "v4only.test", ok, ["64:ff9b::c000:201"], 60),
            ("every address", "two.test", ok, ["64:ff9b::c000:201", "64:ff9b::c000:202"], 60),
            ("no SOA: at most 600", "nosoa.test", ok, ["64:ff9b::c000:203"], 600),
            ("a real AAAA stays", "both.test", ok, ["2001:db8::4"], 3600),
            ("the CNAME is kept", "alias.test", ok, ["v4only.test.", "64:ff9b::c000:201"], 300),
            ("no address of either kind", "none.test", ok, [], 0),
            ("NXDOMAIN passes", "nx.test", nx, [], 0),
            ("a failure passes", "fail.test", dns.rcode.SERVFAIL, [], 0),
            ("the A question fails", "afail.test", dns.rcode.SERVFAIL, [], 0),
        ]
        with lab.Hemux(toml, server='dns64 = "64:ff9b::/96"', name="dns64"):
            for what, name, rcode, data, ttl in cases:
                with self.subTest(what):
                    a = lab.ask(name, "AAAA")
                    self.assertEqual((a.rcode(), sorted(lab.texts(a))), (rcode, sorted(data)))
                    self.assertLessEqual(max([s.ttl for s in a.answer], default=0), ttl)
            self.assertGreater(lab.ask("nosoa.test", "AAAA").answer[0].ttl, 60)
            # The made answer is cached like any other.
            asked = len(upstream.seen)
            self.assertEqual(lab.texts(lab.ask("v4only.test", "AAAA")), ["64:ff9b::c000:201"])
            self.assertEqual(len(upstream.seen), asked)
            self.assertEqual(lab.texts(lab.ask("v4only.test", "A")), ["192.0.2.1"])
            # A client that sets DO and CD checks signatures itself and gets what the upstream said.
            a = lab.ask("v4only.test", "AAAA", want_dnssec=True, flags=dns.flags.RD | dns.flags.CD)
            self.assertEqual((a.rcode(), lab.texts(a)), (ok, []))
            # Reverse names inside the prefix lead to the name of the IPv4 address.
            a = lab.ask(dns.reversename.from_address("64:ff9b::c000:201"), "PTR")
            self.assertEqual(lab.texts(a), ["1.2.0.192.in-addr.arpa.", "host.test."])
            self.assertEqual(a.answer[0].rdtype, T.CNAME)
            self.assertEqual(lab.texts(lab.ask(dns.reversename.from_address("64:ff9b::c000:201"), "PTR", tcp=True)), ["1.2.0.192.in-addr.arpa.", "host.test."])
            # A private address has no public name and is not asked upstream.
            asked = len(upstream.seen)
            self.assertEqual(lab.ask(dns.reversename.from_address("64:ff9b::a00:1"), "PTR").rcode(), nx)
            self.assertEqual(lab.ask(dns.reversename.from_address("2001:db8::1"), "PTR").rcode(), nx)
            self.assertEqual(len(upstream.seen), asked + 1, "only the name outside the prefix goes upstream")
