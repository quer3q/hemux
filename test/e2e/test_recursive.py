import unittest
import dns.flags, dns.message, dns.name, dns.rcode, dns.rdatatype, dns.rrset
import lab

ROOT, TLD, ZONE, LAME, LOOP, STRAY, OTHER = "198.41.0.4", "127.0.30.1", "127.0.30.2", "127.0.30.3", "127.0.30.4", "127.0.30.5", "127.0.30.6"
# Zone, its name servers and their glue ("" for none), as the parent hands them out.
CUTS = {
    "rec.": [("ns.rec.", TLD)],
    "zone.rec.": [("ns1.zone.rec.", ZONE)],
    "lame.rec.": [("ns1.lame.rec.", LAME), ("ns2.lame.rec.", ZONE)],
    "noglue.rec.": [("ns1.zone.rec.", "")],
    "loop.rec.": [("ns1.loop.rec.", LOOP)],
    "stray.rec.": [("ns1.stray.rec.", STRAY)],
    "other.rec.": [("ns1.other.rec.", OTHER)],
    "moved.rec.": [("ns1.moved.rec.", "127.0.30.7")],
}
SOA = "ns. hostmaster. 1 3600 600 86400 60"
GONE = []


def rr(name, kind, *data, ttl=300):
    return dns.rrset.from_text(name, ttl, "IN", kind, *data)


def referral(r, zone):
    r.authority.append(rr(zone, "NS", *[ns for ns, _ in CUTS[zone]]))
    r.additional += [rr(ns, "A", ip) for ns, ip in CUTS[zone] if ip]
    return r


def serves(zones, records, cuts):
    """A server for `zones` with `records` {(name, type): rrsets to answer with}; names below `cuts` are referred."""
    def handler(q, tcp):
        name, kind = q.question[0].name, q.question[0].rdtype
        r = dns.message.make_response(q)
        r.flags &= ~dns.flags.RA
        zone = next((z for z in zones if name.is_subdomain(dns.name.from_text(z))), None)
        # The other test files have root servers of their own for their names.
        if zone is None or not name.is_subdomain(dns.name.from_text("rec.")):
            r.set_rcode(dns.rcode.REFUSED)
            return r
        for cut in cuts:
            if name.is_subdomain(dns.name.from_text(cut)):
                return referral(r, cut)
        r.flags |= dns.flags.AA
        found = records.get((name.to_text(), dns.rdatatype.to_text(kind))) or records.get((name.to_text(), "CNAME"))
        if found:
            r.answer += found
        else:
            if not any(n == name.to_text() for n, _ in records):
                r.set_rcode(dns.rcode.NXDOMAIN)
            r.authority.append(rr(zone, "SOA", SOA))
        return r
    return handler


def refers(zone):
    """A server that sends a referral for `zone` whatever it is asked."""
    return lambda q, tcp: referral(dns.message.make_response(q), zone)


def setUpModule():
    lab.sh("ip", "addr", "add", ROOT + "/32", "dev", "lo")
    global seen
    root = lab.Answers(ROOT, 53, serves(["."], {}, ["rec."]))
    lab.Answers(TLD, 53, serves(["rec."], {}, [z for z in CUTS if z != "rec."]))
    zone = lab.Answers(ZONE, 53, serves(["zone.rec.", "lame.rec.", "noglue.rec."], {
        ("ns1.zone.rec.", "A"): [rr("ns1.zone.rec.", "A", ZONE)],
        ("a.zone.rec.", "A"): [rr("a.zone.rec.", "A", "192.0.2.1")],
        ("a.zone.rec.", "AAAA"): [],
        ("a.lame.rec.", "A"): [rr("a.lame.rec.", "A", "192.0.2.2")],
        ("a.noglue.rec.", "A"): [rr("a.noglue.rec.", "A", "192.0.2.3")],
        ("www.zone.rec.", "CNAME"): [rr("www.zone.rec.", "CNAME", "a.zone.rec."), rr("a.zone.rec.", "A", "192.0.2.1")],
        ("far.zone.rec.", "CNAME"): [rr("far.zone.rec.", "CNAME", "a.other.rec.")],
        # The answer brings a forged address for the name in the other zone.
        ("forged.zone.rec.", "CNAME"): [rr("forged.zone.rec.", "CNAME", "a.other.rec."), rr("a.other.rec.", "A", "192.0.2.66")],
        ("forged2.zone.rec.", "A"): [rr("forged2.zone.rec.", "A", "192.0.2.4"), rr("a.other.rec.", "A", "192.0.2.66")],
        ("l1.zone.rec.", "CNAME"): [rr("l1.zone.rec.", "CNAME", "l2.zone.rec.")],
        ("l2.zone.rec.", "CNAME"): [rr("l2.zone.rec.", "CNAME", "l1.zone.rec.")],
    }, []))
    lab.Answers(LAME, 53, serves([], {}, []))
    lab.Answers(LOOP, 53, refers("rec."))
    lab.Answers(STRAY, 53, refers("other.rec."))
    lab.Answers(OTHER, 53, serves(["other.rec."], {("a.other.rec.", "A"): [rr("a.other.rec.", "A", "192.0.2.5")]}, []))
    seen = root.seen, zone.seen
    moved = serves(["moved.rec."], {("a.moved.rec.", "A"): [rr("a.moved.rec.", "A", "192.0.2.9")], ("b.moved.rec.", "A"): [rr("b.moved.rec.", "A", "192.0.2.10")]}, [])
    lab.Answers("127.0.30.7", 53, lambda q, tcp: None if GONE else moved(q, tcp))
    lab.Answers("127.0.30.8", 53, moved)


class Recursion(unittest.TestCase):
    def test_from_the_root_down(self):
        toml = '[upstream]\nmode = "recursive"\ntimeout_ms = 3000\n[blocking]\nenabled = false\n'
        noerror, nxdomain, servfail = dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL
        cases = [
            # what is tested, name, type, rcode, answer data
            ("root, TLD and zone", "a.zone.rec", "A", noerror, ["192.0.2.1"]),
            ("no such name", "nx.zone.rec", "A", nxdomain, []),
            ("no such type", "a.zone.rec", "AAAA", noerror, []),
            ("CNAME inside the zone", "www.zone.rec", "A", noerror, ["a.zone.rec.", "192.0.2.1"]),
            ("CNAME into another zone", "far.zone.rec", "A", noerror, ["a.other.rec.", "192.0.2.5"]),
            ("a lame server, then the next one", "a.lame.rec", "A", noerror, ["192.0.2.2"]),
            ("a name server without glue", "a.noglue.rec", "A", noerror, ["192.0.2.3"]),
            ("out-of-zone record behind a CNAME", "forged.zone.rec", "A", noerror, ["a.other.rec.", "192.0.2.5"]),
            ("out-of-zone record next to the answer", "forged2.zone.rec", "A", noerror, ["192.0.2.4"]),
            ("CNAME loop", "l1.zone.rec", "A", servfail, []),
            ("referral loop: back up to the parent", "a.loop.rec", "A", servfail, []),
            ("referral to an unrelated zone", "a.stray.rec", "A", servfail, []),
        ]
        with lab.Hemux(toml, name="rec") as h:
            for what, name, kind, rcode, data in cases:
                with self.subTest(what):
                    before = len(seen[0])
                    a = lab.ask(name, kind)
                    self.assertEqual(a.rcode(), rcode)
                    self.assertEqual(lab.texts(a), data)
                    self.assertTrue(a.flags & dns.flags.RA)
                    self.assertLessEqual(len(seen[0]) - before, 2, "the root is asked once for a zone, at most")
            # The zone moves to another server; the parent says so at once.
            self.assertEqual(lab.texts(lab.ask("a.moved.rec")), ["192.0.2.9"])
            GONE.append(1)
            CUTS["moved.rec."] = [("ns1.moved.rec.", "127.0.30.8")]
            with self.subTest("name servers changed"):
                self.assertEqual(lab.ask("b.moved.rec").rcode(), servfail)
                self.assertEqual(lab.texts(lab.ask("b.moved.rec")), ["192.0.2.10"])
            # The poisoned address was not kept for later questions either.
            self.assertEqual(lab.texts(lab.ask("a.other.rec")), ["192.0.2.5"])
            # Delegations are remembered: a new name in a known zone goes straight to its server.
            before = len(seen[0]), len(seen[1])
            self.assertEqual(lab.ask("nx2.zone.rec").rcode(), nxdomain)
            self.assertEqual((len(seen[0]), len(seen[1]) - 1), before)
