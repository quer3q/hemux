import os, time, unittest
import dns.dnssec, dns.flags, dns.message, dns.name, dns.rcode, dns.rdatatype as T, dns.rrset, dns.zone
import lab

ROOT, AUTH, RESOLVER = "170.247.170.2", "127.0.31.1", ("127.0.31.2", 5331)
AUTH2 = "127.0.31.3"
FAR = dns.name.from_text("far.test.")
DIR = lab.TMP + "/zones"
TEST = dns.name.from_text("test.")
# Zone: key algorithm (None: not signed), options of ldns-signzone, records.
ZONES = {
    ".": ("ECDSAP256SHA256", [], ""),
    "test.": ("ECDSAP256SHA256", [], ""),
    "ok.test.": ("ECDSAP256SHA256", [], """
        a A 192.0.2.1
        www CNAME a
        *.wild A 192.0.2.9
        x.deep A 192.0.2.2
        nodeleg A 192.0.2.3
        changed A 192.0.2.4
        nosig A 192.0.2.5
        hidden A 192.0.2.6
        replay A 192.0.2.6
        mail MX 10 A.OK.TEST.
        *.wc CNAME a.n3.test.
        *.wf CNAME a.far.test.
        slowtc A 192.0.2.30
        dn DNAME n3.test.
        toplain CNAME a.plain.test.
        sigttl A 192.0.2.31
    """),
    "oo.test.": ("ECDSAP256SHA256", ["-n", "-p"], "a A 192.0.2.1\nb A 192.0.2.2\n*.wild A 192.0.2.9\n"),
    "plain.oo.test.": (None, [], "a A 192.0.2.27\n"),
    "far.test.": ("ECDSAP256SHA256", [], "a A 192.0.2.24\n"),
    "island.test.": ("ECDSAP256SHA256", [], "a A 192.0.2.21\n"),
    "alg10.test.": ("RSASHA512", [], "a A 192.0.2.22\n"),
    "two.test.": ("ECDSAP256SHA256", [], "a A 192.0.2.23\n"),
    "n3.test.": ("ECDSAP256SHA256", ["-n", "-s", "ab", "-t", "2"], "a A 192.0.2.1\n*.wild A 192.0.2.9\nx.deep A 192.0.2.2\n"),
    "rsa.test.": ("RSASHA256", [], "a A 192.0.2.8\n"),
    "p384.test.": ("ECDSAP384SHA384", [], "a A 192.0.2.14\n"),
    "ed.test.": ("ED25519", [], "a A 192.0.2.15\n"),
    "expired.test.": ("ECDSAP256SHA256", ["-i", "20200101", "-e", "20200201"], "a A 192.0.2.1\n"),
    "short.test.": ("ECDSAP256SHA256", [], "a A 192.0.2.1\n"),
    "wrongkey.test.": ("ECDSAP256SHA256", [], "a A 192.0.2.1\n"),
    "stripped.test.": ("ECDSAP256SHA256", [], "a A 192.0.2.1\n"),
    "plain.test.": (None, [], "a A 192.0.2.7\n"),
}
keys, ds, zones = {}, {}, {}


def keygen(zone, alg, *more):
    base = lab.sh("ldns-keygen", "-a", alg, *more, zone, cwd=DIR).decode().strip()
    return base, lab.sh("ldns-key2ds", "-f", "-n", "-2", base + ".key", cwd=DIR).decode().strip()


def sign(zone, *options):
    """Writes the zone, signs it with its keys and loads it for the servers."""
    alg, fixed, records = ZONES[zone]
    records = "\n".join(line.strip() for line in records.splitlines())
    text = f"$ORIGIN {zone}\n$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A {AUTH2 if zone == "far.test." else AUTH}\n{records}\n"
    for child in ZONES:
        if child != "." and child.split(".", 1)[1] == (zone if zone != "." else ""):
            text += f"{child} NS ns.{child}\nns.{child} A {AUTH2 if child == "far.test." else AUTH}\n{ds.get(child, '')}\n"
    path = f"{DIR}/{zone}zone"
    with open(path, "w") as f:
        f.write(text)
    if alg:
        lab.sh("ldns-signzone", *fixed, *options, "-o", zone, "-f", path + ".signed", path, *keys[zone], cwd=DIR)
        path += ".signed"
    zones[dns.name.from_text(zone)] = dns.zone.from_file(path, zone, relativize=False)


def setUpModule():
    os.makedirs(DIR)
    lab.sh("ip", "addr", "add", ROOT + "/32", "dev", "lo")
    for zone, (alg, _, _) in ZONES.items():
        if alg:
            base, ds[zone] = keygen(zone, alg, *(["-b", "2048"] if alg.startswith("RSA") else []))
            keys[zone] = [base]
    del ds["island.test."]
    keys["two.test."].append(keygen("two.test.", "ED25519")[0])
    # The root has a key that signs only its keys, as the real one. The parent of wrongkey.test names a key the zone does not have.
    base, ds["."] = keygen(".", "ECDSAP256SHA256", "-k")
    keys["."].append(base)
    ds["wrongkey.test."] = keygen("wrongkey.test.", "ECDSAP256SHA256")[1]
    for zone in ZONES:
        sign(zone)
    lab.Answers(ROOT, 53, lambda q, tcp: answer({dns.name.root: zones[dns.name.root]}, q))
    lab.Answers(AUTH, 53, lambda q, tcp: slow(answer({o: z for o, z in zones.items() if o not in (dns.name.root, FAR)}, q), tcp))
    lab.Answers(AUTH2, 53, lambda q, tcp: answer({FAR: zones[FAR]}, q))
    lab.Answers(*RESOLVER, lambda q, tcp: answer(zones, q))


class Reply:
    """Builds the answer to one question from one zone, with the signatures and proofs a client with DO gets."""

    def __init__(self, zone, q):
        self.zone, self.r, self.do = zone, dns.message.make_response(q), q.ednsflags & dns.flags.DO
        param = zone.get_rdataset(zone.origin, T.NSEC3PARAM)
        self.nsec3 = param[0] if param else None

    def add(self, section, owner, kind, name=None):
        rds = self.zone.get_rdataset(owner, kind)
        if rds is None:
            return False
        for covers in (T.NONE, kind):
            got = rds if covers == T.NONE else self.zone.get_rdataset(owner, T.RRSIG, covers) if self.do else None
            if got and not any(s.name == (name or owner) and s.rdtype == got.rdtype and s.covers == got.covers for s in section):
                rrset = dns.rrset.RRset(name or owner, got.rdclass, got.rdtype, got.covers)
                rrset.update(got)
                section.append(rrset)
        return True

    def exists(self, name):
        return any(n.is_subdomain(name) for n in self.zone.nodes if not self.zone.get_rdataset(n, T.NSEC3))

    def hashed(self, name):
        return dns.dnssec.nsec3_hash(name, self.nsec3.salt, self.nsec3.iterations, self.nsec3.algorithm).lower()

    def at(self, name):
        """The NSEC or NSEC3 record of an existing name."""
        if self.nsec3:
            self.add(self.r.authority, dns.name.from_text(self.hashed(name), self.zone.origin), T.NSEC3)
        else:
            self.add(self.r.authority, name, T.NSEC)

    def covering(self, name):
        """The NSEC or NSEC3 record that shows a name is not there."""
        if self.nsec3:
            owners = sorted(n for n in self.zone.nodes if self.zone.get_rdataset(n, T.NSEC3))
            before = [n for n in owners if n.labels[0].decode().lower() < self.hashed(name)]
            self.add(self.r.authority, (before or owners)[-1], T.NSEC3)
        else:
            owners = sorted(n for n in self.zone.nodes if self.zone.get_rdataset(n, T.NSEC))
            # An unsigned zone has none.
            if owners:
                self.add(self.r.authority, ([n for n in owners if n < name] or owners)[-1], T.NSEC)

    def build(self, name, kind):
        r, zone = self.r, self.zone
        for depth in range(len(zone.origin) + 1, len(name) + 1):
            cut = name.split(depth)[1]
            if zone.get_rdataset(cut, T.NS) and not (cut == name and kind == T.DS):
                self.add(r.authority, cut, T.NS)
                if not self.add(r.authority, cut, T.DS) and self.do:
                    self.at(cut)
                    if self.nsec3 and not any(s.rdtype == T.NSEC3 for s in r.authority):
                        self.at(zone.origin)
                        self.covering(cut)
                for ns in zone.get_rdataset(cut, T.NS):
                    self.add(r.additional, ns.target, T.A)
                return r
        r.flags |= dns.flags.AA
        if self.add(r.answer, name, kind) or self.add(r.answer, name, T.CNAME):
            return r
        for depth in range(len(zone.origin) + 1, len(name)):
            owner = name.split(depth)[1]
            if self.add(r.answer, owner, T.DNAME):
                target = name.relativize(owner).concatenate(zone.get_rdataset(owner, T.DNAME)[0].target)
                r.answer.append(dns.rrset.from_text(name, 300, "IN", "CNAME", target.to_text()))
                return r
        self.add(r.authority, zone.origin, T.SOA)
        if self.nsec3 and zone.get_rdataset(name, T.NS) and not zone.get_rdataset(dns.name.from_text(self.hashed(name), zone.origin), T.NSEC3):
            # Opt-out: the delegation has no record of its own.
            self.at(zone.origin)
            self.covering(name)
            return r
        if self.exists(name):
            # Also a name that has only names below it; NSEC has no record of its own for that one.
            self.at(name) if self.nsec3 or zone.get_node(name) else self.covering(name)
            return r
        encloser = name.parent()
        while not self.exists(encloser):
            encloser = encloser.parent()
        wild, closer = dns.name.from_text("*", encloser), name.split(len(encloser) + 1)[1]
        if self.nsec3:
            self.at(encloser)
        self.covering(closer if self.nsec3 else name)
        if zone.get_node(wild):
            if self.add(r.answer, wild, kind, name) or self.add(r.answer, wild, T.CNAME, name):
                # Only the proof that no closer name exists goes with the answer.
                r.authority = [s for s in r.authority if s.rdtype != T.SOA and s.covers != T.SOA]
                return r
            self.at(wild)
            return r
        r.set_rcode(dns.rcode.NXDOMAIN)
        self.covering(wild)
        return r


def answer(served, q):
    name, kind = q.question[0].name, q.question[0].rdtype
    # DS is in the parent. Names outside "test." belong to the root servers of the other test files.
    origins = [o for o in served if name.is_subdomain(o) and not (kind == T.DS and o == name != dns.name.root)]
    if not origins or not (name == dns.name.root or name.is_subdomain(TEST)):
        r = dns.message.make_response(q)
        r.set_rcode(dns.rcode.REFUSED)
        return r
    r = Reply(served[max(origins, key=len)], q).build(name, kind)
    last = [s for s in r.answer if s.rdtype != T.RRSIG][-1:]
    if last and last[0].rdtype == T.CNAME and kind != T.CNAME:
        # As a resolver does, the target of a CNAME is answered too where this server has it.
        more = answer(served, dns.message.make_query(last[0][0].target, kind, want_dnssec=bool(q.ednsflags & dns.flags.DO)))
        if more.flags & dns.flags.AA:
            r.answer += more.answer
            r.authority += more.authority
            r.set_rcode(more.rcode())
    text = name.to_text()
    dnssec = (T.RRSIG, T.NSEC, T.NSEC3)
    if text.endswith(".stripped.test.") or (text == "stripped.test." and kind != T.DS):
        for section in (r.answer, r.authority):
            section[:] = [s for s in section if s.rdtype not in dnssec]
    if kind == T.A and text == "changed.ok.test.":
        r.answer[0] = dns.rrset.from_text(name, 300, "IN", "A", "192.0.2.66")
    if kind == T.A and text == "nosig.ok.test.":
        r.answer = r.answer[:1]
    if text == "sigttl.ok.test.":
        for rrset in r.answer:
            rrset.ttl = 7 if rrset.rdtype == T.RRSIG else rrset.ttl
    if text.startswith("noproof.wild."):
        r.authority = []
    if text in ("hidden.ok.test.", "replay.ok.test."):
        # The name exists, but the answer says it does not: with no proof, or with the true proof for another name.
        other = answer(served, dns.message.make_query("nx.ok.test.", kind, want_dnssec=True))
        r.set_rcode(dns.rcode.NXDOMAIN)
        r.answer = []
        r.authority = other.authority if text[0] == "r" else [s for s in other.authority if s.rdtype == T.SOA]
    if kind == T.A and text == "x.nodeleg.ok.test.":
        # An unsigned answer, with a true signed record of the name above that is no delegation.
        r.set_rcode(dns.rcode.NOERROR)
        r.answer = [dns.rrset.from_text(name, 300, "IN", "A", "192.0.2.66")]
        r.authority = [s for s in r.authority if s.name == name.parent()]
    return r


def slow(r, tcp):
    """Each leg takes 250 ms; over UDP the answer is truncated."""
    if r.question[0].name.to_text().startswith("slowtc."):
        time.sleep(0.25)
        if not tcp:
            r.flags |= dns.flags.TC
            r.answer, r.authority, r.additional = [], [], []
    return r


def data(a):
    return [d.to_text().lower() for s in a.answer if s.rdtype != T.RRSIG for d in s]


OK, NX, FAIL = dns.rcode.NOERROR, dns.rcode.NXDOMAIN, dns.rcode.SERVFAIL
CASES = [
    # what is tested, name, type, rcode, AD, answer data
    ("algorithm 13", "a.ok.test", "A", OK, True, ["192.0.2.1"]),
    ("algorithm 8", "a.rsa.test", "A", OK, True, ["192.0.2.8"]),
    ("algorithm 14", "a.p384.test", "A", OK, True, ["192.0.2.14"]),
    ("algorithm 15", "a.ed.test", "A", OK, True, ["192.0.2.15"]),
    ("CNAME", "www.ok.test", "A", OK, True, ["a.ok.test.", "192.0.2.1"]),
    ("a name inside the record data, in capitals", "mail.ok.test", "MX", OK, True, ["10 a.ok.test."]),
    ("the keys of a zone", "ok.test", "DNSKEY", OK, True, None),
    ("the DS of a zone", "ok.test", "DS", OK, True, None),
    ("absent name, NSEC", "nx.ok.test", "A", NX, True, []),
    ("absent type, NSEC", "a.ok.test", "AAAA", OK, True, []),
    ("a name with only names below it, NSEC", "deep.ok.test", "A", OK, True, []),
    ("absent name, NSEC3", "nx.n3.test", "A", NX, True, []),
    ("absent type, NSEC3", "a.n3.test", "AAAA", OK, True, []),
    ("a name with only names below it, NSEC3", "deep.n3.test", "A", OK, True, []),
    ("wildcard with its proof, NSEC", "x.wild.ok.test", "A", OK, True, ["192.0.2.9"]),
    ("wildcard with its proof, NSEC3", "x.wild.n3.test", "A", OK, True, ["192.0.2.9"]),
    ("wildcard without its proof, NSEC", "noproof.wild.ok.test", "A", FAIL, False, []),
    ("wildcard without its proof, NSEC3", "noproof.wild.n3.test", "A", FAIL, False, []),
    ("absent type at a wildcard", "x.wild.ok.test", "AAAA", OK, True, []),
    ("a zone that is proven unsigned", "a.plain.test", "A", OK, False, ["192.0.2.7"]),
    ("absent name in an unsigned zone", "nx.plain.test", "A", NX, False, []),
    ("expired signature", "a.expired.test", "A", FAIL, False, []),
    ("changed record", "changed.ok.test", "A", FAIL, False, []),
    ("missing signature", "nosig.ok.test", "A", FAIL, False, []),
    ("an existing name denied without proof", "hidden.ok.test", "A", FAIL, False, []),
    ("an existing name denied with the proof for another name", "replay.ok.test", "A", FAIL, False, []),
    ("signed with a key the parent does not name", "a.wrongkey.test", "A", FAIL, False, []),
    ("signatures stripped from a signed zone", "a.stripped.test", "A", FAIL, False, []),
    ("unsigned answer below a name that is no delegation", "x.nodeleg.ok.test", "A", FAIL, False, []),
    ("signed zone without DS in the parent", "a.island.test", "A", OK, False, ["192.0.2.21"]),
    ("absent name in a signed zone without DS", "nx.island.test", "A", NX, False, []),
    ("zone with only an algorithm that is not checked", "a.alg10.test", "A", OK, False, ["192.0.2.22"]),
    ("two algorithms, DS for one", "a.two.test", "A", OK, True, ["192.0.2.23"]),
    ("wildcard CNAME into another zone", "x.wc.ok.test", "A", OK, True, ["a.n3.test.", "192.0.2.1"]),
    ("wildcard CNAME, absent type in the other zone", "y.wc.ok.test", "AAAA", OK, True, ["a.n3.test."]),
    ("wildcard CNAME into a zone on another server", "z.wf.ok.test", "A", OK, True, ["a.far.test.", "192.0.2.24"]),
    ("truncated answer, 250 ms each for UDP and TCP", "slowtc.ok.test", "A", OK, True, ["192.0.2.30"]),
    ("DNAME", "a.dn.ok.test", "A", OK, True, ["n3.test.", "a.n3.test.", "192.0.2.1"]),
    ("unsigned zone below an opt-out zone", "a.plain.oo.test", "A", OK, False, ["192.0.2.27"]),
    ("signed name in an opt-out zone", "a.oo.test", "A", OK, True, ["192.0.2.1"]),
    ("absent name in an opt-out zone", "nx.oo.test", "A", NX, None, []),
    ("CNAME into an unsigned zone", "toplain.ok.test", "A", OK, False, ["a.plain.test.", "192.0.2.7"]),
    ("the DS of the root", ".", "DS", OK, True, []),
    ("the DS of an unsigned zone", "plain.test", "DS", OK, True, []),
    ("DNSKEY of an unsigned zone", "plain.test", "DNSKEY", OK, False, []),
    ("wildcard in an opt-out zone", "x.wild.oo.test", "A", OK, False, ["192.0.2.9"]),
]


class Dnssec(unittest.TestCase):
    def run_cases(self, h):
        for what, name, kind, rcode, ad, want in CASES:
            with self.subTest(what):
                a = lab.ask(name, kind, want_dnssec=True)
                self.assertEqual(a.rcode(), rcode)
                if ad is not None:
                    self.assertEqual(bool(a.flags & dns.flags.AD), ad)
                if want is not None:
                    self.assertEqual(data(a), want)
                else:
                    self.assertTrue(a.answer)
        h.wait_log("DNSSEC signature expired; system clock says 20")
        # With CD the client checks for itself and gets the wrong answer as it is.
        a = lab.ask("changed.ok.test", flags=dns.flags.RD | dns.flags.CD, want_dnssec=True)
        self.assertEqual((a.rcode(), data(a), bool(a.flags & dns.flags.AD)), (OK, ["192.0.2.66"], False))
        # Signatures and proofs only for a client that sets DO; AD also for one that sets AD.
        with_do = lab.ask("a.ok.test", want_dnssec=True)
        self.assertEqual([s.rdtype for s in with_do.answer], [T.A, T.RRSIG])
        self.assertTrue(any(s.rdtype == T.NSEC for s in lab.ask("nx.ok.test", want_dnssec=True).authority))
        plain = lab.ask("a.ok.test", flags=dns.flags.RD | dns.flags.AD)
        self.assertEqual(([s.rdtype for s in plain.answer], bool(plain.flags & dns.flags.AD)), ([T.A], True))
        self.assertFalse(lab.ask("a.ok.test").flags & dns.flags.AD)
        self.assertEqual([s.rdtype for s in lab.ask("nx.ok.test").authority], [T.SOA])
        # The TTL of a signature counts also when the signature itself is not passed on.
        self.assertLessEqual(lab.ask("sigttl.ok.test").answer[0].ttl, 7)

    def hemux(self, upstream, name):
        return lab.Hemux(f'[upstream]\n{upstream}\ndnssec = true\ntimeout_ms = 3000\n[blocking]\nenabled = false\n', env={"HEMUX_ROOT_DS": ds["."]}, name=name)

    def test_forward(self):
        with self.hemux(f'address = ["udp://{RESOLVER[0]}:{RESOLVER[1]}"]', "sec") as h:
            h.wait_log("HEMUX_ROOT_DS")
            self.run_cases(h)
            # A cached answer is not served past its signature, although its TTL is 300.
            ends = int(time.time()) + 3
            sign("short.test.", "-e", time.strftime("%Y%m%d%H%M%S", time.gmtime(ends)))
            first = lab.ask("a.short.test", want_dnssec=True)
            self.assertEqual((first.rcode(), bool(first.flags & dns.flags.AD)), (OK, True))
            self.assertLessEqual(first.answer[0].ttl, 3)
            time.sleep(ends + 1.5 - time.time())
            self.assertEqual(lab.ask("a.short.test", want_dnssec=True).rcode(), FAIL)

    def test_recursive(self):
        with self.hemux('mode = "recursive"', "secrec") as h:
            self.run_cases(h)
            self.assertLess(h.rss_kb(), 16_000, "the limit of the plan for recursion with DNSSEC")

    def test_the_root_key_in_the_code(self):
        # Without the test key the same zones are wrong: the real root key did not sign them.
        toml = f'[upstream]\naddress = ["udp://{RESOLVER[0]}:{RESOLVER[1]}"]\ndnssec = true\n[blocking]\nenabled = false\n'
        with lab.Hemux(toml, name="realkey"):
            self.assertEqual(lab.ask("a.ok.test").rcode(), FAIL)
            self.assertEqual(lab.ask("a.plain.test").rcode(), FAIL)
