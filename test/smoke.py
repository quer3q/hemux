#!/usr/bin/env python3
"""usage: smoke.py HEMUX_BINARY | smoke.py docker IMAGE

Runs the binary on this machine: an answer from [overrides], the page of the dashboard and its data, a name through
an https:// and through an h3:// upstream, and no answer from a server whose certificate is for another name.
The CA certificates are the system's. Needs the network; only Python's own library."""
import gzip, os, socket, struct, subprocess, sys, tempfile, time, urllib.request

DNS, WEB = 15353, 18054
NAME = "hemux-smoke-%d" % os.getpid()  # of the container
CONFIG = """[server]
bind_addr = "%s:%d"
data_dir = "%s"
[upstream]
address = ["%s"]
[blocking]
enabled = false
[dashboard]
enabled = true
bind_addr = "%s:%d"
password = "smoke"
[overrides]
"nas.home" = "192.168.99.10"
"""


def ask(name, wait=3):
    """The A records of name, or the response code when it is not 0."""
    q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0)
    q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(wait)
        s.sendto(q, ("127.0.0.1", DNS))
        r = s.recv(4096)
    ident, flags, _, answers = struct.unpack(">HHHH", r[:8])
    assert ident == 7 and flags & 0x8000, r
    if flags & 15:
        return flags & 15
    at, found = len(q), []
    for _ in range(answers):
        while r[at] and r[at] < 192:
            at += 1 + r[at]
        at += 2 if r[at] else 1
        rtype, _, _, size = struct.unpack(">HHIH", r[at:at + 10])
        if rtype == 1:
            found.append(socket.inet_ntoa(r[at + 10:at + 14]))
        at += 10 + size
    return found


def run(command, upstream, check, why=""):
    """Until check is True and the log says why."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "hemux.toml")
        with open(path, "w") as f:
            # In a container: all its addresses, and a folder of its own.
            at, data = ("0.0.0.0", "/tmp") if docker else ("127.0.0.1", d.replace("\\", "/"))
            f.write(CONFIG % (at, DNS, data, upstream, at, WEB))
        args = [command, path]
        if docker:
            os.chmod(d, 0o755)
            args = ["docker", "run", "--rm", "--name", NAME, "-e", "HEMUX_VERBOSE=1", "-v", d + ":/etc/hemux:ro",
                    "-p", "127.0.0.1:%d:%d/udp" % (DNS, DNS), "-p", "127.0.0.1:%d:%d" % (WEB, WEB), command]
        env = dict(os.environ, HEMUX_VERBOSE="1")
        env.pop("SSL_CERT_FILE", None)
        log = os.path.join(d, "log")
        with open(log, "wb") as f:
            p = subprocess.Popen(args, env=env, stderr=f)
        try:
            last = None
            for _ in range(20):
                time.sleep(0.5)
                assert p.poll() is None, "hemux ended with %s" % p.returncode
                try:
                    last = check()
                    with open(log, encoding="utf-8", errors="replace") as f:
                        if last is True and why in f.read():
                            return
                except OSError as e:
                    last = e
            raise SystemExit("%s: %s" % (upstream, last))
        finally:
            if docker:
                subprocess.run(["docker", "stop", NAME], stdout=subprocess.DEVNULL)
            else:
                p.kill()
            p.wait()
            with open(log, encoding="utf-8", errors="replace") as f:
                print(f.read(), end="", flush=True)


def local():
    assert ask("nas.home") == ["192.168.99.10"], ask("nas.home")
    with urllib.request.urlopen("http://127.0.0.1:%d/" % WEB, timeout=3) as r:
        page = r.read()
        assert r.status == 200 and b"loader.js" in gzip.decompress(page)
    with urllib.request.urlopen("http://127.0.0.1:%d/app.wasm" % WEB, timeout=3) as r:
        assert gzip.decompress(r.read())[:4] == b"\0asm"
    with urllib.request.urlopen("http://127.0.0.1:%d/login" % WEB, b"smoke", timeout=3) as r:
        token = r.read().decode()
    data = urllib.request.Request("http://127.0.0.1:%d/data?tables=info" % WEB, headers={"Authorization": token})
    with urllib.request.urlopen(data, timeout=3) as r:
        d = r.read()
        assert d[:4] == b"HXD1" and d[12] == 1, d[:20]
        print("memory in use %d bytes, at most %d" % struct.unpack("<QQ", d[28:44]), flush=True)
    return True


def remote():
    got = ask("example.com")
    return True if isinstance(got, list) and got else "example.com: %s" % got


def refused():
    # Long enough for a handshake: a link that came up would answer. Without one the answer comes after timeout_ms.
    time.sleep(3)
    got = ask("example.com", 6)
    if got != 2:
        raise SystemExit("a certificate for another name was accepted: %s" % got)
    return True


docker = sys.argv[1] == "docker"
command = sys.argv[2] if docker else os.path.abspath(sys.argv[1])
run(command, "udp://127.0.0.1:9", local)
print("ok: override and dashboard", flush=True)
for upstream in ["https://8.8.8.8/dns-query", "h3://8.8.8.8/dns-query"]:
    run(command, upstream, remote)
    print("ok: " + upstream, flush=True)
# QUIC says only that the certificate was refused. The same servers with their own name were fine above.
for upstream, why in [("https://wrong.example/dns-query#8.8.8.8", "certificate is for another name"),
                      ("h3://wrong.example/dns-query#8.8.8.8", "certificate refused")]:
    run(command, upstream, refused, why)
    print("ok: refused " + upstream, flush=True)
