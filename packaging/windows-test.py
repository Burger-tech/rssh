"""Try the installed Windows client against a server on another machine (in CI,
in WSL), both through pipes and in a real console.

Usage: windows-test.py HOST FINGERPRINT
"""

import os
import subprocess
import sys
import tempfile
import time

import winpty

base = ["rssh", "--fingerprint", sys.argv[2]]
host = sys.argv[1]


def run(*args, **kw):
    return subprocess.run([*base, *args], capture_output=True, timeout=60, **kw)


def check(what, ok, detail=""):
    print("ok  " if ok else "FAIL", what, "" if ok else detail, flush=True)
    if not ok:
        sys.exit(1)


r = run(host, "echo hello; exit 7")
check("command and exit status", (r.stdout, r.returncode) == (b"hello\n", 7), r)

data = os.urandom(3_000_000) + b"\r\n\x1a\n" * 1000
r = run(host, "cat", input=data)
check("bytes survive both ways", r.stdout == data, (len(r.stdout), r.stderr))

with tempfile.TemporaryDirectory() as d:
    a, b = os.path.join(d, "a"), os.path.join(d, "b")
    with open(a, "wb") as f:
        f.write(data)
    r1 = run("--copy", a, f"{host}:win-copy")
    r2 = run("--copy", f"{host}:win-copy", b)
    ok = os.path.exists(b) and open(b, "rb").read() == data
    check("copy there and back", ok, (r1, r2))


class Console:
    def __init__(self, *args):
        self.p = winpty.PtyProcess.spawn([*base, *args], dimensions=(30, 100))
        self.seen = ""

    def expect(self, text, seconds=20):
        end = time.time() + seconds
        while text not in self.seen:
            if time.time() > end:
                check(f"see {text!r}", False, repr(self.seen))
            try:
                self.seen += self.p.read(4096)
            except EOFError:
                check(f"see {text!r}", False, "ended: " + repr(self.seen))
        self.seen = self.seen.split(text, 1)[1]


c = Console(host)
c.p.write("echo out-$((40+2))\r")
c.expect("out-42")
c.p.write("stty size\r")
c.expect("30 100")
check("console: typing, output and size", True)

c.p.setwinsize(40, 120)
time.sleep(1.5)
c.p.write("stty size\r")
c.expect("40 120")
check("console: resize", True)

c.p.write("sleep 100\r")
time.sleep(1)
c.p.write("\x03")
c.p.write("echo after-$((1+1))\r")
c.expect("after-2")
check("console: Ctrl-C reaches the server, not us", True)

c.p.write("printf 'h\\303\\251\\n'\r")
c.expect("hé")
c.p.write("echo ü | od -An -tx1\r")
c.expect("c3 bc")
check("console: UTF-8 both ways", True)

c.p.write("exit 3\r")
end = time.time() + 20
while c.p.isalive() and time.time() < end:
    try:
        c.p.read(4096)
    except EOFError:
        break
check("console: exit status", c.p.wait() == 3, c.p.exitstatus)
