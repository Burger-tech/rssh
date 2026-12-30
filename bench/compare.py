#!/usr/bin/env python3
"""Compare rssh with OpenSSH over an emulated network link.

Needs Linux with unprivileged user namespaces, sch_netem, sshd and a release
build. Run it as a normal user; it re-executes itself in a private network
namespace and touches nothing outside a temporary directory.
"""
import fcntl, hashlib, os, pty, re, select, shutil, statistics, struct, subprocess, sys, tempfile, termios, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target/release")
C, S = "10.9.0.1", "10.9.0.2"

if os.environ.get("RSSH_BENCH") != "1":
    os.environ["RSSH_BENCH"] = "1"
    os.execvp("unshare", ["unshare", "-Unm", "--map-current-user", "--keep-caps", sys.executable, *sys.argv])


def sh(cmd):
    return subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True).stdout


D = tempfile.mkdtemp(prefix="rssh-bench-")
procs = []

# sshd gives terminals to the tty group, which does not exist in a user
# namespace that maps only one group. Without the name it uses the user's own.
with open(f"{D}/group", "w") as f:
    f.writelines(l for l in open("/etc/group") if not l.startswith("tty:"))
sh(f"mount --bind {D}/group /etc/group")

# The server lives in a second namespace at the far end of a veth pair.
ns = subprocess.Popen(["unshare", "-n", "sleep", "infinity"])
procs.append(ns)
while os.readlink(f"/proc/{ns.pid}/ns/net") == os.readlink("/proc/self/ns/net"):
    time.sleep(0.01)
IN = f"nsenter -t {ns.pid} -n "
sh(f"ip link set lo up; ip link add v0 type veth peer name v1 netns {ns.pid}")
for pre, dev, addr in ((" ", "v0", C), (IN, "v1", S)):
    # One segment per packet, or the byte counts would miss most TCP headers.
    sh(f"{pre} ip link set {dev} gso_max_segs 1 mtu 1500; {pre} ip addr add {addr}/24 dev {dev}; {pre} ip link set {dev} up")


def link(delay=0, loss=0, rate=None):
    """delay: round-trip ms; loss: percent each way; rate: e.g. 20mbit."""
    for pre, dev in ((" ", "v0"), (IN, "v1")):
        r = f"rate {rate}" if rate else ""
        l = f"loss {loss}%" if loss else ""
        sh(f"{pre} tc qdisc replace dev {dev} root netem limit 2000 delay {delay / 2}ms {l} {r}")


def wire():
    """IP bytes in both directions, without Ethernet headers."""
    # /sys still shows the original namespace; /proc/net follows ours.
    line = next(l for l in open("/proc/net/dev") if l.strip().startswith("v0:"))
    f = [int(x) for x in line.split(":")[1].split()]
    return (f[0] - 14 * f[1]) + (f[8] - 14 * f[9])


sh(f"ssh-keygen -q -t ed25519 -N '' -f {D}/host; ssh-keygen -q -t ed25519 -N '' -f {D}/id; cp {D}/id.pub {D}/ak")
sh(f"echo '{S} '$(cut -d' ' -f1,2 {D}/host.pub) > {D}/kh; echo '[{S}]:2222 '$(cut -d' ' -f1,2 {D}/host.pub) >> {D}/kh")
open(f"{D}/sshd_config", "w").write(
    f"Port 2222\nHostKey {D}/host\nAuthorizedKeysFile {D}/ak\nStrictModes no\nUsePAM no\nPidFile none\nPrintMotd no\n"
)
procs.append(subprocess.Popen(IN.split() + [shutil.which("sshd"), "-D", "-e", "-f", f"{D}/sshd_config"], stderr=open(f"{D}/sshd.log", "w")))
env = dict(os.environ, RSSH_HOME=f"{D}/s")
key = subprocess.run([f"{BIN}/rssh", "--pubkey"], env=dict(os.environ, RSSH_HOME=f"{D}/c"), capture_output=True, text=True).stdout
subprocess.run([f"{BIN}/rsshd", "authorize", key], env=env, check=True, capture_output=True)
procs.append(subprocess.Popen(IN.split() + [f"{BIN}/rsshd"], env=env, stderr=open(f"{D}/rsshd.log", "w")))
time.sleep(1)
os.environ["RSSH_HOME"] = f"{D}/c"

SSH = ["ssh", "-F", "none", "-p", "2222", "-i", f"{D}/id", "-o", f"UserKnownHostsFile={D}/kh", "-o", "IdentitiesOnly=yes"]
TOOLS = {
    "ssh": SSH,
    "ssh -C": SSH + ["-C"],
    "rssh": [f"{BIN}/rssh", "--accept-new"],
}
QUIET = SSH + ["-o", "ObscureKeystrokeTiming=no"]


def settle():
    """Wait until the link has been idle for a while; return its counter."""
    last = -1
    while (now := wire()) != last:
        last = now
        time.sleep(0.4)
    return last


def run(tool, cmd, stdin=None):
    before, start = settle(), time.time()
    p = subprocess.run(tool + [S, cmd], stdin=open(stdin or os.devnull), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    took = time.time() - start
    if p.returncode:
        raise RuntimeError(f"{tool[0]}: {p.returncode} {p.stderr.decode()}")
    return took, settle() - before, p.stdout


class Term:
    """A client on a pty of its own."""

    def __init__(self, tool, cmd):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ["TERM"] = "xterm-256color"
            os.execvp(tool[0], tool + ["-t", S, cmd])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        self.seen = b""

    def pump(self, secs, until=None):
        end = time.time() + secs
        while (left := end - time.time()) > 0:
            if select.select([self.fd], [], [], left)[0]:
                try:
                    self.seen += os.read(self.fd, 65536)
                except OSError:
                    return False
                if until and until in self.seen:
                    return True
        return False

    def close(self):
        os.kill(self.pid, 9)
        os.waitpid(self.pid, 0)
        os.close(self.fd)


def size(n):
    return f"{n / 1e6:.2f} MB" if n >= 1e6 else f"{n / 1e3:.1f} KB"


def row(name, *cols):
    print(f"  {name:<26}" + "".join(f"{c:>16}" for c in cols), flush=True)


def startup():
    print("\nRun `true`, 100 ms round trip (median of 5)")
    link(delay=100)
    for name in ("ssh", "rssh"):
        r = [run(TOOLS[name], "true") for _ in range(5)]
        row(name, f"{statistics.median(x[0] for x in r) * 1000:.0f} ms", size(statistics.median(x[1] for x in r)))


def typing():
    print("\nType 100 characters at 7 per second into a remote shell, 50 ms round trip")
    link(delay=50)
    for name, tool in (("ssh", SSH), ("ssh, no timing cover", QUIET), ("rssh", TOOLS["rssh"]),
                       ("rssh --hide-typing", TOOLS["rssh"] + ["--hide-typing"])):
        t = Term(tool, "PS1='ready> ' exec sh -i")
        assert t.pump(10, b"ready> "), t.seen
        t.pump(1)
        before = settle()
        for i in range(100):
            os.write(t.fd, b"abcdefghij"[i % 10 : i % 10 + 1])
            t.pump(0.143)
        t.pump(1)
        row(name, f"{(settle() - before) / 100:.0f} B/key")
        t.close()


def text():
    print("\nFetch 20 MB of log text, 20 Mbit/s, 50 ms round trip")
    link(delay=50, rate="20mbit")
    path = f"{D}/log"
    with open(path, "w") as f:
        i = 0
        while f.tell() < 20e6:
            h = hashlib.sha256(str(i).encode()).hexdigest()
            f.write(f"2026-12-29T12:{i // 60 % 60:02}:{i % 60:02}Z host app[{i % 977}]: request id={h[:12]} path=/api/v1/items/{int(h[12:16], 16)} status=200 bytes={int(h[16:20], 16)}\n")
            i += 1
    data = open(path, "rb").read()
    for name, tool in TOOLS.items():
        took, used, out = run(tool, f"cat {path}")
        assert out == data
        row(name, f"{took:.1f} s", size(used))


def bulk():
    print("\nFetch 10 MB of incompressible data, 100 Mbit/s, 50 ms round trip (median of 3)")
    path = f"{D}/random"
    data = os.urandom(10_000_000)
    open(path, "wb").write(data)
    row("", "0% loss", "0.5% loss", "2% loss", "overhead")
    for name in ("ssh", "rssh"):
        cols = []
        for loss in (0, 0.5, 2):
            link(delay=50, loss=loss, rate="100mbit")
            r = [run(TOOLS[name], f"cat {path}") for _ in range(3)]
            assert all(x[2] == data for x in r)
            cols.append(f"{statistics.median(x[0] for x in r):.1f} s")
            if loss == 0:
                over = statistics.median(x[1] for x in r) / len(data) - 1
        row(name, *cols, f"{over * 100:.1f}%")


def flood():
    print("\nRunaway output in a terminal for 10 s, 2 Mbit/s, 50 ms round trip, then Ctrl-C")
    link(delay=50, rate="2mbit")
    row("", "data used", "Ctrl-C took")
    for name, tool in TOOLS.items():
        t = Term(tool, "PS1='ready> ' exec sh -i")
        assert t.pump(10, b"ready> "), t.seen
        before = settle()
        os.write(t.fd, b"while :; do cat %s/log; done\r" % D.encode())
        t.pump(10)
        used = wire() - before
        t.seen = b""
        start = time.time()
        os.write(t.fd, b"\x03")
        ok = t.pump(60, b"ready> ")
        row(name, size(used), f"{(time.time() - start) * 1000:.0f} ms" if ok else "over 60 s")
        t.close()


def roam():
    print("\nThe client's IP address changes in the middle of a session")
    for name in ("ssh", "rssh"):
        link(delay=50)
        t = Term(TOOLS[name], "PS1='ready> ' exec sh -i")
        assert t.pump(10, b"ready> "), t.seen
        sh(f"ip addr del {C}/24 dev v0; ip addr add 10.9.0.77/24 dev v0")
        start = time.time()
        os.write(t.fd, b"echo still-$((40+2))\r")
        ok = t.pump(30, b"still-42")
        row(name, f"back in {(time.time() - start) * 1000:.0f} ms" if ok else "session lost")
        t.close()
        sh(f"ip addr del 10.9.0.77/24 dev v0; ip addr add {C}/24 dev v0")


ALL = dict(startup=startup, typing=typing, text=text, bulk=bulk, flood=flood, roam=roam)
try:
    run(TOOLS["rssh"], "true")  # record the host key
    print(sh("ssh -V 2>&1").strip(), "vs", sh(f"{BIN}/rssh --version").strip())
    for n in sys.argv[1:] or ALL:
        if n == "flood" and not os.path.exists(f"{D}/log"):
            text()
        ALL[n]()
finally:
    for p in procs:
        p.kill()
    shutil.rmtree(D, ignore_errors=True)
