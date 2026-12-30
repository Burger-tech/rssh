#![cfg(unix)]
#![allow(clippy::unnecessary_mut_passed)]
//! Runs the real binaries against each other through a UDP proxy that can
//! misbehave the way real networks do.

use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::PathBuf,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::SeqCst},
    },
    thread::{self, sleep},
    time::{Duration, Instant},
};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn wait_for(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for {what}");
        sleep(ms(20));
    }
}

/// Network conditions, adjustable while traffic flows.
#[derive(Default)]
struct Net {
    /// Percent of packets dropped, each way.
    loss: AtomicU32,
    /// Percent of packets held back so that later ones overtake them.
    reorder: AtomicU32,
    cut: AtomicBool,
    /// Drop packets to the client once this many have passed (0 = never).
    down_limit: AtomicU64,
    down_count: AtomicU64,
    /// Bytes per second towards the client (0 = unlimited).
    down_rate: AtomicU64,
    down_bytes: AtomicU64,
    /// When packets came from the client, and how long they were.
    up: Mutex<Vec<(Instant, usize)>>,
    /// Bump to give the client a new source address, as a NAT would.
    epoch: AtomicU32,
}

fn random() -> u32 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish() as u32
}

fn proxy(server: SocketAddr, net: Arc<Net>) -> u16 {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let port = front.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut flows: Vec<(SocketAddr, u32, Arc<UdpSocket>)> = vec![];
        let mut buf = [0; 65536];
        loop {
            let Ok((n, from)) = front.recv_from(&mut buf) else { continue };
            net.up.lock().unwrap().push((Instant::now(), n));
            let epoch = net.epoch.load(SeqCst);
            let back = match flows.iter().find(|f| f.0 == from && f.1 == epoch) {
                Some(f) => f.2.clone(),
                None => {
                    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
                    s.connect(server).unwrap();
                    flows.push((from, epoch, s.clone()));
                    let (s2, front, net) = (s.clone(), front.clone(), net.clone());
                    thread::spawn(move || downstream(&s2, &front, from, epoch, &net));
                    s
                }
            };
            if net.cut.load(SeqCst) || random() % 100 < net.loss.load(SeqCst) {
                continue;
            }
            if random() % 100 < net.reorder.load(SeqCst) {
                let data = buf[..n].to_vec();
                thread::spawn(move || {
                    sleep(ms(15));
                    let _ = back.send(&data);
                });
            } else {
                let _ = back.send(&buf[..n]);
            }
        }
    });
    port
}

fn downstream(back: &UdpSocket, front: &UdpSocket, to: SocketAddr, epoch: u32, net: &Net) {
    back.set_read_timeout(Some(ms(1))).unwrap();
    let mut queue: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
    let mut free = Instant::now();
    let mut buf = [0; 65536];
    loop {
        if let Ok(n) = back.recv(&mut buf) {
            // A real NAT forgets the old mapping.
            let gone = epoch != net.epoch.load(SeqCst);
            let count = net.down_count.fetch_add(1, SeqCst);
            let limit = net.down_limit.load(SeqCst);
            let cut = net.cut.load(SeqCst) || (limit > 0 && count >= limit);
            // A slow link with a deep buffer: half a second before it drops.
            let full = free > Instant::now() + ms(500);
            if !(gone || cut || full || random() % 100 < net.loss.load(SeqCst)) {
                let rate = net.down_rate.load(SeqCst);
                free = free.max(Instant::now());
                if rate > 0 {
                    free += Duration::from_secs_f64(n as f64 / rate as f64);
                }
                let late = if random() % 100 < net.reorder.load(SeqCst) { ms(15) } else { ms(0) };
                queue.push_back((free + late, buf[..n].to_vec()));
            }
        }
        while let Some(i) = queue.iter().position(|(due, _)| *due <= Instant::now()) {
            let (_, data) = queue.remove(i).unwrap();
            net.down_bytes.fetch_add(data.len() as u64, SeqCst);
            let _ = front.send_to(&data, to);
        }
    }
}

struct World {
    dir: PathBuf,
    server: Child,
    log: Arc<Mutex<String>>,
    net: Arc<Net>,
    port: u16,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        if thread::panicking() {
            eprintln!("--- server log\n{}", self.log.lock().unwrap());
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn ok(o: Output) -> String {
    assert!(o.status.success(), "{:?}: {}", o.status, String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

impl World {
    fn new() -> Self {
        Self::with(|key| key.to_owned())
    }

    /// `grant` turns the client's public key into an authorized_keys line.
    fn with(grant: impl Fn(&str) -> String) -> Self {
        let dir = std::env::temp_dir().join(format!("rssh-e2e-{}-{}", std::process::id(), random()));
        fs::create_dir_all(&dir).unwrap();
        let key = ok(Self::command(&dir, "client").arg("--pubkey").output().unwrap());
        let rsshd = || {
            let mut c = Command::new(env!("CARGO_BIN_EXE_rsshd"));
            c.env("RSSH_HOME", dir.join("server"));
            c
        };
        ok(rsshd().args(["authorize", &grant(key.trim())]).output().unwrap());
        let mut server = rsshd().args(["--listen", "127.0.0.1:0"]).stderr(Stdio::piped()).spawn().unwrap();
        let mut lines = BufReader::new(server.stderr.take().unwrap()).lines();
        let addr = loop {
            let line = lines.next().unwrap().unwrap();
            if let Some(rest) = line.split("listening on ").nth(1) {
                break rest.split('/').next().unwrap().parse().unwrap();
            }
        };
        let log = Arc::new(Mutex::new(String::new()));
        let l = log.clone();
        thread::spawn(move || lines.map_while(Result::ok).for_each(|s| *l.lock().unwrap() += &(s + "\n")));
        let net = Arc::new(Net::default());
        let port = proxy(addr, net.clone());
        let w = Self { dir, server, log, net, port };
        ok(w.rssh(&["--accept-new", "127.0.0.1", "true"]).output().unwrap());
        w
    }

    fn command(dir: &std::path::Path, who: &str) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rssh"));
        c.env("RSSH_HOME", dir.join(who)).env("TERM", "xterm-256color").stdin(Stdio::null());
        c
    }

    fn rssh(&self, args: &[&str]) -> Command {
        let mut c = Self::command(&self.dir, "client");
        c.arg("-p").arg(self.port.to_string()).args(args);
        c
    }

    fn run(&self, cmd: &str) -> Output {
        self.rssh(&["127.0.0.1", cmd]).output().unwrap()
    }

    fn connections(&self) -> usize {
        self.log.lock().unwrap().matches(" connected").count()
    }

    fn terminal(&self, args: &[&str]) -> Terminal {
        Terminal::start(self.rssh(args))
    }
}

/// A client running in a terminal of its own.
struct Terminal {
    child: Child,
    master: fs::File,
    screen: Arc<Mutex<vt100::Parser>>,
}

fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 }
}

impl Terminal {
    fn start(mut cmd: Command) -> Self {
        let (mut m, mut s) = (-1, -1);
        let r =
            unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut(), &mut winsize(80, 24)) };
        assert_eq!(r, 0);
        let (master, slave) = unsafe { (fs::File::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        unsafe {
            libc::fcntl(m, libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(s, libc::F_SETFD, libc::FD_CLOEXEC);
            cmd.pre_exec(|| {
                libc::setsid();
                libc::ioctl(0, libc::TIOCSCTTY as _, 0);
                Ok(())
            });
        }
        cmd.stdin(slave.try_clone().unwrap()).stdout(slave.try_clone().unwrap()).stderr(slave);
        let child = cmd.spawn().unwrap();
        drop(cmd);
        let size = |n: u16| std::num::NonZeroU16::new(n).unwrap();
        let screen = Arc::new(Mutex::new(vt100::Parser::new(size(24), size(80), 0)));
        let (mut out, p) = (master.try_clone().unwrap(), screen.clone());
        thread::spawn(move || {
            let mut buf = [0; 65536];
            while let Ok(n @ 1..) = out.read(&mut buf) {
                p.lock().unwrap().process(&buf[..n]);
            }
        });
        Self { child, master, screen }
    }

    fn text(&self) -> String {
        self.screen.lock().unwrap().screen().contents()
    }

    fn send(&mut self, s: &str) {
        self.master.write_all(s.as_bytes()).unwrap();
    }

    fn expect(&self, what: &str, secs: u64) {
        let start = Instant::now();
        while !self.text().contains(what) {
            assert!(start.elapsed() < Duration::from_secs(secs), "never saw {what:?}; screen:\n{}", self.text());
            sleep(ms(10));
        }
    }

    fn shell(w: &World, extra: &[&str]) -> Self {
        let mut args = extra.to_vec();
        args.extend(["-t", "127.0.0.1", "PS1='ready> ' exec sh -i"]);
        let t = w.terminal(&args);
        t.expect("ready>", 10);
        t
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn noise(len: usize) -> Vec<u8> {
    // Half random, half repetitive, to exercise both kinds of frame.
    let mut v = vec![0; len];
    fs::File::open("/dev/urandom").unwrap().read_exact(&mut v[..len / 2]).unwrap();
    for (i, b) in v[len / 2..].iter_mut().enumerate() {
        *b = (i / 100) as u8;
    }
    v
}

/// Feed `data` through a remote command and return its output.
fn through(mut cmd: Command, data: Vec<u8>) -> (thread::JoinHandle<()>, Child, thread::JoinHandle<Vec<u8>>) {
    let mut c = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut i = c.stdin.take().unwrap();
    let mut o = c.stdout.take().unwrap();
    let feed = thread::spawn(move || i.write_all(&data).unwrap());
    let read = thread::spawn(move || {
        let mut v = vec![];
        o.read_to_end(&mut v).unwrap();
        v
    });
    (feed, c, read)
}

#[test]
fn output_status_and_signals() {
    let w = World::new();
    let o = w.run("echo out; echo err >&2; exit 7");
    assert_eq!((o.stdout, o.stderr, o.status.code()), (b"out\n".to_vec(), b"err\n".to_vec(), Some(7)));
    assert_eq!(w.run("kill -9 $$").status.code(), Some(137));
    assert_eq!(ok(w.run("seq 200000")).lines().count(), 200000);
}

#[test]
fn survives_loss_and_reordering_byte_for_byte() {
    let w = World::new();
    w.net.loss.store(10, SeqCst);
    w.net.reorder.store(10, SeqCst);
    let data = noise(3 << 20);
    let (feed, mut c, read) = through(w.rssh(&["127.0.0.1", "cat"]), data.clone());
    feed.join().unwrap();
    assert!(read.join().unwrap() == data);
    assert!(c.wait().unwrap().success());
}

#[test]
fn resumes_a_transfer_across_outages_byte_for_byte() {
    let w = World::new();
    w.net.down_rate.store(3 << 20, SeqCst);
    let before = w.connections();
    let data = noise(36 << 20);
    let (feed, mut c, read) = through(w.rssh(&["127.0.0.1", "cat"]), data.clone());
    for _ in 0..2 {
        sleep(ms(1500));
        w.net.cut.store(true, SeqCst);
        sleep(ms(8000));
        w.net.cut.store(false, SeqCst);
    }
    feed.join().unwrap();
    assert!(read.join().unwrap() == data);
    assert!(c.wait().unwrap().success());
    // Make sure this tested resuming, not just QUIC riding it out.
    assert!(w.connections() >= before + 3, "only {} connections", w.connections() - before);
}

#[test]
fn follows_an_address_change_without_reconnecting() {
    let w = World::new();
    let mut t = Terminal::shell(&w, &[]);
    let before = w.connections();
    for i in 0..3 {
        w.net.epoch.fetch_add(1, SeqCst);
        t.send(&format!("echo hop-$(({i}+10))\r"));
        t.expect(&format!("hop-{}", i + 10), 3);
    }
    assert_eq!(w.connections(), before);
}

#[test]
fn a_retried_open_runs_the_command_once() {
    let w = World::new();
    // Lose everything the server says after its Nth packet, so the client
    // cannot tell whether its request arrived.
    for limit in 2..8 {
        let mark = w.dir.join(format!("mark{limit}"));
        w.net.down_count.store(0, SeqCst);
        w.net.down_limit.store(limit, SeqCst);
        let mut c = w.rssh(&["127.0.0.1", &format!("echo x >> {}; echo done", mark.display())]);
        let c = c.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        sleep(ms(1500));
        w.net.down_limit.store(0, SeqCst);
        assert_eq!(ok(c.wait_with_output().unwrap()), "done\n", "limit {limit}");
        assert_eq!(fs::read_to_string(&mark).unwrap(), "x\n", "limit {limit}");
    }
}

#[test]
fn terminal_basics() {
    let w = World::new();
    let mut t = Terminal::shell(&w, &[]);
    t.send("stty size; tty\r");
    t.expect("24 80", 5);
    t.expect("/dev/", 5);
    unsafe { libc::ioctl(t.master.as_raw_fd(), libc::TIOCSWINSZ, &winsize(100, 30)) };
    let size = |n: u16| std::num::NonZeroU16::new(n).unwrap();
    t.screen.lock().unwrap().screen_mut().set_size(size(30), size(100));
    sleep(ms(300));
    t.send("stty size\r");
    t.expect("30 100", 5);
    t.send("sleep 100\r");
    sleep(ms(200));
    t.send("\x03");
    t.send("exit 5\r");
    assert_eq!(t.child.wait().unwrap().code(), Some(5));
}

#[test]
fn terminal_comes_back_after_an_outage() {
    let w = World::new();
    let mut t = Terminal::shell(&w, &[]);
    t.send("echo before-$((1+1)); sleep 4; echo during-$((2+2))\r");
    t.expect("before-2", 5);
    w.net.cut.store(true, SeqCst);
    t.send("echo typed-$((3+3))\r");
    t.expect("reconnecting", 15);
    w.net.cut.store(false, SeqCst);
    t.expect("typed-6", 15);
    t.expect("during-4", 1);
    // The notice must be gone and everything under it back in place.
    wait_for("the notice to clear", 5, || !t.text().contains("reconnecting"));
    assert!(t.text().contains("before-2"), "{}", t.text());
}

#[test]
fn reattach_from_a_new_client() {
    let w = World::new();
    let mut t = Terminal::shell(&w, &[]);
    t.send("X=kept; printf '\\033[?1049h\\033[2J\\033[5;5Hfull-%s' screen\r");
    t.expect("full-screen", 5);
    t.child.kill().unwrap(); // No goodbye, as if the laptop died.
    let list = ok(w.rssh(&["--list", "127.0.0.1"]).output().unwrap());
    let line = list.lines().find(|l| l.contains("PS1=")).unwrap();
    let id = line.split(' ').next().unwrap().to_owned();
    let mut t = w.terminal(&["--attach", &id[..8], "127.0.0.1"]);
    t.expect("full-screen", 5);
    assert!(t.screen.lock().unwrap().screen().alternate_screen());
    t.send("printf '\\033[?1049l'; echo var-$X\r");
    t.expect("var-kept", 5);
    // A second attach takes over and the first client leaves by itself.
    let mut u = w.terminal(&["--attach", &id, "127.0.0.1"]);
    u.expect("var-kept", 5);
    assert_eq!(t.child.wait().unwrap().code(), Some(255));
    u.send("echo still-$((4+4))\r");
    u.expect("still-8", 5);
    // Escapes: detach leaves it running, quitting ends it.
    u.send("\r~d");
    assert_eq!(u.child.wait().unwrap().code(), Some(0));
    let list = || ok(w.rssh(&["--list", "127.0.0.1"]).output().unwrap());
    wait_for("the detach", 5, || list().contains("detached"));
    let mut u = w.terminal(&["--attach", &id, "127.0.0.1"]);
    u.expect("still-8", 5);
    u.send("\r~.");
    assert_eq!(u.child.wait().unwrap().code(), Some(255));
    assert!(!list().contains("PS1="), "{}", list());
}

#[test]
fn a_flood_on_a_slow_link_stays_interruptible() {
    let w = World::new();
    w.net.down_rate.store(20_000, SeqCst);
    let mut t = Terminal::shell(&w, &[]);
    // Incompressible, so the link really is saturated.
    t.send("od -An -tx1 /dev/urandom\r");
    sleep(ms(5000));
    let bytes = w.net.down_bytes.load(SeqCst);
    sleep(ms(3000));
    let rate = (w.net.down_bytes.load(SeqCst) - bytes) / 3;
    let start = Instant::now();
    t.send("\x03");
    t.expect("ready>", 4);
    println!("interrupted after {:?}, at {rate} B/s", start.elapsed());
    t.send("echo alive-$((5+5))\r");
    t.expect("alive-10", 3);
}

#[test]
fn lossless_terminal_output_is_complete() {
    let w = World::new();
    let mut c = w.rssh(&["--lossless", "-t", "127.0.0.1", "seq 1 300000"]);
    let out = ok(c.output().unwrap());
    let lines: Vec<_> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 300000);
    assert!(lines.iter().enumerate().all(|(i, l)| l.parse() == Ok(i + 1)));
}

#[test]
fn closing_our_output_ends_the_command() {
    let w = World::new();
    let mark = w.dir.join("pid");
    let mut c = w.rssh(&["127.0.0.1", &format!("echo $$ > {}; exec yes", mark.display())]);
    let mut c = c.stdout(Stdio::piped()).spawn().unwrap();
    let mut buf = [0; 100];
    c.stdout.take().unwrap().read_exact(&mut buf).unwrap();
    c.wait().unwrap();
    let pid: i32 = fs::read_to_string(mark).unwrap().trim().parse().unwrap();
    wait_for("the command to die", 5, || unsafe { libc::kill(pid, 0) } != 0);
}

#[test]
fn strangers_and_impostors_are_refused() {
    let w = World::new();
    let port = w.port.to_string();
    // A client the server does not know.
    let o = World::command(&w.dir, "stranger").args(["-p", &port, "--accept-new", "127.0.0.1", "id"]).output().unwrap();
    assert_eq!(o.status.code(), Some(255));
    assert!(o.stdout.is_empty() && String::from_utf8_lossy(&o.stderr).contains("does not accept this key"));
    // A new host is not trusted without being asked for.
    let mut c = World::command(&w.dir, "client2");
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        })
    };
    let o = c.args(["-p", &port, "127.0.0.1", "id"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("is a new host"));
    // A known host with a different key.
    let known = w.dir.join("client/known_hosts");
    let other = ok(World::command(&w.dir, "stranger").arg("--pubkey").output().unwrap());
    fs::write(&known, format!("[127.0.0.1]:{port} {other}")).unwrap();
    for extra in [&["127.0.0.1", "id"][..], &["--accept-new", "127.0.0.1", "id"]] {
        let o = w.rssh(extra).output().unwrap();
        assert!(o.stdout.is_empty() && String::from_utf8_lossy(&o.stderr).contains("HOST KEY MISMATCH"));
    }
}

#[test]
fn sessions_are_private_to_their_key() {
    let w = World::new();
    let other = ok(World::command(&w.dir, "other").arg("--pubkey").output().unwrap());
    let keys = w.dir.join("server/authorized_keys");
    fs::write(&keys, fs::read_to_string(&keys).unwrap() + &other).unwrap();
    let _t = Terminal::shell(&w, &[]);
    assert!(ok(w.rssh(&["--list", "127.0.0.1"]).output().unwrap()).contains("attached"));
    let port = w.port.to_string();
    let o =
        World::command(&w.dir, "other").args(["-p", &port, "--accept-new", "--list", "127.0.0.1"]).output().unwrap();
    assert_eq!(ok(o).trim(), "");
}

#[test]
fn restrictions_and_revocation() {
    let w = World::with(|k| format!("command=\"echo forced: $RSSH_ORIGINAL_COMMAND\",no-forwarding {k}"));
    assert_eq!(ok(w.run("id")), "forced: id\n");
    let echo = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let spec = format!("0:127.0.0.1:{echo}");
    let o = w.rssh(&["-R", &spec, "127.0.0.1", "x"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("forwarding is not allowed"), "{o:?}");
    fs::write(w.dir.join("server/authorized_keys"), "").unwrap();
    assert_eq!(w.run("id").status.code(), Some(255));
}

#[test]
fn forwards_ports_both_ways() {
    let w = World::new();
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in echo.incoming() {
            let mut s = s.unwrap();
            // Reply only after end of input, to check half-closing.
            thread::spawn(move || {
                let mut v = vec![];
                s.read_to_end(&mut v).unwrap();
                s.write_all(&v).unwrap();
            });
        }
    });
    let free = || TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (l, r) = (free(), free());
    let c = w
        .rssh(&["-N", "-L", &format!("{l}:127.0.0.1:{target}"), "-R", &format!("{r}:127.0.0.1:{target}"), "127.0.0.1"])
        .spawn()
        .unwrap();
    let _c = KillOnDrop(c);
    let check = || {
        for port in [l, r] {
            wait_for("the listener", 20, || TcpStream::connect(("127.0.0.1", port)).is_ok());
            let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let data = noise(2 << 20);
            let (mut s2, d2) = (s.try_clone().unwrap(), data.clone());
            let t = thread::spawn(move || {
                s2.write_all(&d2).unwrap();
                s2.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let mut got = vec![];
            s.read_to_end(&mut got).unwrap();
            t.join().unwrap();
            assert!(got == data);
        }
    };
    check();
    // Both must come back after a reconnect, including the remote port that
    // the old connection still holds.
    let before = w.connections();
    w.net.cut.store(true, SeqCst);
    let mut idle = TcpStream::connect(("127.0.0.1", l)).unwrap();
    idle.write_all(b"make the client notice").unwrap();
    sleep(ms(8000));
    w.net.cut.store(false, SeqCst);
    wait_for("a reconnect", 20, || w.connections() > before);
    sleep(ms(1000));
    check();
}

#[test]
fn garbage_packets_do_not_disturb_the_server() {
    let w = World::new();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    for i in 0..5000 {
        let mut d = noise(1200);
        if i % 2 == 0 {
            // Looks like a QUIC v1 Initial.
            d[..5].copy_from_slice(&[0xc3, 0, 0, 0, 1]);
        }
        s.send_to(&d, ("127.0.0.1", w.port)).unwrap();
    }
    assert_eq!(ok(w.run("echo fine")), "fine\n");
}

#[test]
fn copies_files_and_directories() {
    use std::os::unix::fs::PermissionsExt;
    let w = World::new();
    let (local, far) = (w.dir.join("local"), w.dir.join("far it's"));
    fs::create_dir_all(local.join("tree/sub")).unwrap();
    fs::create_dir_all(&far).unwrap();
    let data = noise(5 << 20);
    fs::write(local.join("big"), &data).unwrap();
    fs::set_permissions(local.join("big"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::write(local.join("tree/sub/x"), "deep").unwrap();
    let copy = |paths: &[&str]| {
        let mut args = vec!["--copy"];
        args.extend(paths);
        w.rssh(&args).output().unwrap()
    };
    let s = |p: &PathBuf| p.to_str().unwrap().to_owned();
    let there = format!("127.0.0.1:{}", s(&far));
    w.net.loss.store(3, SeqCst);
    // Into an existing directory, and to a name of its own.
    ok(copy(&[&s(&local.join("big")), &s(&local.join("tree")), &there]));
    assert!(fs::read(far.join("big")).unwrap() == data);
    assert_eq!(fs::metadata(far.join("big")).unwrap().permissions().mode() & 0o777, 0o750);
    assert_eq!(fs::read_to_string(far.join("tree/sub/x")).unwrap(), "deep");
    let back = w.dir.join("back");
    fs::create_dir(&back).unwrap();
    ok(copy(&[&format!("{there}/big"), &format!("{there}/tree"), &s(&back)]));
    assert!(fs::read(back.join("big")).unwrap() == data);
    assert!(fs::metadata(back.join("big")).unwrap().permissions().mode() & 0o100 != 0);
    assert_eq!(fs::read_to_string(back.join("tree/sub/x")).unwrap(), "deep");
    // Failures say so and leave nothing behind.
    let o = copy(&[&format!("{there}/missing"), &s(&back)]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("cannot read"), "{o:?}");
    let o = copy(&[&s(&local.join("big")), "127.0.0.1:/nonexistent/dir/big"]);
    assert!(!o.status.success());
    assert_eq!(fs::read_dir(&back).unwrap().count(), 2);
}

#[test]
fn an_interrupted_upload_leaves_no_file() {
    let w = World::new();
    let (from, to) = (w.dir.join("from"), w.dir.join("to"));
    fs::File::create(&from).unwrap().set_len(4 << 30).unwrap();
    let to_spec = format!("127.0.0.1:{}", to.display());
    let mut c = w.rssh(&["--no-compress", "--copy", from.to_str().unwrap(), &to_spec]).spawn().unwrap();
    wait_for("the upload to start", 10, || w.dir.join("to.rssh-part").exists());
    unsafe { libc::kill(c.id() as i32, libc::SIGTERM) };
    assert!(!c.wait().unwrap().success());
    sleep(ms(1000));
    assert!(!to.exists());
}

#[test]
fn config_file_and_socks_proxy() {
    let w = World::new();
    let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let config = format!("Host box\n HostName 127.0.0.1\n Port {}\n DynamicForward {free}\n", w.port);
    fs::write(w.dir.join("client/config"), config).unwrap();
    let plain = || World::command(&w.dir, "client");
    assert_eq!(ok(plain().args(["box", "echo hi"]).output().unwrap()), "hi\n");
    let _c = KillOnDrop(plain().args(["-N", "box"]).spawn().unwrap());

    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = web.local_addr().unwrap().port();
    thread::spawn(move || web.incoming().for_each(|s| s.unwrap().write_all(b"hello").unwrap()));
    wait_for("the proxy", 10, || TcpStream::connect(("127.0.0.1", free)).is_ok());
    let ask = |port: u16| {
        let mut s = TcpStream::connect(("127.0.0.1", free)).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut r = [0; 2];
        s.read_exact(&mut r).unwrap();
        assert_eq!(r, [5, 0]);
        let mut req = vec![5, 1, 0, 3, 9];
        req.extend(b"127.0.0.1");
        req.extend(port.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut r = [0; 10];
        s.read_exact(&mut r).unwrap();
        let mut rest = String::new();
        let _ = s.read_to_string(&mut rest);
        (r[1], rest)
    };
    assert_eq!(ask(port), (0, "hello".into()));
    assert_eq!(ask(1).0, 5);
}

/// Packets the client sent while `typed` ran: how many of each size, and the
/// longest gap between them.
fn traffic(w: &World, typed: impl FnOnce()) -> (std::collections::BTreeMap<usize, usize>, Duration) {
    w.net.up.lock().unwrap().clear();
    typed();
    let up = w.net.up.lock().unwrap();
    let mut sizes = std::collections::BTreeMap::new();
    up.iter().for_each(|p| *sizes.entry(p.1).or_default() += 1);
    (sizes, up.windows(2).map(|p| p[1].0 - p[0].0).max().unwrap_or_default())
}

#[test]
fn hidden_typing_looks_the_same_whatever_is_typed() {
    let w = World::new();
    let mut t = Terminal::shell(&w, &["--hide-typing"]);
    t.send("x"); // Start the beat.
    sleep(ms(300));
    let mut watch = |keys: &[u64]| {
        let (sizes, gap) = traffic(&w, || {
            for k in keys {
                t.send("a");
                sleep(ms(*k));
            }
        });
        // Nearly all packets are of one size, sent without a break.
        let total: usize = sizes.values().sum();
        println!("{sizes:?}, longest gap {gap:?}");
        assert!(gap < ms(120), "gap of {gap:?} for {keys:?}");
        total
    };
    let steady = watch(&[200; 5]) as f64;
    let bursts = watch(&[30, 30, 30, 30, 880]) as f64;
    assert!((0.7..1.4).contains(&(steady / bursts)), "{steady} and {bursts} packets");
    t.expect("xaaaaaaaaaa", 3);
    // It stops by itself, and does not get in the way of real output.
    t.send("\rseq 5000; echo end-$((1+1))\r");
    t.expect("end-2", 5);
    sleep(ms(2500));
    let (sizes, _) = traffic(&w, || sleep(ms(1000)));
    assert!(sizes.values().sum::<usize>() <= 2, "{sizes:?}");
}

/// The command writes everything before it reads anything. Its output can only
/// go on if the server hears that we received some, and that news travels
/// behind the input that nobody is reading yet.
#[test]
fn unread_input_does_not_hold_up_output() {
    let w = World::new();
    let cmd = "dd if=/dev/zero bs=1000000 count=40 2> /dev/null; cat";
    let data = vec![1; 20 << 20];
    let (feed, mut c, read) = through(w.rssh(&["127.0.0.1", cmd]), data.clone());
    wait_for("all the output", 60, || read.is_finished());
    let out = read.join().unwrap();
    assert_eq!(out.len(), 40_000_000 + data.len());
    assert!(out[..40_000_000].iter().all(|b| *b == 0) && out[40_000_000..] == data);
    feed.join().unwrap();
    assert!(c.wait().unwrap().success());
}

#[test]
fn a_command_that_ignores_its_input_does_not_block_us() {
    let w = World::new();
    let cmd = "exec 0<&-; sleep 1; echo bye";
    let mut c = w.rssh(&["127.0.0.1", cmd]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let (mut i, mut o) = (c.stdin.take().unwrap(), c.stdout.take().unwrap());
    thread::spawn(move || i.write_all(&vec![0; 40 << 20]));
    let mut out = String::new();
    o.read_to_string(&mut out).unwrap();
    assert_eq!(out, "bye\n");
    assert!(c.wait().unwrap().success());
}
