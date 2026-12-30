//! The client: connects, runs one session, and keeps that session going
//! across lost connections.

mod forward;
pub mod tty;

pub use forward::Forward;

use crate::{
    codec::{Packer, Unpacker},
    keys::{self, Identity, PubKey},
    term::Scanner,
    transport::{self, Dial},
    wire::{
        self, Dec, Enc, MAX_DATA, MAX_FRAME, Pty, Request, SessionId, c2s, close, frame, read_frame, read_reply, s2c,
    },
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use std::{
    io::{Read, Write},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::BufReader,
    signal::unix::{SignalKind, signal},
    sync::{Notify, mpsc, watch},
};

/// Input kept until the server confirms it.
const INPUT_CAP: usize = 4 << 20;
/// Confirm output this often: often enough on a terminal for the server to
/// notice a slow link, rarely enough otherwise to cost nothing.
const ACK_TERMINAL: u64 = 4 * 1024;
const ACK_COMMAND: u64 = 256 * 1024;
/// Give up on a connection that has not answered for this long.
const SILENCE: Duration = Duration::from_secs(5);

pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub identity: Identity,
    pub known_hosts: PathBuf,
    /// Trust a new host without asking.
    pub accept_new: bool,
    /// Require this host key fingerprint, for scripts and first contact.
    pub fingerprint: Option<String>,
    pub remote_forwards: bool,
    pub connect_timeout: Duration,
}

impl Target {
    fn name(&self) -> String {
        format!("[{}]:{}", self.host.to_lowercase(), self.port)
    }

    /// Decide what to do about a host key that is not in `known_hosts`.
    async fn trust(&self, key: PubKey) -> Result<()> {
        let (name, print) = (self.name(), keys::fingerprint(&key));
        if let Some(known) = keys::known_host(&self.known_hosts, &name)? {
            bail!(Fatal(format!(
                "HOST KEY MISMATCH for {name}\n  expected {}\n  got      {print}\n\
                 Someone may be intercepting this connection, or the server was reinstalled.\n\
                 If you are sure, remove its line from {}.",
                keys::fingerprint(&known),
                self.known_hosts.display()
            )));
        }
        let trusted = match &self.fingerprint {
            Some(f) if *f == print => true,
            Some(f) => bail!(Fatal(format!("host key is {print}, not {f}"))),
            None if self.accept_new => true,
            None => {
                let q = format!(
                    "{name} is a new host. Its key fingerprint is\n  {print}\n\
                     Compare it with `rsshd fingerprint` on the server. Trust it? (yes/no) "
                );
                let answer = tokio::task::spawn_blocking(move || tty::prompt(&q)).await?;
                answer.map_err(|e| {
                    Fatal(format!("{name} is a new host with key {print}; use --fingerprint to trust it ({e})"))
                })? == "yes"
            }
        };
        if !trusted {
            bail!(Fatal("host key not trusted".into()));
        }
        keys::add_known_host(&self.known_hosts, &name, &key)
    }

    async fn try_connect(&self, timeout: Duration) -> Result<(Endpoint, Connection)> {
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((self.host.as_str(), self.port))
            .await
            .with_context(|| format!("cannot resolve {}", self.host))?
            .collect();
        let mut last = anyhow!("{} has no addresses", self.host);
        for addr in addrs {
            loop {
                let known = keys::known_host(&self.known_hosts, &self.name())?;
                if let (Some(k), Some(f)) = (&known, &self.fingerprint) {
                    ensure!(keys::fingerprint(k) == *f, Fatal(format!("known host key does not match {f}")));
                }
                let dial = transport::dial(addr, &self.identity, known, self.remote_forwards);
                match tokio::time::timeout(timeout, dial).await {
                    Ok(Ok(Dial::Connected(e, c))) => return Ok((e, c)),
                    Ok(Ok(Dial::Untrusted(key))) => self.trust(key).await?,
                    Ok(Err(e)) => {
                        last = e.context(format!("cannot connect to {addr}"));
                        break;
                    }
                    Err(_) => {
                        last = anyhow!("no answer from {addr} (is rsshd running, and is UDP port {} open?)", self.port);
                        break;
                    }
                }
            }
        }
        Err(last)
    }

    pub async fn connect(&self) -> Result<(Endpoint, Connection)> {
        self.try_connect(self.connect_timeout).await
    }

    /// Send a request that has a single reply.
    pub async fn ask(&self, request: Request) -> Result<Vec<u8>> {
        let (endpoint, conn) = self.connect().await?;
        let r = async {
            let (mut send, mut recv) = conn.open_bi().await?;
            send.write_all(&request.encode()).await?;
            read_reply(&mut recv).await
        }
        .await;
        let r = r.map_err(|e| explain(&conn, e));
        finish(&endpoint, &conn, close::DONE).await;
        r?.map_err(|e| anyhow!(e))
    }
}

/// An error that reconnecting cannot fix.
#[derive(Debug)]
struct Fatal(String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Fatal {}

/// QUIC's code for the TLS alert `access_denied`.
const ACCESS_DENIED: u64 = 0x100 + 49;

/// Turn a refused client key, which QUIC reports as a bare TLS alert, into
/// something a person can act on.
fn explain(conn: &Connection, e: anyhow::Error) -> anyhow::Error {
    use quinn::ConnectionError::*;
    match conn.close_reason() {
        Some(ConnectionClosed(c)) if u64::from(c.error_code) == ACCESS_DENIED => {
            Fatal("the server does not accept this key; add it there with `rsshd authorize`".into()).into()
        }
        Some(ApplicationClosed(c)) if c.error_code == close::UNAUTHORIZED.into() => {
            Fatal("the server no longer accepts this key".into()).into()
        }
        Some(r) => anyhow!(r),
        None => e,
    }
}

/// Close, giving the packet that says so a moment to leave.
async fn finish(endpoint: &Endpoint, conn: &Connection, code: u32) {
    conn.close(code.into(), b"");
    let _ = tokio::time::timeout(Duration::from_millis(20), endpoint.wait_idle()).await;
}

pub enum What {
    Run {
        command: String,
        pty: bool,
        lossless: bool,
    },
    Attach(SessionId),
    /// Only forward ports.
    Nothing,
}

pub struct Options {
    pub what: What,
    pub compress: bool,
    pub escapes: bool,
    pub forwards: Vec<Forward>,
    /// Stop trying to reconnect after this long. A terminal never stops.
    pub give_up: Duration,
}

/// Input typed or piped in, held until the server confirms it.
#[derive(Default)]
struct Input {
    data: std::collections::VecDeque<u8>,
    /// Stream offset of `data[0]`.
    base: u64,
    eof: bool,
    resized: bool,
}

struct Shared {
    input: Mutex<Input>,
    changed: Notify,
    space: Notify,
    /// Output handed to the terminal, in stream offsets.
    written: AtomicU64,
    /// Confirm the latest output without waiting for more.
    ack_now: AtomicBool,
}

impl Shared {
    /// Drop input the server has received.
    fn confirm(&self, off: u64) -> Result<()> {
        let mut i = self.input();
        let n = off.saturating_sub(i.base) as usize;
        ensure!(n <= i.data.len(), Fatal("server confirmed input that was never sent".into()));
        i.data.drain(..n);
        i.base += n as u64;
        self.space.notify_waiters();
        Ok(())
    }

    fn input(&self) -> MutexGuard<'_, Input> {
        self.input.lock().unwrap()
    }
}

enum Out {
    Bytes {
        stderr: bool,
        data: Vec<u8>,
        end: u64,
        ack: bool,
    },
    /// Something we draw ourselves.
    Notice(Vec<u8>),
    Flush(tokio::sync::oneshot::Sender<()>),
}

/// Writes output on its own thread, so a stalled terminal cannot hold up
/// input. Stops at the first error, which the session sees as a closed channel.
fn writer(shared: Arc<Shared>, modes: Arc<Mutex<Scanner>>) -> mpsc::Sender<Out> {
    let (tx, mut rx) = mpsc::channel(16);
    std::thread::spawn(move || {
        let write = |stderr: bool, data: &[u8]| {
            if stderr {
                std::io::stderr().write_all(data)
            } else {
                let mut o = std::io::stdout().lock();
                o.write_all(data).and_then(|()| o.flush())
            }
        };
        while let Some(out) = rx.blocking_recv() {
            let r = match out {
                Out::Bytes { stderr, data, end, ack } => {
                    modes.lock().unwrap().scan(&data);
                    let r = write(stderr, &data);
                    shared.written.store(end, Ordering::Release);
                    shared.ack_now.fetch_or(ack, Ordering::AcqRel);
                    shared.changed.notify_waiters();
                    r
                }
                Out::Notice(data) => write(false, &data),
                Out::Flush(done) => {
                    let _ = done.send(());
                    Ok(())
                }
            };
            if r.is_err() {
                return;
            }
        }
    });
    tx
}

fn stdin_reader() -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel(4);
    std::thread::spawn(move || {
        let mut buf = vec![0; MAX_DATA];
        loop {
            match std::io::stdin().read(&mut buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Ok(n @ 1..) if tx.blocking_send(buf[..n].to_vec()).is_ok() => {}
                _ => return,
            }
        }
    });
    rx
}

enum End {
    Exit(i32),
    Quit(u32, i32),
    Lost(anyhow::Error),
}

struct Client {
    target: Arc<Target>,
    opts: Options,
    id: SessionId,
    pty: bool,
    /// The server has confirmed the session exists.
    started: bool,
    /// We have tried to open it at least once.
    attempted: bool,
    /// This is a new client taking over an existing session.
    adopting: bool,
    /// Output received, in stream offsets; `None` until a new client attached
    /// to an old session has been sent its screen.
    received: Option<u64>,
    redraw: bool,
    /// We quit while the server could not be told.
    unreachable: bool,
    shared: Arc<Shared>,
    out: mpsc::Sender<Out>,
}

/// Run a session to completion and return its exit status.
pub async fn run(target: Target, opts: Options) -> Result<i32> {
    let target = Arc::new(target);
    let shared = Arc::new(Shared {
        input: Mutex::default(),
        changed: Notify::new(),
        space: Notify::new(),
        written: AtomicU64::new(0),
        ack_now: AtomicBool::new(false),
    });
    let modes = Arc::new(Mutex::new(Scanner::default()));
    let (id, pty, received) = match &opts.what {
        What::Run { pty, .. } => (wire::random_id(), *pty, Some(0)),
        What::Attach(id) => (*id, true, None),
        What::Nothing => ([0; 16], false, None),
    };
    let first = target.connect().await?;
    let mut client = Client {
        target,
        opts,
        id,
        pty,
        started: received.is_none(),
        attempted: false,
        adopting: received.is_none(),
        received,
        redraw: false,
        unreachable: false,
        out: writer(shared.clone(), modes.clone()),
        shared,
    };
    if pty && tty::interactive() {
        tty::raw_mode();
    }
    let result = client.main_loop(first).await;
    // Let everything received reach the terminal first.
    let (tx, rx) = tokio::sync::oneshot::channel();
    if client.out.send(Out::Flush(tx)).await.is_ok() {
        let _ = rx.await;
    }
    if pty && !matches!(result, Ok((_, true))) {
        let _ = std::io::stdout().write_all(&modes.lock().unwrap().restore());
        let _ = std::io::stdout().flush();
    }
    tty::restore();
    if client.unreachable && client.started && client.pty {
        eprintln!("\nrssh: the session is still on the server; return to it with --attach {}", wire::hex(&client.id));
    }
    Ok(result?.0)
}

impl Client {
    /// Returns the exit status, and whether the remote command ended by itself.
    async fn main_loop(&mut self, first: (Endpoint, Connection)) -> Result<(i32, bool)> {
        let (current, watcher) = watch::channel(None);
        forward::start(&self.opts.forwards, watcher).await?;

        // Local commands and signals end the session from outside.
        let (quit_tx, mut quit) = mpsc::channel::<(u32, i32)>(1);
        self.watch_signals(quit_tx.clone())?;
        if !matches!(self.opts.what, What::Nothing) {
            tokio::spawn(read_input(
                self.shared.clone(),
                self.out.clone(),
                quit_tx,
                self.opts.escapes && self.pty && tty::interactive(),
            ));
        }

        let mut link = Some(first);
        loop {
            let (endpoint, conn) = match link.take() {
                Some(l) => l,
                None => tokio::select! {
                    r = self.reconnect() => r?,
                    // The server is out of reach, so it cannot be told. It
                    // will drop the session when it stops waiting.
                    Some((_, status)) = quit.recv() => {
                        self.unreachable = true;
                        return Ok((status, false));
                    }
                },
            };
            current.send_replace(Some(conn.clone()));
            let end = tokio::select! {
                e = self.attachment(&conn) => e.unwrap_or_else(End::Lost),
                e = watchdog(&conn) => End::Lost(e),
                Some((code, status)) = quit.recv() => End::Quit(code, status),
            };
            match end {
                End::Exit(status) => {
                    finish(&endpoint, &conn, close::DONE).await;
                    return Ok((status, true));
                }
                End::Quit(code, status) => {
                    if code == close::HANGUP {
                        // The close packet may get lost; a request will not.
                        let _ = tokio::time::timeout(Duration::from_secs(1), self.kill(&conn)).await;
                    }
                    finish(&endpoint, &conn, code).await;
                    return Ok((status, false));
                }
                End::Lost(e) => {
                    let e = explain(&conn, e);
                    if e.is::<Fatal>() {
                        finish(&endpoint, &conn, close::DETACH).await;
                        return Err(e);
                    }
                    conn.close(close::DETACH.into(), b"");
                    current.send_replace(None);
                }
            }
        }
    }

    async fn kill(&self, conn: &Connection) -> Result<()> {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&Request::Kill { id: self.id }.encode()).await?;
        read_reply(&mut recv).await?.map_err(|e| anyhow!(e))?;
        Ok(())
    }

    fn watch_signals(&self, quit: mpsc::Sender<(u32, i32)>) -> Result<()> {
        // In raw mode Ctrl-C is just input; as a signal, someone means us.
        for (kind, status) in
            [(SignalKind::interrupt(), 130), (SignalKind::terminate(), 143), (SignalKind::hangup(), 129)]
        {
            let (mut s, quit) = (signal(kind)?, quit.clone());
            tokio::spawn(async move {
                s.recv().await;
                let _ = quit.send((close::HANGUP, status)).await;
            });
        }
        if self.pty {
            let (mut s, shared) = (signal(SignalKind::window_change())?, self.shared.clone());
            tokio::spawn(async move {
                while s.recv().await.is_some() {
                    shared.input().resized = true;
                    shared.changed.notify_waiters();
                }
            });
        }
        Ok(())
    }

    async fn notice(&mut self, text: &str) {
        if self.pty {
            // Inverse text on the top line; the server repaints it later.
            let s = format!("\x1b7\x1b[1;1H\x1b[0;7m rssh: {text} \x1b[0m\x1b[K\x1b8");
            let _ = self.out.try_send(Out::Notice(s.into_bytes()));
            self.redraw = true;
        } else {
            eprintln!("rssh: {text}");
        }
    }

    async fn reconnect(&mut self) -> Result<(Endpoint, Connection)> {
        let start = Instant::now();
        for attempt in 0u32.. {
            let begun = Instant::now();
            // Say nothing about gaps too short to notice.
            if attempt > 0 && (self.pty || attempt == 1) {
                let secs = start.elapsed().as_secs();
                let hint = if self.pty && self.opts.escapes { "; Enter ~ . to quit" } else { "" };
                self.notice(&format!("connection lost {secs}s ago, reconnecting{hint}")).await;
            }
            let timeout = Duration::from_secs([2, 3, 5, 10][attempt.min(3) as usize]);
            match self.target.try_connect(timeout).await {
                Ok(link) => return Ok(link),
                Err(e) if e.is::<Fatal>() => return Err(e),
                Err(e) if !self.pty && start.elapsed() > self.opts.give_up => {
                    return Err(e.context("connection lost, and could not reconnect"));
                }
                Err(_) => tokio::time::sleep(Duration::from_secs(1).saturating_sub(begun.elapsed())).await,
            }
        }
        unreachable!("the loop above only returns")
    }

    fn request(&self) -> Request {
        let (cols, rows) = tty::size();
        let compress = self.opts.compress;
        if let (false, What::Run { command, lossless, .. }) = (self.started, &self.opts.what) {
            let env = std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .filter(|(k, _)| k == "LANG" || k == "COLORTERM" || k.starts_with("LC_"))
                .take(64)
                .collect();
            let term = std::env::var("TERM").unwrap_or_else(|_| "dumb".into());
            return Request::Open {
                id: self.id,
                user: self.target.user.clone(),
                command: command.clone(),
                pty: self.pty.then_some(Pty { term, cols, rows }),
                lossless: *lossless,
                compress,
                env,
            };
        }
        Request::Resume { id: self.id, received: self.received, redraw: self.redraw, compress, cols, rows }
    }

    /// Drive the session over one connection.
    async fn attachment(&mut self, conn: &Connection) -> Result<End> {
        let forwards = self.opts.forwards.clone();
        let incoming = forward::incoming(&forwards, conn);
        if let What::Nothing = self.opts.what {
            incoming.await?;
            return Ok(End::Lost(anyhow!("connection closed")));
        }
        let (send, recv) = conn.open_bi().await?;
        let mut recv = BufReader::with_capacity(64 * 1024, recv);
        let request = self.request();
        self.shared.input().resized = false;

        // On the very first attempt nothing can have been received yet, so
        // input may follow the request at once and save a round trip. After
        // that, wait for the server to say where to continue from.
        let first = !self.started && !std::mem::replace(&mut self.attempted, true);
        let (from_tx, from_rx) = watch::channel(first.then_some(0));
        let ack_every = if self.pty { ACK_TERMINAL } else { ACK_COMMAND };
        let sending = send_loop(
            self.shared.clone(),
            send,
            request,
            from_rx,
            self.opts.compress,
            ack_every,
            self.received.unwrap_or(0),
        );
        tokio::select! {
            r = self.recv_loop(&mut recv, from_tx) => r,
            Err(e) = sending => Err(e),
            Err(e) = incoming => Err(e),
        }
    }

    async fn recv_loop(&mut self, recv: &mut BufReader<RecvStream>, from: watch::Sender<Option<u64>>) -> Result<End> {
        let body = read_reply(recv).await?.map_err(Fatal)?;
        let input_off = Dec(&body).var()?;
        if std::mem::take(&mut self.adopting) {
            // Someone else typed what came before; ours starts here.
            self.shared.input().base = input_off;
        } else {
            self.shared.confirm(input_off)?;
        }
        self.started = true;
        from.send_replace(Some(input_off));

        let mut unpacker = Unpacker::new()?;
        loop {
            let (kind, body) = read_frame(recv).await?;
            let (stderr, data) = match kind {
                s2c::STDOUT | s2c::STDERR => (kind == s2c::STDERR, body),
                s2c::STDOUT_Z | s2c::STDERR_Z => (kind == s2c::STDERR_Z, unpacker.unpack(&body, MAX_DATA)?),
                s2c::SNAPSHOT => {
                    let mut d = Dec(&body);
                    let end = d.var()?;
                    let data = unpacker.unpack(d.0, MAX_FRAME)?;
                    self.received = Some(end);
                    self.redraw = false;
                    if self.out.send(Out::Bytes { stderr: false, data, end, ack: true }).await.is_err() {
                        return Ok(End::Quit(close::HANGUP, 141));
                    }
                    continue;
                }
                s2c::ACK => {
                    self.shared.confirm(Dec(&body).var()?)?;
                    continue;
                }
                s2c::EXIT => {
                    let mut d = Dec(&body);
                    let (code, signal) = (d.var()? as i32, d.var()? as i32);
                    return Ok(End::Exit(if signal > 0 { 128 + signal } else { code }));
                }
                s2c::REPLACED => bail!(Fatal("the session was ended, or attached from elsewhere".into())),
                k => bail!(Fatal(format!("server sent unknown frame type {k}"))),
            };
            let end = self.received.unwrap_or(0) + data.len() as u64;
            self.received = Some(end);
            if self.out.send(Out::Bytes { stderr, data, end, ack: false }).await.is_err() {
                // Nobody is reading our output, as in `rssh host yes | head`.
                return Ok(End::Quit(close::HANGUP, 141));
            }
        }
    }
}

/// Send the request, then input, acknowledgements and window sizes.
async fn send_loop(
    shared: Arc<Shared>,
    mut send: SendStream,
    request: Request,
    mut from: watch::Receiver<Option<u64>>,
    compress: bool,
    ack_every: u64,
    mut acked: u64,
) -> Result<()> {
    send.write_all(&request.encode()).await?;
    let mut pos = from.wait_for(|f| f.is_some()).await?.expect("waited for it");
    let mut packer = Packer::new(compress)?;
    let mut eof_sent = false;
    loop {
        let changed = shared.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();

        let written = shared.written.load(Ordering::Acquire);
        let ack_now = shared.ack_now.swap(false, Ordering::AcqRel);
        let mut out = Vec::new();
        if written > acked && (ack_now || written - acked >= ack_every) {
            acked = written;
            let mut e = Enc::default();
            e.var(written);
            out.extend(frame(c2s::ACK, &e.0));
        }
        let data = {
            let mut i = shared.input();
            if std::mem::take(&mut i.resized) {
                let (cols, rows) = tty::size();
                let mut e = Enc::default();
                e.var(cols as u64).var(rows as u64);
                out.extend(frame(c2s::RESIZE, &e.0));
            }
            let skip = pos.checked_sub(i.base).context("server lost input it had confirmed")? as usize;
            let n = i.data.len().saturating_sub(skip).min(MAX_DATA);
            if n == 0 && i.eof && !eof_sent {
                eof_sent = true;
                out.extend(frame(c2s::EOF, &[]));
            }
            i.data.range(skip..skip + n).copied().collect::<Vec<u8>>()
        };
        if !data.is_empty() {
            pos += data.len() as u64;
            out.extend(match packer.pack(&data)? {
                Some(z) => frame(c2s::DATA_Z, &z),
                None => frame(c2s::DATA, &data),
            });
        }
        if out.is_empty() {
            changed.await;
        } else {
            send.write_all(&out).await?;
        }
    }
}

/// Move local input into the shared buffer, acting on `~` escapes.
async fn read_input(shared: Arc<Shared>, out: mpsc::Sender<Out>, quit: mpsc::Sender<(u32, i32)>, escapes: bool) {
    let mut stdin = stdin_reader();
    let mut filter = tty::Escapes::default();
    while let Some(chunk) = stdin.recv().await {
        let (data, command) = if escapes { filter.filter(&chunk) } else { (chunk, None) };
        loop {
            let space = shared.space.notified();
            tokio::pin!(space);
            space.as_mut().enable();
            if shared.input().data.len() < INPUT_CAP {
                break;
            }
            space.await;
        }
        shared.input().data.extend(data);
        shared.changed.notify_waiters();
        match command {
            Some(tty::Command::Quit) => _ = quit.send((close::HANGUP, 255)).await,
            Some(tty::Command::Detach) => _ = quit.send((close::DETACH, 0)).await,
            Some(tty::Command::Help) => {
                let help = "\r\n~.  end the session\r\n~d  detach, leaving it running\r\n~~  send a ~\r\n";
                let _ = out.send(Out::Notice(help.into())).await;
            }
            None => {}
        }
    }
    shared.input().eof = true;
    shared.changed.notify_waiters();
}

/// Resolves once the server has left something unanswered for too long. Far
/// quicker than QUIC's own timeout, and safe because a session loses nothing
/// by reconnecting.
async fn watchdog(conn: &Connection) -> anyhow::Error {
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let (mut heard, mut asked_then) = (0, 0);
    let mut waiting: Option<Instant> = None;
    loop {
        tick.tick().await;
        let s = conn.stats();
        // Only these oblige the peer to reply; a bare acknowledgement does not.
        // Probes, which QUIC repeats while it waits, are the last two.
        let asked = s.frame_tx.stream + s.frame_tx.ping + s.frame_tx.immediate_ack;
        if s.udp_rx.datagrams != heard {
            (heard, asked_then, waiting) = (s.udp_rx.datagrams, asked, None);
        } else if asked != asked_then {
            let since = *waiting.get_or_insert_with(Instant::now);
            if since.elapsed() > SILENCE {
                return anyhow!("server stopped responding");
            }
        }
    }
}
