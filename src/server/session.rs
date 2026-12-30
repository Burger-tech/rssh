//! A session is a running command plus everything needed to resume it: the
//! output the client has not confirmed, how much input has arrived, and, for
//! terminals, a model of the screen. It outlives any one connection.

use super::process::{self, Io, Spawned, Spec, pty_read, pty_write};
use crate::{
    codec::{Packer, Unpacker},
    keys::PubKey,
    term::Term,
    wire::{COVER_DATA, Dec, Enc, INPUT_WINDOW, MAX_DATA, SessionId, c2s, frame, pad, read_frame, s2c},
};
use anyhow::{Result, bail, ensure};
use std::{
    collections::VecDeque,
    os::fd::OwnedFd,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, unix::AsyncFd},
    sync::{Notify, mpsc},
};

/// Unconfirmed output kept per session. A lossless session stops reading from
/// the command when this is full; a terminal falls back to snapshots.
const LOG_CAP: u64 = 8 << 20;
/// A terminal is behind once this much output has waited this long.
const BEHIND_BYTES: u64 = 64 * 1024;
const BEHIND_TIME: Duration = Duration::from_secs(1);
/// While behind, repaint at most this often, until output slows to a trickle.
const REPAINT: Duration = Duration::from_millis(100);
const TRICKLE: u64 = 4096;
/// Bounds on terminal output in flight. See `Flight::acked`.
const WINDOW_MIN: u64 = 16 * 1024;
const WINDOW_START: u64 = 64 * 1024;
const WINDOW_MAX: u64 = 4 << 20;
/// Gather writes that land this close together into one packet.
const GATHER: Duration = Duration::from_millis(4);
/// Tell the client this often how much input the command has taken.
const INPUT_ACK: u64 = 64 * 1024;
/// How long a client's cover message keeps ours going.
const COVERED: Duration = Duration::from_millis(100);
const COVER_MAX: u64 = COVER_DATA as u64;

struct Chunk {
    start: u64,
    stderr: bool,
    data: Vec<u8>,
    at: Instant,
}

/// How much terminal output to have in flight. Sending more than the link
/// drains just builds a queue that Ctrl-C then has to wait behind, so back off
/// when confirmations slow down and grow while they do not.
struct Flight {
    /// Commands without a terminal have no Ctrl-C to keep responsive, so they
    /// leave pacing to QUIC and keep a fixed window.
    adaptive: bool,
    window: u64,
    /// The window, not a lack of output, is what stopped us sending.
    limited: bool,
    acked: u64,
    sent: VecDeque<(u64, Instant)>,
    fastest: Duration,
    last_cut: Instant,
}

impl Flight {
    fn new(at: u64, adaptive: bool) -> Self {
        let window = if adaptive { WINDOW_START } else { LOG_CAP };
        Self {
            adaptive,
            window,
            limited: false,
            acked: at,
            sent: VecDeque::new(),
            fastest: Duration::MAX,
            last_cut: Instant::now(),
        }
    }

    fn acked(&mut self, off: u64) {
        let mut newest = None;
        while self.sent.front().is_some_and(|(o, _)| *o <= off) {
            newest = self.sent.pop_front();
        }
        let progress = off.saturating_sub(self.acked);
        self.acked += progress;
        let Some((_, at)) = newest.filter(|_| self.adaptive) else { return };
        let took = at.elapsed();
        self.fastest = self.fastest.min(took);
        if took > self.fastest * 2 + Duration::from_millis(100) {
            if self.last_cut.elapsed() > took {
                self.window = (self.window / 2).max(WINDOW_MIN);
                self.last_cut = Instant::now();
            }
        } else if std::mem::take(&mut self.limited) {
            self.window = (self.window + progress).min(WINDOW_MAX);
        }
    }
}

struct Inner {
    log: VecDeque<Chunk>,
    /// Offset of the first byte still in `log`, and of the end of all output.
    base: u64,
    end: u64,
    /// How far the current attachment has been sent.
    pos: u64,
    flight: Flight,
    term: Option<Term>,
    /// The client is behind: repaint periodically and drop raw output.
    flooded: bool,
    /// The next thing sent must be a snapshot, because `pos` was skipped to.
    repaint: bool,
    /// Send a snapshot once caught up, to repair a screen the client drew on.
    redraw: bool,
    /// The client is hiding its typing: until when small output waits for its
    /// next message, and whether that has come.
    covered: Option<Instant>,
    cover_due: bool,

    master: Option<Arc<AsyncFd<OwnedFd>>>,
    input: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Input received; taken by the command; and reported to the client as
    /// taken.
    input_off: u64,
    input_taken: u64,
    input_acked: u64,

    /// Bumped by each attachment; an older one that notices must stop.
    generation: u64,
    detached: Option<Instant>,
    exit: Option<(i32, i32)>,
    closed: bool,
}

pub struct Session {
    pub id: SessionId,
    pub owner: PubKey,
    /// Started under a `command=` restriction.
    pub forced: bool,
    pub command: String,
    pub started: SystemTime,
    pub is_pty: bool,
    lossless: bool,
    pid: i32,
    inner: Mutex<Inner>,
    /// Something for the sender to look at.
    changed: Notify,
    /// Room in the log again.
    space: Notify,
    ended: Notify,
}

impl Session {
    pub fn start(id: SessionId, owner: PubKey, spec: &Spec, lossless: bool) -> Result<Arc<Self>> {
        let Spawned { mut child, pid, io } = process::spawn(spec)?;
        let master = match &io {
            Io::Pty(m) => Some(m.clone()),
            Io::Pipes { .. } => None,
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let is_pty = master.is_some();
        let session = Arc::new(Self {
            id,
            owner,
            forced: spec.original.is_some(),
            command: spec.command.to_owned(),
            started: SystemTime::now(),
            is_pty,
            lossless: lossless || !is_pty,
            pid,
            inner: Mutex::new(Inner {
                log: VecDeque::new(),
                base: 0,
                end: 0,
                pos: 0,
                flight: Flight::new(0, is_pty),
                term: spec.pty.map(|p| Term::new(p.rows, p.cols)),
                flooded: false,
                repaint: false,
                redraw: false,
                covered: None,
                cover_due: false,
                master,
                input: Some(tx),
                input_off: 0,
                input_taken: 0,
                input_acked: 0,
                generation: 0,
                detached: Some(Instant::now()),
                exit: None,
                closed: false,
            }),
            changed: Notify::new(),
            space: Notify::new(),
            ended: Notify::new(),
        });

        let mut readers = tokio::task::JoinSet::new();
        match io {
            Io::Pty(m) => {
                readers.spawn(session.clone().read_pty(m.clone()));
                tokio::spawn(session.clone().feed(rx, async move |d: &[u8]| pty_write(&m, d).await));
            }
            Io::Pipes { mut stdin, stdout, stderr } => {
                readers.spawn(session.clone().read_pipe(stdout, false));
                readers.spawn(session.clone().read_pipe(stderr, true));
                tokio::spawn(session.clone().feed(rx, async move |d: &[u8]| stdin.write_all(d).await));
            }
        }
        let s = session.clone();
        tokio::spawn(async move {
            let status = child.wait().await;
            s.drain(&mut readers).await;
            use std::os::unix::process::ExitStatusExt;
            let exit = status.map_or((255, 0), |st| (st.code().unwrap_or(0), st.signal().unwrap_or(0)));
            s.lock().exit = Some(exit);
            s.changed.notify_waiters();
        });
        Ok(session)
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait for the output to end. With pipes that means end of file, as with
    /// ssh. A terminal may be held open by a background job forever, so there
    /// it means that the shell is gone and nothing more is arriving.
    async fn drain(&self, readers: &mut tokio::task::JoinSet<()>) {
        loop {
            let before = self.lock().end;
            tokio::select! {
                r = readers.join_next() => if r.is_none() { return },
                _ = tokio::time::sleep(Duration::from_millis(200)), if self.is_pty => {
                    let i = self.lock();
                    if i.closed || (i.end == before && !self.full(&i)) {
                        return readers.abort_all();
                    }
                }
            }
        }
    }

    fn full(&self, i: &Inner) -> bool {
        self.lossless && i.end - i.base >= LOG_CAP
    }

    /// Pass queued input to the command. Ending drops `write`, and with it our
    /// end of the pipe.
    async fn feed<F>(self: Arc<Self>, mut rx: mpsc::UnboundedReceiver<Vec<u8>>, mut write: F)
    where
        F: for<'a> AsyncFnMut(&'a [u8]) -> std::io::Result<()>,
    {
        let work = async {
            while let Some(d) = rx.recv().await {
                if write(&d).await.is_err() {
                    return self.refuse_input();
                }
                self.taken(d.len());
            }
        };
        tokio::select! { _ = work => {}, _ = self.until_closed() => {} }
    }

    async fn read_pty(self: Arc<Self>, fd: Arc<AsyncFd<OwnedFd>>) {
        let mut buf = vec![0; MAX_DATA];
        let read = async {
            while let Ok(n @ 1..) = pty_read(&fd, &mut buf).await {
                self.append(&buf[..n], false).await;
            }
        };
        tokio::select! { _ = read => {}, _ = self.until_closed() => {} }
    }

    async fn read_pipe(self: Arc<Self>, mut pipe: impl AsyncRead + Unpin, stderr: bool) {
        let mut buf = vec![0; MAX_DATA];
        let read = async {
            while let Ok(n @ 1..) = pipe.read(&mut buf).await {
                self.append(&buf[..n], stderr).await;
            }
        };
        tokio::select! { _ = read => {}, _ = self.until_closed() => {} }
    }

    async fn append(&self, data: &[u8], stderr: bool) {
        loop {
            let space = self.space.notified();
            tokio::pin!(space);
            space.as_mut().enable();
            {
                let mut i = self.lock();
                if !self.full(&i) {
                    i.append(data, stderr, self.lossless);
                    break;
                }
            }
            space.await;
        }
        self.changed.notify_waiters();
    }

    pub fn summary(&self) -> String {
        let i = self.lock();
        let state = match (&i.exit, &i.detached) {
            (Some(_), _) => "exited",
            (_, Some(_)) => "detached",
            _ => "attached",
        };
        let what = if self.command.is_empty() { "(shell)" } else { &self.command };
        let age = self.started.elapsed().unwrap_or_default().as_secs();
        format!("{}  {state:<8}  {:>3}h{:02}m  {what}", crate::wire::hex(&self.id), age / 3600, age / 60 % 60)
    }

    pub fn expired(&self, terminal: Duration, command: Duration) -> bool {
        let i = self.lock();
        let limit = if self.is_pty { terminal } else { command };
        i.closed || i.detached.is_some_and(|t| t.elapsed() > limit)
    }

    /// End the session: hang up on the command and release everything.
    pub fn close(&self) {
        {
            let mut i = self.lock();
            if std::mem::replace(&mut i.closed, true) {
                return;
            }
            i.input = None;
            i.master = None;
            i.generation += 1;
            // Once the child is reaped its pid may belong to someone else.
            if i.exit.is_none() {
                unsafe { libc::killpg(self.pid, libc::SIGHUP) };
            }
        }
        self.changed.notify_waiters();
        self.space.notify_waiters();
        self.ended.notify_waiters();
    }

    /// Resolves when the session is closed. Readers stop then, which drops the
    /// last handles to the terminal or pipes even if something still has the
    /// other end open.
    async fn until_closed(&self) {
        let ended = self.ended.notified();
        tokio::pin!(ended);
        ended.as_mut().enable();
        if !self.lock().closed {
            ended.await;
        }
    }

    fn resize(&self, cols: u16, rows: u16) {
        let mut i = self.lock();
        if let Some(t) = &mut i.term {
            t.resize(rows, cols);
        }
        if let Some(m) = &i.master {
            process::set_size(m, cols, rows);
        }
    }

    /// Take the session over, superseding any earlier attachment. Returns a
    /// token for `serve` and the amounts of input received and taken so far.
    pub fn attach(&self, received: Option<u64>, redraw: bool, size: Option<(u16, u16)>) -> Result<(u64, u64, u64)> {
        if let Some((cols, rows)) = size {
            self.resize(cols, rows);
        }
        let mut i = self.lock();
        ensure!(!i.closed, "session has ended");
        ensure!(self.is_pty || received.is_some(), "that session has no terminal to attach to");
        let have = received.unwrap_or(i.base);
        ensure!(have <= i.end, "client claims output that was never sent");
        ensure!(self.is_pty || have >= i.base, "output needed to resume is gone");
        i.generation += 1;
        i.detached = None;
        i.flooded = false;
        i.trim(have);
        // Without the bytes in between, or without a client screen to apply
        // them to, start over from a picture of the screen.
        let lost = have < i.base || received.is_none();
        if lost && i.term.is_some() {
            i.skip_to_end();
        } else {
            i.pos = have.max(i.base);
            i.repaint = false;
        }
        i.flight = Flight::new(i.pos, self.is_pty);
        i.input_acked = i.input_taken;
        i.redraw = redraw && i.term.is_some();
        let r = (i.generation, i.input_off, i.input_taken);
        drop(i);
        self.changed.notify_waiters();
        self.space.notify_waiters();
        Ok(r)
    }

    pub fn is_current(&self, generation: u64) -> bool {
        self.lock().generation == generation
    }

    /// Mark the session as waiting for its client, unless someone else has
    /// already taken over.
    pub fn detach(&self, generation: u64) {
        let mut i = self.lock();
        if i.generation == generation {
            i.generation += 1;
            i.detached = Some(Instant::now());
        }
    }

    /// Run one attachment. Returns `Ok` if another one took over or the session
    /// was closed, and an error if the connection failed.
    pub async fn serve(
        &self,
        generation: u64,
        send: &mut (impl AsyncWrite + Unpin),
        recv: &mut (impl AsyncRead + Unpin),
        compress: bool,
    ) -> Result<()> {
        tokio::select! {
            r = self.send_loop(generation, send, compress) => r,
            r = self.recv_loop(generation, recv) => r,
        }
    }

    async fn recv_loop(&self, generation: u64, recv: &mut (impl AsyncRead + Unpin)) -> Result<()> {
        let mut unpacker = Unpacker::new()?;
        loop {
            let (kind, body) = read_frame(recv).await?;
            let mut d = Dec(&body);
            match kind {
                c2s::DATA => {
                    ensure!(body.len() <= MAX_DATA, "oversized input frame");
                    self.input(generation, body).await?;
                }
                c2s::DATA_Z => self.input(generation, unpacker.unpack(&body, MAX_DATA)?).await?,
                c2s::EOF => {
                    let mut i = self.lock();
                    if i.generation == generation {
                        i.input = None;
                    }
                }
                c2s::RESIZE => self.resize(d.u16()?, d.u16()?),
                c2s::ACK => {
                    let off = d.var()?;
                    let mut i = self.lock();
                    if i.generation == generation {
                        ensure!(off <= i.pos, "client confirmed output that was never sent");
                        i.flight.acked(off);
                        i.trim(off);
                        drop(i);
                        self.space.notify_waiters();
                        self.changed.notify_waiters();
                    }
                }
                c2s::COVER => {
                    let mut i = self.lock();
                    if i.generation == generation && self.is_pty {
                        i.covered = Some(Instant::now() + COVERED);
                        i.cover_due = true;
                        drop(i);
                        self.changed.notify_waiters();
                    }
                }
                k => bail!("unknown frame type {k}"),
            }
        }
    }

    /// Queue input for the command. Counting and queueing happen together, so
    /// a connection that dies here can neither lose nor repeat any of it.
    async fn input(&self, generation: u64, data: Vec<u8>) -> Result<()> {
        {
            let mut i = self.lock();
            if i.generation == generation {
                let len = data.len() as u64;
                ensure!(i.input_off + len - i.input_taken <= INPUT_WINDOW, "client sent more input than allowed");
                i.input_off += len;
                if i.input.as_ref().is_none_or(|tx| tx.send(data).is_err()) {
                    // The command no longer reads; let the client carry on.
                    i.input_taken = i.input_off;
                    drop(i);
                    self.changed.notify_waiters();
                }
                return Ok(());
            }
        }
        // Another attachment took over. The sender is about to say so, and an
        // error here would cut it off.
        std::future::pending().await
    }

    /// The command has read this much more input.
    fn taken(&self, n: usize) {
        let due = {
            let mut i = self.lock();
            i.input_taken = (i.input_taken + n as u64).min(i.input_off);
            i.input_taken - i.input_acked >= INPUT_ACK
        };
        if due {
            self.changed.notify_waiters();
        }
    }

    /// The command has closed its input: drop what is queued and all that
    /// follows.
    fn refuse_input(&self) {
        let mut i = self.lock();
        i.input = None;
        i.input_taken = i.input_off;
        drop(i);
        self.changed.notify_waiters();
    }

    async fn send_loop(&self, generation: u64, send: &mut (impl AsyncWrite + Unpin), compress: bool) -> Result<()> {
        let mut packer = Packer::new(compress)?;
        // The screen the client shows, if it was last sent a snapshot.
        let mut painted: Option<vt100::Screen> = None;
        let mut painted_at: Option<Instant> = None;
        let mut painted_end = 0;
        let mut last_data: Option<Instant> = None;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();

            enum Next {
                Wait(Option<Duration>),
                Ack(u64),
                /// Whichever comes first: a change, or this much time.
                WaitAtMost(Duration),
                Data(bool, Vec<u8>),
                Covered(bool, Vec<u8>),
                Paint(u64, Vec<u8>),
                Exit(i32, i32),
                Replaced,
            }
            let next = {
                let mut i = self.lock();
                let in_flight = i.pos - i.flight.acked;
                let cover = i.covered.map(|t| t.saturating_duration_since(Instant::now())).filter(|d| !d.is_zero());
                if i.generation != generation {
                    Next::Replaced
                } else if i.input_taken - i.input_acked >= INPUT_ACK {
                    i.input_acked = i.input_taken;
                    Next::Ack(i.input_taken)
                } else if i.repaint || i.flooded || (i.redraw && i.pos == i.end) {
                    let wait = painted_at.map_or(Duration::ZERO, |t| REPAINT.saturating_sub(t.elapsed()));
                    if i.flooded && painted_at.is_some() && i.flight.acked < painted_end {
                        // Never queue a second picture behind the first.
                        Next::Wait(None)
                    } else if i.flooded && !wait.is_zero() && i.exit.is_none() {
                        Next::Wait(Some(wait))
                    } else {
                        if i.end - painted_end < TRICKLE || i.exit.is_some() {
                            i.flooded = false;
                        }
                        i.skip_to_end();
                        (i.repaint, i.redraw) = (false, false);
                        let end = i.end;
                        i.flight.sent.push_back((end, Instant::now()));
                        let term = i.term.as_ref().expect("only terminals repaint");
                        let bytes = term.snapshot(painted.as_ref());
                        painted = Some(term.screen());
                        painted_at = Some(Instant::now());
                        painted_end = end;
                        Next::Paint(end, bytes)
                    }
                } else if i.cover_due && i.end - i.pos <= COVER_MAX {
                    i.cover_due = false;
                    let (stderr, data) = if i.pos < i.end { i.take(COVER_DATA) } else { (false, vec![]) };
                    if !data.is_empty() {
                        painted = None;
                    }
                    Next::Covered(stderr, data)
                } else if let (Some(left), true, 1..=COVER_MAX) = (cover, i.exit.is_none(), i.end - i.pos) {
                    // An echo sent right away would show when the key was hit.
                    Next::WaitAtMost(left)
                } else if i.pos < i.end && in_flight < i.flight.window {
                    // Hold back briefly if we only just sent something and
                    // little has gathered since.
                    let wait = last_data.map_or(Duration::ZERO, |t| GATHER.saturating_sub(t.elapsed()));
                    if !wait.is_zero() && i.end - i.pos < 16 * 1024 && i.exit.is_none() {
                        Next::Wait(Some(wait))
                    } else {
                        let max = (i.flight.window - in_flight).min(MAX_DATA as u64) as usize;
                        let (stderr, data) = i.take(max);
                        last_data = Some(Instant::now());
                        painted = None;
                        Next::Data(stderr, data)
                    }
                } else if let (Some((code, signal)), true) = (i.exit, i.pos == i.end) {
                    Next::Exit(code, signal)
                } else {
                    i.flight.limited |= i.pos < i.end;
                    Next::Wait(None)
                }
            };

            let bytes = match next {
                Next::Replaced => {
                    send.write_all(&frame(s2c::REPLACED, &[])).await?;
                    return Ok(());
                }
                Next::Wait(None) => {
                    changed.await;
                    continue;
                }
                Next::Wait(Some(d)) => {
                    tokio::time::sleep(d).await;
                    continue;
                }
                Next::WaitAtMost(d) => {
                    let _ = tokio::time::timeout(d, changed).await;
                    continue;
                }
                Next::Covered(stderr, data) => {
                    let mut out = Vec::new();
                    if !data.is_empty() {
                        out = frame(if stderr { s2c::STDERR } else { s2c::STDOUT }, &data);
                    }
                    pad(&mut out, s2c::COVER);
                    out
                }
                Next::Ack(off) => {
                    let mut e = Enc::default();
                    e.var(off);
                    frame(s2c::ACK, &e.0)
                }
                Next::Data(stderr, data) => {
                    let base = if stderr { s2c::STDERR } else { s2c::STDOUT };
                    match packer.pack(&data)? {
                        Some(z) => frame(base + 1, &z),
                        None => frame(base, &data),
                    }
                }
                Next::Paint(end, data) => {
                    let mut e = Enc::default();
                    e.var(end).raw(&packer.compress(&data)?);
                    frame(s2c::SNAPSHOT, &e.0)
                }
                Next::Exit(code, signal) => {
                    let mut e = Enc::default();
                    e.var(code as u32 as u64).var(signal as u32 as u64);
                    send.write_all(&frame(s2c::EXIT, &e.0)).await?;
                    // The client closes the connection when it has this. If
                    // that never happens the exit status must survive.
                    std::future::pending().await
                }
            };
            send.write_all(&bytes).await?;
        }
    }
}

impl Inner {
    fn append(&mut self, data: &[u8], stderr: bool, lossless: bool) {
        if let Some(t) = &mut self.term {
            t.process(data);
        }
        let start = self.end;
        self.end += data.len() as u64;
        if self.flooded {
            self.base = self.end;
            return;
        }
        match self.log.back_mut() {
            Some(c)
                if c.stderr == stderr && c.data.len() + data.len() <= MAX_DATA && c.at.elapsed() < BEHIND_TIME / 4 =>
            {
                c.data.extend_from_slice(data)
            }
            _ => self.log.push_back(Chunk { start, stderr, data: data.to_vec(), at: Instant::now() }),
        }
        if lossless {
            return;
        }
        let waiting = self.end - self.pos.max(self.base);
        // With nobody attached, keep as much as we can for when they return.
        let stale = waiting > BEHIND_BYTES
            && self.detached.is_none()
            && self.log.get(self.index(self.pos)).is_some_and(|c| c.at.elapsed() > BEHIND_TIME);
        if stale || waiting > LOG_CAP {
            self.flooded = self.detached.is_none();
            self.log.clear();
            self.base = self.end;
        }
    }

    /// The chunk holding offset `off`.
    fn index(&self, off: u64) -> usize {
        self.log.partition_point(|c| c.start + c.data.len() as u64 <= off)
    }

    /// Forget output the client has confirmed.
    fn trim(&mut self, off: u64) {
        while self.log.front().is_some_and(|c| c.start + c.data.len() as u64 <= off) {
            self.log.pop_front();
        }
        self.base = self.log.front().map_or(self.end, |c| c.start);
    }

    fn skip_to_end(&mut self) {
        self.log.clear();
        self.base = self.end;
        self.pos = self.end;
        self.repaint = true;
    }

    /// Copy out up to `max` bytes at `pos`, all from one stream.
    fn take(&mut self, max: usize) -> (bool, Vec<u8>) {
        let first = self.index(self.pos);
        let stderr = self.log[first].stderr;
        let mut out = Vec::new();
        for c in self.log.iter().skip(first).take_while(|c| c.stderr == stderr) {
            let from = (self.pos + out.len() as u64 - c.start) as usize;
            let n = (c.data.len() - from).min(max - out.len());
            out.extend_from_slice(&c.data[from..from + n]);
            if out.len() == max {
                break;
            }
        }
        self.pos += out.len() as u64;
        self.flight.sent.push_back((self.pos, Instant::now()));
        (stderr, out)
    }
}
