//! The server: accepts connections, checks them against `authorized_keys` and
//! runs their requests. It serves the account it runs as and needs no root.

mod process;
mod session;

use crate::{
    keys::{self, Grant, Identity, PubKey},
    transport,
    wire::{self, MAX_REQUEST, Request, SessionId, close, printable, read_message, reply},
};
use anyhow::{Context, Result, bail, ensure};
use quinn::{Connection, RecvStream, SendStream};
use session::Session;
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::Notify,
};

const MAX_SESSIONS: usize = 256;
/// Unfinished handshakes before new clients must first prove their address,
/// and before they are ignored.
const RETRY_ABOVE: usize = 16;
const IGNORE_ABOVE: usize = 256;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

pub struct Config {
    pub listen: SocketAddr,
    pub identity: Identity,
    pub authorized_keys: PathBuf,
    /// How long a session waits for its client to come back.
    pub linger_terminal: Duration,
    pub linger_command: Duration,
}

struct Server {
    config: Config,
    user: process::User,
    sessions: Mutex<HashMap<SessionId, Arc<Session>>>,
    handshakes: AtomicUsize,
    /// Remote forwards by owner and address. A client that reconnects takes
    /// its own ports back without waiting for the old connection to time out.
    listeners: Mutex<HashMap<(PubKey, String, u16), Arc<Notify>>>,
}

fn log(msg: std::fmt::Arguments) {
    eprintln!("rsshd: {msg}");
}

/// Start serving. Returns the bound address and a future that runs forever.
pub fn start(config: Config) -> Result<(SocketAddr, impl Future<Output = ()>)> {
    let user = process::current_user()?;
    let path = config.authorized_keys.clone();
    let authorize = Arc::new(move |key: &PubKey| match keys::authorized(&path, key) {
        Ok(Some(_)) => true,
        Ok(None) => {
            log(format_args!("rejected unknown key {}", keys::fingerprint(key)));
            false
        }
        Err(e) => {
            log(format_args!("rejecting everyone: {e:#}"));
            false
        }
    });
    let endpoint = transport::listen(config.listen, &config.identity, authorize)?;
    let addr = endpoint.local_addr()?;
    let server = Arc::new(Server {
        config,
        user,
        sessions: Mutex::default(),
        handshakes: AtomicUsize::new(0),
        listeners: Mutex::default(),
    });

    let reaper = server.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let c = &reaper.config;
            reaper.sessions().retain(|_, s| {
                let dead = s.expired(c.linger_terminal, c.linger_command);
                if dead {
                    s.close();
                }
                !dead
            });
        }
    });

    Ok((addr, async move {
        while let Some(incoming) = endpoint.accept().await {
            let pending = server.handshakes.load(Ordering::Relaxed);
            if pending > IGNORE_ABOVE {
                incoming.ignore();
            } else if pending > RETRY_ABOVE && !incoming.remote_address_validated() && incoming.may_retry() {
                let _ = incoming.retry();
            } else {
                server.handshakes.fetch_add(1, Ordering::Relaxed);
                let server = server.clone();
                tokio::spawn(async move {
                    let peer = incoming.remote_address();
                    let done = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming).await;
                    server.handshakes.fetch_sub(1, Ordering::Relaxed);
                    if let Ok(Ok(conn)) = done {
                        server.connection(conn, peer).await;
                    }
                });
            }
        }
    }))
}

struct Peer {
    key: PubKey,
    conn: Connection,
}

impl Server {
    fn sessions(&self) -> MutexGuard<'_, HashMap<SessionId, Arc<Session>>> {
        self.sessions.lock().unwrap_or_else(|e| e.into_inner())
    }

    async fn connection(self: Arc<Self>, conn: Connection, addr: SocketAddr) {
        let Some(key) = transport::peer_key(&conn) else {
            return conn.close(close::UNAUTHORIZED.into(), b"");
        };
        let who = format!("{}:{} {}", addr.ip().to_canonical(), addr.port(), keys::fingerprint(&key));
        log(format_args!("{who} connected"));
        let peer = Arc::new(Peer { key, conn });
        while let Ok((send, recv)) = peer.conn.accept_bi().await {
            let (server, peer, who) = (self.clone(), peer.clone(), who.clone());
            tokio::spawn(async move {
                if let Err(e) = server.stream(&peer, send, recv).await {
                    // Lost connections are routine: that is what resuming is for.
                    if peer.conn.close_reason().is_none() {
                        log(format_args!("{who}: {}", printable(&format!("{e:#}"))));
                    }
                }
            });
        }
        log(format_args!("{who} disconnected"));
    }

    async fn stream(&self, peer: &Peer, mut send: SendStream, recv: RecvStream) -> Result<()> {
        let mut recv = BufReader::with_capacity(16 * 1024, recv);
        let request = Request::decode(&read_message(&mut recv).await?)?;
        // Checked for every request, so revoking a key also stops connections
        // that are already open from doing anything new.
        let Some(grant) = keys::authorized(&self.config.authorized_keys, &peer.key)? else {
            peer.conn.close(close::UNAUTHORIZED.into(), b"key revoked");
            bail!("key is no longer authorized");
        };
        let forwarding = !grant.no_forwarding && grant.command.is_none();
        let result = match request {
            Request::Connect { .. } | Request::Listen { .. } if !forwarding => {
                Err(Refused("forwarding is not allowed for this key".into()))
            }
            Request::Open { .. } | Request::Resume { .. } => {
                self.session(peer, &grant, request, &mut send, &mut recv).await
            }
            Request::List => self.list(peer, &mut send).await,
            Request::Kill { id } => self.kill(peer, id, &mut send).await,
            Request::Connect { host, port } => self.connect(&host, port, &mut send, &mut recv).await,
            Request::Listen { host, port, tag } => self.listen(peer, &host, port, tag, &mut send, &mut recv).await,
            Request::Forwarded { .. } => bail!("client sent a server-only request"),
        };
        if let Err(Refused(why)) = result {
            send.write_all(&reply(Err(&why))).await?;
        }
        let _ = send.finish();
        Ok(())
    }

    fn find(&self, peer: &Peer, id: &SessionId) -> Option<Arc<Session>> {
        self.sessions().get(id).filter(|s| s.owner == peer.key).cloned()
    }

    fn open(&self, peer: &Peer, grant: &Grant, request: &Request) -> Result<Arc<Session>> {
        let Request::Open { id, user, command, pty, lossless, env, .. } = request else {
            bail!("not an open request");
        };
        ensure!(
            user.is_empty() || *user == self.user.name,
            "this server only serves the user {}; run another rsshd as {}",
            self.user.name,
            printable(user)
        );
        // One lock across the check and the insert: a retried request must
        // find the session its first attempt created, not start another.
        let mut sessions = self.sessions();
        if let Some(s) = sessions.get(id) {
            ensure!(s.owner == peer.key, "session id is taken");
            return Ok(s.clone());
        }
        ensure!(sessions.len() < MAX_SESSIONS, "too many sessions");
        let spec = process::Spec {
            user: &self.user,
            command: grant.command.as_ref().unwrap_or(command),
            original: grant.command.as_ref().map(|_| command.as_str()),
            pty: pty.as_ref(),
            env,
            peer: peer.conn.remote_address().ip().to_canonical().to_string(),
        };
        let s = Session::start(*id, peer.key, &spec, *lossless)?;
        sessions.insert(*id, s.clone());
        Ok(s)
    }

    async fn session(
        &self,
        peer: &Peer,
        grant: &Grant,
        request: Request,
        send: &mut SendStream,
        recv: &mut BufReader<RecvStream>,
    ) -> Result<(), Refused> {
        let (session, received, redraw, size, compress) = match &request {
            Request::Open { compress, .. } => (self.open(peer, grant, &request)?, Some(0), false, None, *compress),
            Request::Resume { id, received, redraw, compress, cols, rows } => {
                let s = self.find(peer, id).context("no such session; it ended or the server restarted")?;
                (s, *received, *redraw, Some((*cols, *rows)), *compress)
            }
            _ => unreachable!("caller checked"),
        };
        if session.forced != grant.command.is_some() {
            return Err(Refused("this key's restrictions changed since the session started".into()));
        }
        let (generation, input_off) = session.attach(received, redraw, size)?;
        let mut body = wire::Enc::default();
        body.var(input_off).u8(session.is_pty as u8);
        let result = async {
            send.write_all(&reply(Ok(&body.0))).await?;
            session.serve(generation, send, recv, compress).await
        }
        .await;
        // The client's close code says whether it is finished or just gone.
        let code = match peer.conn.close_reason() {
            Some(quinn::ConnectionError::ApplicationClosed(c)) => c.error_code.into_inner() as u32,
            _ => close::DETACH,
        };
        match result {
            Ok(()) => {}
            Err(_) if code != close::DONE && code != close::HANGUP => session.detach(generation),
            _ => {
                if session.is_current(generation) {
                    session.close();
                    self.sessions().remove(&session.id);
                }
            }
        }
        Ok(())
    }

    async fn list(&self, peer: &Peer, send: &mut SendStream) -> Result<(), Refused> {
        let mut own: Vec<_> = self.sessions().values().filter(|s| s.owner == peer.key).cloned().collect();
        own.sort_by_key(|s| s.started);
        let text: Vec<_> = own.iter().map(|s| printable(&s.summary())).collect();
        let mut text = text.join("\n");
        text.truncate(text.floor_char_boundary(MAX_REQUEST / 2));
        Ok(send.write_all(&reply(Ok(text.as_bytes()))).await?)
    }

    async fn kill(&self, peer: &Peer, id: SessionId, send: &mut SendStream) -> Result<(), Refused> {
        let s = self.find(peer, &id).context("no such session")?;
        s.close();
        self.sessions().remove(&id);
        Ok(send.write_all(&reply(Ok(&[]))).await?)
    }

    async fn connect(
        &self,
        host: &str,
        port: u16,
        send: &mut SendStream,
        recv: &mut BufReader<RecvStream>,
    ) -> Result<(), Refused> {
        let tcp = tokio::time::timeout(Duration::from_secs(20), TcpStream::connect((host, port)))
            .await
            .context("connection timed out")?
            .context("connection failed")?;
        send.write_all(&reply(Ok(&[]))).await?;
        let _ = pipe(tcp, send, recv).await;
        Ok(())
    }

    async fn listen(
        &self,
        peer: &Peer,
        host: &str,
        port: u16,
        tag: u64,
        send: &mut SendStream,
        recv: &mut BufReader<RecvStream>,
    ) -> Result<(), Refused> {
        let stop = Arc::new(Notify::new());
        if port != 0 {
            let slot = (peer.key, host.to_owned(), port);
            let old = self.listeners.lock().unwrap_or_else(|e| e.into_inner()).insert(slot, stop.clone());
            if let Some(old) = old {
                old.notify_one();
            }
        }
        let mut tries = 0;
        let listener = loop {
            match TcpListener::bind((host, port)).await {
                Ok(l) => break l,
                Err(e) if tries == 10 => return Err(anyhow::Error::from(e).context("cannot listen").into()),
                Err(_) => tries += 1,
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let mut body = wire::Enc::default();
        body.var(listener.local_addr()?.port() as u64);
        send.write_all(&reply(Ok(&body.0))).await?;
        let accept = async {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    // Out of file descriptors, most likely; let some close.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let conn = peer.conn.clone();
                tokio::spawn(async move {
                    let (mut send, recv) = conn.open_bi().await?;
                    let mut recv = BufReader::new(recv);
                    send.write_all(&Request::Forwarded { tag }.encode()).await?;
                    if let Ok(Ok(_)) = wire::read_reply(&mut recv).await {
                        let _ = pipe(tcp, &mut send, &mut recv).await;
                    }
                    anyhow::Ok(())
                });
            }
        };
        // The listener lives until the client ends the stream or disconnects.
        tokio::select! {
            () = accept => {}
            _ = stop.notified() => {}
            _ = read_message(recv) => {}
        }
        Ok(())
    }
}

/// A request we turned down, with the reason to show the user.
struct Refused(String);

impl<E: Into<anyhow::Error>> From<E> for Refused {
    fn from(e: E) -> Self {
        Self(format!("{:#}", e.into()))
    }
}

/// Shuttle bytes between a TCP connection and a stream until both directions
/// finish, passing on half-closes.
pub(crate) async fn pipe(tcp: TcpStream, send: &mut SendStream, recv: &mut BufReader<RecvStream>) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    let (mut r, mut w) = tcp.into_split();
    let up = async {
        tokio::io::copy(&mut r, send).await?;
        let _ = send.finish();
        anyhow::Ok(())
    };
    let down = async {
        tokio::io::copy_buf(recv, &mut w).await?;
        w.shutdown().await?;
        anyhow::Ok(())
    };
    tokio::try_join!(up, down)?;
    Ok(())
}
