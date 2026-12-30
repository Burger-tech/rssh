//! Port forwarding: `-L`, `-R` and `-D`. Local listeners outlive any connection;
//! remote ones are requested again after each reconnect.

use crate::{
    relay::pipe,
    wire::{Request, printable, read_message, read_reply, reply},
};
use anyhow::{Context, Result, bail, ensure};
use quinn::{Connection, RecvStream, SendStream};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    /// `-L`: listen here, connect from the server.
    Local,
    /// `-R`: listen on the server, connect from here.
    Remote,
    /// `-D`: a SOCKS5 proxy here, connecting from the server.
    Dynamic,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Forward {
    pub kind: Kind,
    pub bind: String,
    pub listen: u16,
    /// Where to connect; unused for `Dynamic`.
    pub host: String,
    pub port: u16,
}

impl Forward {
    /// Parse `[bind:]port:host:hostport`, or `[bind:]port` for `Dynamic`. IPv6
    /// addresses go in brackets.
    pub fn parse(spec: &str, kind: Kind) -> Result<Self> {
        let mut parts = Vec::new();
        let mut rest = spec;
        loop {
            let (part, tail) = if let Some(r) = rest.strip_prefix('[') {
                r.split_once(']').context("unclosed [")?
            } else {
                rest.split_at(rest.find(':').unwrap_or(rest.len()))
            };
            parts.push(part);
            match tail.strip_prefix(':') {
                Some(t) => rest = t,
                None if tail.is_empty() => break,
                None => bail!("unexpected {tail:?} in {spec:?}"),
            }
        }
        let (want, form) = match kind {
            Kind::Dynamic => (2, "[bind:]port"),
            _ => (4, "[bind:]port:host:hostport"),
        };
        if parts.len() == want - 1 {
            parts.insert(0, "127.0.0.1");
        }
        ensure!(parts.len() == want, "{spec:?} is not of the form {form}");
        let port = |s: &str| s.parse::<u16>().with_context(|| format!("bad port {s:?}"));
        let (host, to) = if want == 4 { (parts[2], port(parts[3])?) } else { ("", 0) };
        Ok(Self { kind, bind: parts[0].into(), listen: port(parts[1])?, host: host.into(), port: to })
    }
}

fn warn(msg: String) {
    // The terminal may be in raw mode, where a bare newline does not return.
    eprint!("rssh: {msg}\r\n");
}

/// Open the local listeners.
pub async fn start(forwards: &[Forward], conn: Current) -> Result<()> {
    for f in forwards.iter().filter(|f| f.kind != Kind::Remote) {
        let listener = TcpListener::bind((f.bind.as_str(), f.listen))
            .await
            .with_context(|| format!("cannot listen on {}:{}", f.bind, f.listen))?;
        let (f, conn) = (f.clone(), conn.clone());
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let (f, mut conn) = (f.clone(), conn.clone());
                tokio::spawn(async move {
                    if let Err(e) = outgoing(tcp, &f, &mut conn).await {
                        warn(printable(&format!("{e:#}")));
                    }
                });
            }
        });
    }
    Ok(())
}

type Current = watch::Receiver<Option<Connection>>;

async fn outgoing(mut tcp: TcpStream, f: &Forward, conn: &mut Current) -> Result<()> {
    let (host, port) = match f.kind {
        Kind::Dynamic => tokio::time::timeout(Duration::from_secs(30), socks_request(&mut tcp)).await??,
        _ => (f.host.clone(), f.port),
    };
    let opened = connect(host.clone(), port, conn).await;
    if f.kind == Kind::Dynamic {
        // Version, status, reserved, and an address nobody looks at.
        tcp.write_all(&[5, if opened.is_ok() { 0 } else { 5 }, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    }
    let (mut send, mut recv) = opened.with_context(|| format!("forward to {host}:{port}"))?;
    // Either end may drop a forwarded connection at any time; that is not
    // worth interrupting the user for.
    let _ = pipe(tcp, &mut send, &mut recv).await;
    Ok(())
}

async fn connect(host: String, port: u16, conn: &mut Current) -> Result<(SendStream, BufReader<RecvStream>)> {
    // While reconnecting, new connections wait instead of failing.
    let conn = conn.wait_for(|c| c.is_some()).await?.clone().context("not connected")?;
    let (mut send, recv) = conn.open_bi().await?;
    let mut recv = BufReader::with_capacity(64 * 1024, recv);
    send.write_all(&Request::Connect { host, port }.encode()).await?;
    read_reply(&mut recv).await?.map_err(anyhow::Error::msg)?;
    Ok((send, recv))
}

/// Read a SOCKS5 greeting and request (RFC 1928). Host names are passed on
/// for the server to look up.
async fn socks_request(tcp: &mut TcpStream) -> Result<(String, u16)> {
    ensure!(tcp.read_u8().await? == 5, "not a SOCKS5 client");
    let mut methods = vec![0; tcp.read_u8().await? as usize];
    tcp.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        tcp.write_all(&[5, 0xff]).await?;
        bail!("SOCKS client insists on a password");
    }
    tcp.write_all(&[5, 0]).await?;
    let mut head = [0; 4];
    tcp.read_exact(&mut head).await?;
    if head[..2] != [5, 1] {
        tcp.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        bail!("only SOCKS connect requests are supported");
    }
    let host = match head[3] {
        1 => std::net::Ipv4Addr::from(tcp.read_u32().await?).to_string(),
        3 => {
            let mut name = vec![0; tcp.read_u8().await? as usize];
            tcp.read_exact(&mut name).await?;
            String::from_utf8(name)?
        }
        4 => std::net::Ipv6Addr::from(tcp.read_u128().await?).to_string(),
        t => bail!("unknown SOCKS address type {t}"),
    };
    Ok((host, tcp.read_u16().await?))
}

/// Ask for the remote listeners and serve what arrives on them. Returns only
/// when the connection fails.
pub async fn incoming(forwards: &[Forward], conn: &Connection) -> Result<()> {
    let remote: Vec<_> = forwards.iter().filter(|f| f.kind == Kind::Remote).cloned().collect();
    let mut leases = Vec::new();
    for (tag, f) in remote.iter().enumerate() {
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&Request::Listen { host: f.bind.clone(), port: f.listen, tag: tag as u64 }.encode()).await?;
        match read_reply(&mut recv).await? {
            Ok(_) => leases.push((send, recv)),
            Err(e) => warn(format!("remote port {}: {e}", f.listen)),
        }
    }
    if remote.is_empty() {
        return Err(conn.closed().await.into());
    }
    loop {
        let (mut send, recv) = conn.accept_bi().await?;
        let remote = remote.clone();
        tokio::spawn(async move {
            let mut recv = BufReader::with_capacity(64 * 1024, recv);
            let Request::Forwarded { tag } = Request::decode(&read_message(&mut recv).await?)? else {
                bail!("unexpected request from server");
            };
            // The server can only reach the destinations given on our command
            // line: it names one by number and cannot supply its own.
            let f = usize::try_from(tag).ok().and_then(|t| remote.get(t)).context("unknown forward")?;
            match TcpStream::connect((f.host.as_str(), f.port)).await {
                Ok(tcp) => {
                    send.write_all(&reply(Ok(&[]))).await?;
                    let _ = pipe(tcp, &mut send, &mut recv).await;
                }
                Err(e) => send.write_all(&reply(Err(&e.to_string()))).await?,
            }
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing() {
        let p = |s| Forward::parse(s, Kind::Local).map(|f| (f.bind, f.listen, f.host, f.port));
        assert_eq!(p("80:db:5432").unwrap(), ("127.0.0.1".into(), 80, "db".into(), 5432));
        assert_eq!(p("[::]:80:[fe80::1]:22").unwrap(), ("::".into(), 80, "fe80::1".into(), 22));
        for bad in ["80", "80:db", "x:db:1", "[::1:80:a:1", "1:2:3:4:5", "70000:a:1"] {
            assert!(p(bad).is_err(), "{bad}");
        }
        assert_eq!(Forward::parse("1080", Kind::Dynamic).unwrap().listen, 1080);
        assert!(Forward::parse("1080:a:1", Kind::Dynamic).is_err());
    }
}
