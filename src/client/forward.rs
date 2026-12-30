//! Port forwarding, `-L` and `-R`. Local listeners outlive any connection;
//! remote ones are requested again after each reconnect.

use crate::{
    server::pipe,
    wire::{Request, read_message, read_reply, reply},
};
use anyhow::{Context, Result, bail, ensure};
use quinn::Connection;
use std::time::Duration;
use tokio::{
    io::BufReader,
    net::{TcpListener, TcpStream},
    sync::watch,
};

#[derive(Debug, Clone, PartialEq)]
pub struct Forward {
    pub remote: bool,
    pub bind: String,
    pub listen: u16,
    pub host: String,
    pub port: u16,
}

impl Forward {
    /// Parse `[bind:]port:host:hostport`; IPv6 addresses go in brackets.
    pub fn parse(spec: &str, remote: bool) -> Result<Self> {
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
        if parts.len() == 3 {
            parts.insert(0, "127.0.0.1");
        }
        ensure!(parts.len() == 4, "{spec:?} is not of the form [bind:]port:host:hostport");
        let port = |s: &str| s.parse::<u16>().with_context(|| format!("bad port {s:?}"));
        Ok(Self {
            remote,
            bind: parts[0].into(),
            listen: port(parts[1])?,
            host: parts[2].into(),
            port: port(parts[3])?,
        })
    }
}

fn warn(msg: String) {
    // The terminal may be in raw mode, where a bare newline does not return.
    eprint!("rssh: {msg}\r\n");
}

/// Open the local listeners.
pub async fn start(forwards: &[Forward], conn: watch::Receiver<Option<Connection>>) -> Result<()> {
    for f in forwards.iter().filter(|f| !f.remote) {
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
                        warn(format!("forward to {}:{}: {e:#}", f.host, f.port));
                    }
                });
            }
        });
    }
    Ok(())
}

async fn outgoing(tcp: TcpStream, f: &Forward, conn: &mut watch::Receiver<Option<Connection>>) -> Result<()> {
    // While reconnecting, new connections wait instead of failing.
    let conn = conn.wait_for(|c| c.is_some()).await?.clone().context("not connected")?;
    let (mut send, recv) = conn.open_bi().await?;
    let mut recv = BufReader::with_capacity(64 * 1024, recv);
    send.write_all(&Request::Connect { host: f.host.clone(), port: f.port }.encode()).await?;
    read_reply(&mut recv).await?.map_err(anyhow::Error::msg)?;
    // Either end may drop a forwarded connection at any time; that is not
    // worth interrupting the user for.
    let _ = pipe(tcp, &mut send, &mut recv).await;
    Ok(())
}

/// Ask for the remote listeners and serve what arrives on them. Returns only
/// when the connection fails.
pub async fn incoming(forwards: &[Forward], conn: &Connection) -> Result<()> {
    let remote: Vec<_> = forwards.iter().filter(|f| f.remote).cloned().collect();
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
        let p = |s| Forward::parse(s, false).map(|f| (f.bind, f.listen, f.host, f.port));
        assert_eq!(p("80:db:5432").unwrap(), ("127.0.0.1".into(), 80, "db".into(), 5432));
        assert_eq!(p("[::]:80:[fe80::1]:22").unwrap(), ("::".into(), 80, "fe80::1".into(), 22));
        for bad in ["80", "80:db", "x:db:1", "[::1:80:a:1", "1:2:3:4:5", "70000:a:1"] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
