//! Message encoding. Everything is a LEB128 varint or a length-prefixed byte
//! string, and every decoder is bounds-checked: input here may be hostile.

use anyhow::{Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Largest plaintext carried by one data frame.
pub const MAX_DATA: usize = 64 * 1024;
/// Largest frame body, sized for a full-screen snapshot of a huge terminal.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Largest request or reply.
pub const MAX_REQUEST: usize = 256 * 1024;

/// How far the client's input may run ahead of what the command has taken.
/// Input shares a stream with acknowledgements, so the server must always be
/// able to read on; this bounds what it then has to hold.
pub const INPUT_WINDOW: u64 = 4 << 20;

pub type SessionId = [u8; 16];

/// Connection close codes.
pub mod close {
    pub const DONE: u32 = 0;
    pub const HANGUP: u32 = 1;
    pub const DETACH: u32 = 2;
    pub const UNAUTHORIZED: u32 = 3;
}

/// Frames sent by the client on a session stream.
pub mod c2s {
    pub const DATA: u8 = 0;
    pub const DATA_Z: u8 = 1;
    pub const EOF: u8 = 2;
    pub const RESIZE: u8 = 3;
    pub const ACK: u8 = 4;
    pub const COVER: u8 = 5;
}

/// Frames sent by the server on a session stream.
pub mod s2c {
    pub const STDOUT: u8 = 0;
    pub const STDOUT_Z: u8 = 1;
    pub const STDERR: u8 = 2;
    pub const STDERR_Z: u8 = 3;
    pub const SNAPSHOT: u8 = 4;
    pub const ACK: u8 = 5;
    pub const EXIT: u8 = 6;
    pub const REPLACED: u8 = 7;
    pub const COVER: u8 = 8;
}

#[derive(Default)]
pub struct Enc(pub Vec<u8>);

impl Enc {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn var(&mut self, mut v: u64) -> &mut Self {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
        self
    }
    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.var(v.len() as u64).raw(v)
    }
    pub fn str(&mut self, v: &str) -> &mut Self {
        self.bytes(v.as_bytes())
    }
}

pub struct Dec<'a>(pub &'a [u8]);

impl<'a> Dec<'a> {
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn var(&mut self) -> Result<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let b = self.u8()?;
            ensure!(shift < 63 || b <= 1, "varint overflow");
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        bail!("varint too long")
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::try_from(self.var()?)?)
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(n <= self.0.len(), "truncated message");
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = usize::try_from(self.var()?)?;
        self.take(n)
    }
    pub fn str(&mut self) -> Result<String> {
        Ok(std::str::from_utf8(self.bytes()?)?.to_owned())
    }
    pub fn id(&mut self) -> Result<SessionId> {
        Ok(self.take(16)?.try_into()?)
    }
    pub fn end(&self) -> Result<()> {
        ensure!(self.0.is_empty(), "trailing bytes in message");
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pty {
    pub term: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Request {
    /// Start a session, or attach to it if `id` already exists. The client
    /// picks the id, which makes a retried Open run the command only once.
    Open {
        id: SessionId,
        user: String,
        command: String,
        pty: Option<Pty>,
        lossless: bool,
        compress: bool,
        env: Vec<(String, String)>,
    },
    /// Reattach. `received` is how much output the client already has; `None`
    /// means it is a new client that needs the screen painted from scratch.
    Resume {
        id: SessionId,
        received: Option<u64>,
        redraw: bool,
        compress: bool,
        cols: u16,
        rows: u16,
    },
    List,
    Kill {
        id: SessionId,
    },
    /// Connect from the server to host:port; the stream then carries raw bytes.
    Connect {
        host: String,
        port: u16,
    },
    /// Listen on the server for as long as this stream stays open.
    Listen {
        host: String,
        port: u16,
        tag: u64,
    },
    /// Server to client: a connection arrived on the listener named `tag`.
    Forwarded {
        tag: u64,
    },
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Enc::default();
        match self {
            Request::Open { id, user, command, pty, lossless, compress, env } => {
                let flags = pty.is_some() as u8 | (*lossless as u8) << 1 | (*compress as u8) << 2;
                e.u8(1).raw(id).u8(flags).str(user).str(command);
                if let Some(p) = pty {
                    e.str(&p.term).var(p.cols as u64).var(p.rows as u64);
                }
                e.var(env.len() as u64);
                for (k, v) in env {
                    e.str(k).str(v);
                }
            }
            Request::Resume { id, received, redraw, compress, cols, rows } => {
                let flags = received.is_some() as u8 | (*redraw as u8) << 1 | (*compress as u8) << 2;
                e.u8(2).raw(id).u8(flags).var(received.unwrap_or(0));
                e.var(*cols as u64).var(*rows as u64);
            }
            Request::List => {
                e.u8(3);
            }
            Request::Kill { id } => {
                e.u8(4).raw(id);
            }
            Request::Connect { host, port } => {
                e.u8(5).str(host).var(*port as u64);
            }
            Request::Listen { host, port, tag } => {
                e.u8(6).str(host).var(*port as u64).var(*tag);
            }
            Request::Forwarded { tag } => {
                e.u8(7).var(*tag);
            }
        }
        let mut out = Enc::default();
        out.bytes(&e.0);
        out.0
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut d = Dec(buf);
        let req = match d.u8()? {
            1 => {
                let id = d.id()?;
                let flags = d.u8()?;
                let (user, command) = (d.str()?, d.str()?);
                let pty = match flags & 1 {
                    0 => None,
                    _ => Some(Pty { term: d.str()?, cols: d.u16()?, rows: d.u16()? }),
                };
                let n = d.var()?;
                ensure!(n <= 64, "too many environment variables");
                let env = (0..n).map(|_| Ok((d.str()?, d.str()?))).collect::<Result<_>>()?;
                let (lossless, compress) = (flags & 2 != 0, flags & 4 != 0);
                Request::Open { id, user, command, pty, lossless, compress, env }
            }
            2 => {
                let id = d.id()?;
                let flags = d.u8()?;
                let off = d.var()?;
                Request::Resume {
                    id,
                    received: (flags & 1 != 0).then_some(off),
                    redraw: flags & 2 != 0,
                    compress: flags & 4 != 0,
                    cols: d.u16()?,
                    rows: d.u16()?,
                }
            }
            3 => Request::List,
            4 => Request::Kill { id: d.id()? },
            5 => Request::Connect { host: d.str()?, port: d.u16()? },
            6 => Request::Listen { host: d.str()?, port: d.u16()?, tag: d.var()? },
            7 => Request::Forwarded { tag: d.var()? },
            t => bail!("unknown request type {t}"),
        };
        d.end()?;
        Ok(req)
    }
}

/// Replies are `0 body` on success and `1 message` on refusal.
pub fn reply(result: Result<&[u8], &str>) -> Vec<u8> {
    let (tag, body) = match result {
        Ok(b) => (0, b),
        Err(m) => (1, m.as_bytes()),
    };
    let mut e = Enc::default();
    e.var(body.len() as u64 + 1).u8(tag).raw(body);
    e.0
}

pub async fn read_reply<R: AsyncRead + Unpin>(r: &mut R) -> Result<Result<Vec<u8>, String>> {
    let buf = read_message(r).await?;
    Ok(match buf.split_first() {
        Some((0, body)) => Ok(body.to_vec()),
        Some((1, msg)) => Err(printable(&String::from_utf8_lossy(msg))),
        _ => bail!("malformed reply"),
    })
}

/// Strip control characters, so a peer cannot smuggle escape sequences into
/// text we print on a terminal or write to a log.
pub fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

async fn read_var<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let mut buf = Vec::with_capacity(10);
    loop {
        buf.push(r.read_u8().await?);
        if buf[buf.len() - 1] & 0x80 == 0 {
            return Dec(&buf).var();
        }
        ensure!(buf.len() < 10, "varint too long");
    }
}

async fn read_body<R: AsyncRead + Unpin>(r: &mut R, max: usize) -> Result<Vec<u8>> {
    let len = read_var(r).await?;
    ensure!(len <= max as u64, "message of {len} bytes exceeds limit");
    let mut buf = vec![0; len as usize];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

pub async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    read_body(r, MAX_REQUEST).await
}

pub fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut e = Enc(Vec::with_capacity(body.len() + 6));
    e.u8(kind).bytes(body);
    e.0
}

/// Hiding typing: while a key may be pressed, both sides send a message of
/// this many bytes at a steady beat, whether or not there is anything to say.
pub const COVER_SIZE: usize = 48;
/// The most data that fits in one, leaving room for an acknowledgement.
pub const COVER_DATA: usize = 32;

/// Pad frames to `COVER_SIZE` with one that the peer ignores.
pub fn pad(out: &mut Vec<u8>, cover: u8) {
    let body = [0; COVER_SIZE];
    out.extend(frame(cover, &body[..(COVER_SIZE - 2).saturating_sub(out.len())]));
}

pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u8, Vec<u8>)> {
    let kind = r.read_u8().await?;
    Ok((kind, read_body(r, MAX_FRAME).await?))
}

pub fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_id() -> SessionId {
    let mut id = [0; 16];
    getrandom::fill(&mut id).expect("system random number generator failed");
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> Vec<Request> {
        vec![
            Request::Open {
                id: [7; 16],
                user: "u".into(),
                command: "echo hi".into(),
                pty: Some(Pty { term: "xterm".into(), cols: 80, rows: 24 }),
                lossless: true,
                compress: false,
                env: vec![("LANG".into(), "C".into())],
            },
            Request::Resume { id: [1; 16], received: Some(u64::MAX), redraw: true, compress: true, cols: 1, rows: 2 },
            Request::Resume { id: [1; 16], received: None, redraw: false, compress: false, cols: 1, rows: 2 },
            Request::List,
            Request::Kill { id: [9; 16] },
            Request::Connect { host: "::1".into(), port: 65535 },
            Request::Listen { host: "h".into(), port: 0, tag: 300 },
            Request::Forwarded { tag: 1 },
        ]
    }

    #[test]
    fn requests_round_trip() {
        for r in samples() {
            let buf = r.encode();
            assert_eq!(Request::decode(Dec(&buf).bytes().unwrap()).unwrap(), r);
        }
    }

    #[test]
    fn hostile_requests_never_panic() {
        // Every truncation, plus random corruption of every sample.
        for r in samples() {
            let buf = r.encode();
            let body = Dec(&buf).bytes().unwrap();
            for n in 0..body.len() {
                assert!(Request::decode(&body[..n]).is_err());
            }
            for _ in 0..20_000 {
                let mut m = body.to_vec();
                let mut rnd = [0u8; 4];
                getrandom::fill(&mut rnd).unwrap();
                let at = rnd[0] as usize % m.len();
                m[at] = rnd[1];
                let at = rnd[2] as usize % m.len();
                m[at] = rnd[3];
                let _ = Request::decode(&m);
            }
        }
    }

    #[test]
    fn varint_limits() {
        for v in [0, 127, 128, u32::MAX as u64, u64::MAX] {
            let mut e = Enc::default();
            e.var(v);
            assert_eq!(Dec(&e.0).var().unwrap(), v);
        }
        assert!(Dec(&[0xff; 10]).var().is_err());
    }
}
