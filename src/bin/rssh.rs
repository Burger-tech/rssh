use anyhow::{Context, Result, bail, ensure};
use lexopt::prelude::*;
use rssh::{
    DEFAULT_PORT,
    client::{self, Forward, Options, Target, What, tty},
    keys::{self, Identity},
    wire::{Request, SessionId, printable},
};
use std::{path::PathBuf, time::Duration};

const USAGE: &str = "\
Usage: rssh [options] [user@]host [command...]

  -p PORT              server port (default 7722/udp)
  -i FILE              identity to use (default ~/.config/rssh/id_ed25519)
  -t, -T               force or prevent a terminal
  -L [BIND:]PORT:HOST:HOSTPORT
                       forward a local port to HOST as seen from the server
  -R [BIND:]PORT:HOST:HOSTPORT
                       forward a server port to HOST as seen from here
  -N                   only forward ports, run nothing
      --list           list your sessions on the server
      --attach ID      return to a detached session (a unique prefix will do)
      --kill ID        end a session
      --lossless       never skip terminal output, even if the link is behind
      --no-compress    turn compression off
      --fingerprint F  accept only this host key, without asking
      --accept-new     trust a new host's key without asking
      --pubkey         print your public key, creating one if needed
      --version, --help

In a session, at the start of a line:  ~. ends it   ~d detaches   ~? helps";

struct Args {
    host: Option<String>,
    command: Vec<String>,
    port: u16,
    user: String,
    identity: Option<PathBuf>,
    pty: Option<bool>,
    forwards: Vec<Forward>,
    nothing: bool,
    list: bool,
    attach: Option<String>,
    kill: Option<String>,
    lossless: bool,
    compress: bool,
    fingerprint: Option<String>,
    accept_new: bool,
    pubkey: bool,
}

fn parse() -> Result<Args> {
    let mut a = Args {
        host: None,
        command: vec![],
        port: DEFAULT_PORT,
        user: String::new(),
        identity: None,
        pty: None,
        forwards: vec![],
        nothing: false,
        list: false,
        attach: None,
        kill: None,
        lossless: false,
        compress: true,
        fingerprint: None,
        accept_new: false,
        pubkey: false,
    };
    let mut p = lexopt::Parser::from_env();
    while let Some(arg) = p.next()? {
        match arg {
            Short('p') => a.port = p.value()?.parse()?,
            Short('l') => a.user = p.value()?.string()?,
            Short('i') => a.identity = Some(p.value()?.into()),
            Short('t') => a.pty = Some(true),
            Short('T') => a.pty = Some(false),
            Short('L') => a.forwards.push(Forward::parse(&p.value()?.string()?, false)?),
            Short('R') => a.forwards.push(Forward::parse(&p.value()?.string()?, true)?),
            Short('N') => a.nothing = true,
            Long("list") => a.list = true,
            Long("attach") => a.attach = Some(p.value()?.string()?),
            Long("kill") => a.kill = Some(p.value()?.string()?),
            Long("lossless") => a.lossless = true,
            Long("no-compress") => a.compress = false,
            Long("fingerprint") => a.fingerprint = Some(p.value()?.string()?),
            Long("accept-new") => a.accept_new = true,
            Long("pubkey") => a.pubkey = true,
            Long("version") => {
                println!("rssh {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            Short('h') | Long("help") => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            Value(v) => {
                a.host = Some(v.string()?);
                // Everything after the host belongs to the remote command.
                a.command = p.raw_args()?.map(|s| s.string()).collect::<Result<_, _>>()?;
            }
            other => return Err(other.unexpected().into()),
        }
    }
    Ok(a)
}

/// Find the one session whose id starts with `prefix`.
async fn find(target: &Target, prefix: &str) -> Result<SessionId> {
    let text = String::from_utf8(target.ask(Request::List).await?)?;
    let ids: Vec<_> = text.lines().filter_map(|l| l.split(' ').next()).filter(|i| i.starts_with(prefix)).collect();
    match ids[..] {
        [id] => Ok(u128::from_str_radix(id, 16).context("bad session id from server")?.to_be_bytes()),
        [] => bail!("no session matches {prefix:?}"),
        _ => bail!("{prefix:?} matches {} sessions", ids.len()),
    }
}

async fn run() -> Result<i32> {
    let a = parse()?;
    let dir = keys::config_dir()?;
    let path = a.identity.unwrap_or_else(|| dir.join("id_ed25519"));
    let ask = || tty::password(&format!("Passphrase for {}: ", path.display()));
    if a.pubkey {
        println!("{}", keys::encode_public(&Identity::load_or_create(&path, ask)?.0.public));
        return Ok(0);
    }
    let Some(host) = a.host else { bail!("no host given\n\n{USAGE}") };
    let (identity, created) = Identity::load_or_create(&path, ask)?;
    if created {
        eprintln!(
            "rssh: created a new identity. To let it in, run this on the server:\n  rsshd authorize '{}'",
            keys::encode_public(&identity.public)
        );
    }
    let (user, host) = match host.rsplit_once('@') {
        Some((u, h)) => (u.to_owned(), h.to_owned()),
        None => (a.user, host),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']').to_owned();
    ensure!(!host.is_empty() && !host.contains(char::is_whitespace), "bad host name");
    let target = Target {
        host,
        port: a.port,
        user,
        identity,
        known_hosts: dir.join("known_hosts"),
        accept_new: a.accept_new,
        fingerprint: a.fingerprint,
        remote_forwards: a.forwards.iter().any(|f| f.remote),
        connect_timeout: Duration::from_secs(10),
    };
    if a.list {
        let text = target.ask(Request::List).await?;
        String::from_utf8_lossy(&text).lines().for_each(|l| println!("{}", printable(l)));
        return Ok(0);
    }
    if let Some(id) = a.kill {
        let id = find(&target, &id).await?;
        target.ask(Request::Kill { id }).await?;
        return Ok(0);
    }
    let what = if let Some(id) = a.attach {
        What::Attach(find(&target, &id).await?)
    } else if a.nothing {
        What::Nothing
    } else {
        let command = a.command.join(" ");
        let pty = a.pty.unwrap_or(command.is_empty() && tty::interactive());
        What::Run { command, pty, lossless: a.lossless }
    };
    let opts = Options {
        what,
        compress: a.compress,
        escapes: true,
        forwards: a.forwards,
        give_up: Duration::from_secs(15 * 60),
    };
    client::run(target, opts).await
}

fn main() {
    let rt = tokio::runtime::Runtime::new().expect("cannot start runtime");
    let status = rt.block_on(run()).unwrap_or_else(|e| {
        tty::restore();
        eprintln!("rssh: {e:#}");
        255
    });
    // Skips waiting for the thread that is still blocked reading stdin.
    std::process::exit(status);
}
