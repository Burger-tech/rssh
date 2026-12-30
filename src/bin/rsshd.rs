use anyhow::{Result, bail, ensure};
use lexopt::prelude::*;
use rssh::{
    DEFAULT_PORT,
    keys::{self, Identity},
    server,
};
use std::{net::SocketAddr, path::Path, time::Duration};

const USAGE: &str = "\
Usage: rsshd [serve] [options]     run the server for your own account
       rsshd authorize 'KEY'       let a public key in (from `rssh --pubkey`)
       rsshd fingerprint           print this host's key fingerprint

  --listen ADDR:PORT       default [::]:7722, which includes IPv4
  --linger-shell HOURS     keep a disconnected terminal this long (default 24)
  --linger-command MINS    likewise for a command without one (default 15)
  --allow-root             run as root, giving authorized keys a root shell

Files are kept in ~/.config/rssh, or $RSSH_HOME.";

fn host_key(dir: &Path) -> Result<Identity> {
    let (id, created) =
        Identity::load_or_create(&dir.join("host_ed25519"), || bail!("the host key must not have a passphrase"))?;
    if created {
        eprintln!("rsshd: created host key {}", keys::fingerprint(&id.public));
    }
    Ok(id)
}

async fn run() -> Result<()> {
    let dir = keys::config_dir()?;
    let mut listen: Option<SocketAddr> = None;
    let (mut shell, mut command) = (24u64, 15u64);
    let mut allow_root = false;
    let mut words = Vec::new();
    let mut p = lexopt::Parser::from_env();
    while let Some(arg) = p.next()? {
        match arg {
            Long("listen") => listen = Some(p.value()?.parse()?),
            Long("linger-shell") => shell = p.value()?.parse()?,
            Long("linger-command") => command = p.value()?.parse()?,
            Long("allow-root") => allow_root = true,
            Long("version") => {
                println!("rsshd {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Short('h') | Long("help") => {
                println!("{USAGE}");
                return Ok(());
            }
            Value(v) => words.push(v.string()?),
            other => return Err(other.unexpected().into()),
        }
    }
    let authorized_keys = dir.join("authorized_keys");
    match words.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["serve"] => {}
        ["fingerprint"] => {
            println!("{}", keys::fingerprint(&host_key(&dir)?.public));
            return Ok(());
        }
        ["authorize", ref key @ ..] if !key.is_empty() => {
            let line = key.join(" ");
            let grant = keys::parse_grant(&line)?;
            if keys::authorized(&authorized_keys, &grant.key)?.is_some() {
                bail!("that key is already in {}", authorized_keys.display());
            }
            keys::append_line(&authorized_keys, line.trim())?;
            println!("authorized {}", keys::fingerprint(&grant.key));
            return Ok(());
        }
        _ => bail!("{USAGE}"),
    }
    ensure!(
        allow_root || unsafe { libc::geteuid() } != 0,
        "refusing to run as root: run rsshd as the user who will log in, or pass --allow-root"
    );
    let identity = host_key(&dir)?;
    let print = keys::fingerprint(&identity.public);
    let start = |listen| {
        server::start(server::Config {
            listen,
            identity: Identity::load(&dir.join("host_ed25519"), || unreachable!("checked above"))?,
            authorized_keys: authorized_keys.clone(),
            linger_terminal: Duration::from_secs(shell.saturating_mul(3600)),
            linger_command: Duration::from_secs(command.saturating_mul(60)),
        })
    };
    let (addr, serve) = match listen {
        Some(a) => start(a)?,
        // Fall back to IPv4 where IPv6 is disabled.
        None => start((std::net::Ipv6Addr::UNSPECIFIED, DEFAULT_PORT).into())
            .or_else(|_| start((std::net::Ipv4Addr::UNSPECIFIED, DEFAULT_PORT).into()))?,
    };
    eprintln!("rsshd: listening on {addr}/udp, host key {print}");
    if !authorized_keys.exists() {
        eprintln!("rsshd: nobody can log in yet; add a key with `rsshd authorize`");
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        () = serve => {}
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("rsshd: {e:#}");
        std::process::exit(1);
    }
}
