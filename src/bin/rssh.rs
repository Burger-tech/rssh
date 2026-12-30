use anyhow::{Context, Result, bail, ensure};
use lexopt::prelude::*;
use rssh::{
    DEFAULT_PORT,
    client::{self, Forward, Kind, Options, Target, What, copy, tty},
    config::{self, HostConfig},
    keys::{self, Identity},
    wire::{Request, SessionId, printable},
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const USAGE: &str = "\
Usage: rssh [options] [user@]host [command...]
       rssh [options] --copy FROM... TO     copy files or directories; name
                                            remote ones [user@]host:path

  -p PORT              server port (default 7722/udp)
  -i FILE              identity to use (default ~/.config/rssh/id_ed25519)
  -t, -T               force or prevent a terminal
  -L [BIND:]PORT:HOST:HOSTPORT
                       forward a local port to HOST as seen from the server
  -R [BIND:]PORT:HOST:HOSTPORT
                       forward a server port to HOST as seen from here
  -D [BIND:]PORT       run a SOCKS5 proxy here that connects from the server
  -N                   only forward ports, run nothing
      --list           list your sessions on the server
      --attach ID      return to a detached session (a unique prefix will do)
      --kill ID        end a session
      --lossless       never skip terminal output, even if the link is behind
      --no-compress    turn compression off
      --hide-typing    hide when you press keys from anyone watching the
                       network, at the cost of more traffic
      --fingerprint F  accept only this host key, without asking
      --accept-new     trust a new host's key without asking
      --pubkey         print your public key, creating one if needed
      --version, --help

Defaults for each host can be set in ~/.config/rssh/config; see rssh(1).
In a session, at the start of a line:  ~. ends it   ~d detaches   ~? helps";

#[derive(Default)]
struct Args {
    host: Option<String>,
    command: Vec<String>,
    copy: bool,
    port: Option<u16>,
    user: Option<String>,
    identity: Option<PathBuf>,
    pty: Option<bool>,
    forwards: Vec<Forward>,
    nothing: bool,
    list: bool,
    attach: Option<String>,
    kill: Option<String>,
    lossless: bool,
    no_compress: bool,
    hide_typing: bool,
    fingerprint: Option<String>,
    accept_new: bool,
    pubkey: bool,
}

fn parse() -> Result<Args> {
    let mut a = Args::default();
    let mut p = lexopt::Parser::from_env();
    while let Some(arg) = p.next()? {
        match arg {
            Short('p') => a.port = Some(p.value()?.parse()?),
            Short('l') => a.user = Some(p.value()?.string()?),
            Short('i') => a.identity = Some(p.value()?.into()),
            Short('t') => a.pty = Some(true),
            Short('T') => a.pty = Some(false),
            Short('L') => a.forwards.push(Forward::parse(&p.value()?.string()?, Kind::Local)?),
            Short('R') => a.forwards.push(Forward::parse(&p.value()?.string()?, Kind::Remote)?),
            Short('D') => a.forwards.push(Forward::parse(&p.value()?.string()?, Kind::Dynamic)?),
            Short('N') => a.nothing = true,
            Long("copy") => a.copy = true,
            Long("list") => a.list = true,
            Long("attach") => a.attach = Some(p.value()?.string()?),
            Long("kill") => a.kill = Some(p.value()?.string()?),
            Long("lossless") => a.lossless = true,
            Long("no-compress") => a.no_compress = true,
            Long("hide-typing") => a.hide_typing = true,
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
                // Everything after the host belongs to the remote command, or
                // in a copy, is another path.
                a.command = p.raw_args()?.map(|s| s.string()).collect::<Result<_, _>>()?;
            }
            other => return Err(other.unexpected().into()),
        }
    }
    Ok(a)
}

/// Combine the command line and the config file into a host to connect to.
fn target(a: &Args, spec: &str) -> Result<(Arc<Target>, HostConfig)> {
    let (user, name) = match spec.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_owned()), h),
        None => (a.user.clone(), spec),
    };
    let name = name.trim_start_matches('[').trim_end_matches(']');
    let dir = keys::config_dir()?;
    let config = config::load(&dir.join("config"), name)?;
    let host = config.host_name.clone().unwrap_or_else(|| name.to_owned());
    ensure!(!host.is_empty() && !host.contains(char::is_whitespace), "bad host name");
    let path = a.identity.clone().or(config.identity.clone()).unwrap_or_else(|| dir.join("id_ed25519"));
    let (identity, created) = identity(&path)?;
    if created {
        eprintln!(
            "rssh: created a new identity. To let it in, run this on the server:\n  rsshd authorize '{}'",
            keys::encode_public(&identity.public)
        );
    }
    let target = Target {
        host,
        port: a.port.or(config.port).unwrap_or(DEFAULT_PORT),
        user: user.or(config.user.clone()).unwrap_or_default(),
        identity,
        known_hosts: dir.join("known_hosts"),
        accept_new: a.accept_new,
        fingerprint: a.fingerprint.clone().or(config.fingerprint.clone()),
        remote_forwards: a.forwards.iter().chain(&config.forwards).any(|f| f.kind == Kind::Remote),
        connect_timeout: Duration::from_secs(10),
    };
    Ok((Arc::new(target), config))
}

fn identity(path: &Path) -> Result<(Identity, bool)> {
    Identity::load_or_create(path, || tty::password(&format!("Passphrase for {}: ", path.display())))
}

async fn copy(a: &Args, paths: Vec<&str>) -> Result<()> {
    let (to, from) = paths.split_last().context("nothing to copy")?;
    ensure!(!from.is_empty(), "--copy needs at least a source and a destination");
    let compress = |c: &HostConfig| !a.no_compress && c.compress.unwrap_or(true);
    if let Some((host, path)) = copy::remote(to) {
        ensure!(from.iter().all(|f| copy::remote(f).is_none()), "one side of a copy must be local");
        let (target, config) = target(a, host)?;
        for f in from {
            copy::put(target.clone(), Path::new(f), path, compress(&config)).await?;
        }
        return Ok(());
    }
    let to = Path::new(to);
    ensure!(from.len() == 1 || to.is_dir(), "{} is not a directory", to.display());
    let mut last: Option<(&str, _)> = None;
    for f in from {
        let (host, path) = copy::remote(f).context("neither side of the copy is remote; write host:path")?;
        if last.as_ref().is_none_or(|(h, _)| *h != host) {
            last = Some((host, target(a, host)?));
        }
        let (_, (target, config)) = last.as_ref().expect("just set");
        copy::get(target.clone(), path, to, compress(config)).await?;
    }
    Ok(())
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
    let mut a = parse()?;
    if a.pubkey {
        let path = a.identity.clone().map_or_else(|| Ok(keys::config_dir()?.join("id_ed25519")), anyhow::Ok)?;
        println!("{}", keys::encode_public(&identity(&path)?.0.public));
        return Ok(0);
    }
    let Some(host) = a.host.clone() else { bail!("no host given\n\n{USAGE}") };
    if a.copy {
        copy(&a, std::iter::once(&host).chain(&a.command).map(String::as_str).collect()).await?;
        return Ok(0);
    }
    let (target, config) = target(&a, &host)?;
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
    a.forwards.extend(config.forwards);
    let what = if let Some(id) = a.attach {
        What::Attach(find(&target, &id).await?)
    } else if a.nothing {
        What::Nothing
    } else {
        let command = a.command.join(" ");
        let pty = a.pty.unwrap_or(command.is_empty() && tty::interactive());
        What::Run { command, pty, lossless: a.lossless || config.lossless.unwrap_or(false) }
    };
    let opts = Options {
        what,
        compress: !a.no_compress && config.compress.unwrap_or(true),
        escapes: true,
        forwards: a.forwards,
        give_up: Duration::from_secs(15 * 60),
        hide_typing: a.hide_typing || config.hide_typing.unwrap_or(false),
        input: tty::stdin(),
        output: tty::stdout(),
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
