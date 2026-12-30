//! Identities, `known_hosts` and `authorized_keys`. Keys are Ed25519 only and
//! use OpenSSH's file formats, so ssh-keygen can manage them.

#[cfg(unix)]
use anyhow::ensure;
use anyhow::{Context, Result, bail};
use ssh_key::{
    HashAlg, LineEnding, PrivateKey, PublicKey,
    private::{Ed25519Keypair, KeypairData},
    public::{Ed25519PublicKey, KeyData},
};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

pub type PubKey = [u8; 32];

const SPKI_PREFIX: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
const PKCS8_PREFIX: [u8; 16] =
    [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];

pub fn to_spki(key: &PubKey) -> Vec<u8> {
    [&SPKI_PREFIX[..], key].concat()
}

pub fn from_spki(der: &[u8]) -> Option<PubKey> {
    der.strip_prefix(&SPKI_PREFIX)?.try_into().ok()
}

fn openssh(key: &PubKey) -> PublicKey {
    PublicKey::new(KeyData::Ed25519(Ed25519PublicKey(*key)), "")
}

pub fn fingerprint(key: &PubKey) -> String {
    openssh(key).fingerprint(HashAlg::Sha256).to_string()
}

pub fn encode_public(key: &PubKey) -> String {
    openssh(key).to_openssh().expect("encoding an Ed25519 key cannot fail").trim().to_owned()
}

pub fn parse_public(s: &str) -> Result<PubKey> {
    match PublicKey::from_openssh(s.trim())?.key_data() {
        KeyData::Ed25519(k) => Ok(k.0),
        _ => bail!("only ssh-ed25519 keys are supported"),
    }
}

/// `$RSSH_HOME`, else `$XDG_CONFIG_HOME/rssh`, else `~/.config/rssh`, or
/// `%APPDATA%\\rssh` on Windows.
pub fn config_dir() -> Result<PathBuf> {
    let var = |k| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        return var("RSSH_HOME").or_else(|| var("APPDATA").map(|p| p.join("rssh"))).context("APPDATA is not set");
    }
    var("RSSH_HOME")
        .or_else(|| var("XDG_CONFIG_HOME").map(|p| p.join("rssh")))
        .or_else(|| var("HOME").map(|p| p.join(".config/rssh")))
        .context("HOME is not set")
}

fn create_parent(path: &Path) -> Result<()> {
    if let Some(dir) = path.parent() {
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        b.mode(0o700);
        b.recursive(true).create(dir)?;
    }
    Ok(())
}

/// Options for creating files nobody else may read. On Windows, files inside a
/// user's profile are private already.
fn private() -> fs::OpenOptions {
    #[allow(unused_mut)]
    let mut o = fs::OpenOptions::new();
    #[cfg(unix)]
    o.mode(0o600);
    o
}

pub struct Identity {
    seed: Zeroizing<[u8; 32]>,
    pub public: PubKey,
}

impl Identity {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut seed[..]).expect("system random number generator failed");
        let public = Ed25519Keypair::from_seed(&seed).public.0;
        Self { seed, public }
    }

    pub fn load(path: &Path, passphrase: impl FnOnce() -> Result<Zeroizing<String>>) -> Result<Self> {
        #[allow(unused_variables)]
        let meta = fs::metadata(path).with_context(|| format!("cannot open {}", path.display()))?;
        #[cfg(unix)]
        ensure!(meta.mode() & 0o077 == 0, "{} is readable by other users; run chmod 600 on it", path.display());
        let pem = Zeroizing::new(fs::read(path)?);
        let mut key = PrivateKey::from_openssh(&pem[..])
            .with_context(|| format!("{} is not an OpenSSH private key", path.display()))?;
        if key.is_encrypted() {
            key = key.decrypt(passphrase()?.as_bytes()).context("wrong passphrase")?;
        }
        let KeypairData::Ed25519(pair) = key.key_data() else {
            bail!("{} is not an Ed25519 key", path.display());
        };
        Ok(Self { seed: Zeroizing::new(pair.private.to_bytes()), public: pair.public.0 })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        create_parent(path)?;
        let key = PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&self.seed)), "")?;
        let mut f = private().write(true).create_new(true).open(path)?;
        f.write_all(key.to_openssh(LineEnding::LF)?.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }

    /// Load the key at `path`, creating it first if it does not exist.
    pub fn load_or_create(path: &Path, passphrase: impl FnOnce() -> Result<Zeroizing<String>>) -> Result<(Self, bool)> {
        if path.exists() {
            return Ok((Self::load(path, passphrase)?, false));
        }
        let id = Self::generate();
        id.save(path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok((id, true))
    }

    pub fn pkcs8(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([&PKCS8_PREFIX[..], &self.seed[..]].concat())
    }
}

/// What `known_hosts` says about a host.
pub fn known_host(path: &Path, name: &str) -> Result<Option<PubKey>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    for line in text.lines() {
        if let Some((host, key)) = line.trim().split_once(' ')
            && host == name
        {
            return Ok(Some(parse_public(key).with_context(|| format!("bad entry for {name} in {}", path.display()))?));
        }
    }
    Ok(None)
}

pub fn add_known_host(path: &Path, name: &str, key: &PubKey) -> Result<()> {
    append_line(path, &format!("{name} {}", encode_public(key)))
}

pub fn append_line(path: &Path, line: &str) -> Result<()> {
    create_parent(path)?;
    let mut text = String::new();
    if fs::read(path).is_ok_and(|b| !b.is_empty() && !b.ends_with(b"\n")) {
        text.push('\n');
    }
    text.push_str(line);
    text.push('\n');
    let mut f = private().append(true).create(true).open(path)?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// One usable line of `authorized_keys`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Grant {
    pub key: PubKey,
    pub command: Option<String>,
    pub no_forwarding: bool,
}

/// Parse `[options] ssh-ed25519 AAAA... [comment]`. An option we do not
/// implement is an error, not something to skip: ignoring a restriction would
/// silently grant more than the administrator intended.
pub fn parse_grant(line: &str) -> Result<Grant> {
    let mut grant = Grant::default();
    let mut rest = line.trim();
    if !rest.starts_with("ssh-") {
        loop {
            let end = rest.find([',', ' ', '=']).context("missing key")?;
            let (name, tail) = rest.split_at(end);
            rest = tail;
            match name {
                "no-forwarding" => grant.no_forwarding = true,
                "command" => {
                    rest = rest.strip_prefix("=\"").context("command needs a quoted value")?;
                    let mut value = String::new();
                    let mut chars = rest.char_indices();
                    loop {
                        match chars.next().context("unterminated quote")? {
                            (i, '"') => {
                                rest = &rest[i + 1..];
                                break;
                            }
                            (_, '\\') => value.push(chars.next().context("unterminated quote")?.1),
                            (_, c) => value.push(c),
                        }
                    }
                    grant.command = Some(value);
                }
                other => bail!("unsupported option {other:?}"),
            }
            match rest.strip_prefix(',') {
                Some(r) => rest = r,
                None => break,
            }
        }
        rest = rest.strip_prefix(' ').context("missing key")?;
    }
    grant.key = parse_public(rest)?;
    Ok(grant)
}

#[cfg(unix)]
/// Look a key up in `authorized_keys`. Read on every use, so removing a line
/// takes effect at once.
pub fn authorized(path: &Path, key: &PubKey) -> Result<Option<Grant>> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
    };
    let me = unsafe { libc::geteuid() };
    ensure!(meta.uid() == me || meta.uid() == 0, "{} belongs to another user", path.display());
    ensure!(meta.mode() & 0o022 == 0, "{} is writable by other users", path.display());
    for (n, line) in fs::read_to_string(path)?.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_grant(line) {
            Ok(g) if g.key == *key => return Ok(Some(g)),
            Ok(_) => {}
            Err(e) => eprintln!("rsshd: {}:{}: ignoring line: {e:#}", path.display(), n + 1),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants() {
        let key = Identity::generate().public;
        let k = encode_public(&key);
        assert_eq!(parse_grant(&k).unwrap(), Grant { key, ..Default::default() });
        assert_eq!(parse_grant(&format!("{k} me@laptop")).unwrap().key, key);
        let g = parse_grant(&format!(r#"command="echo \"a, b\"",no-forwarding {k} me"#)).unwrap();
        assert_eq!(g.command.as_deref(), Some(r#"echo "a, b""#));
        assert!(g.no_forwarding);
        for bad in
            [format!("from=\"10.0.0.0/8\" {k}"), format!("restrict {k}"), format!("command=\"x {k}"), "junk".into()]
        {
            assert!(parse_grant(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn identity_file_round_trip() {
        let dir = std::env::temp_dir().join(format!("rssh-keys-{}", std::process::id()));
        let path = dir.join("id");
        let (a, created) = Identity::load_or_create(&path, || unreachable!()).unwrap();
        let (b, again) = Identity::load_or_create(&path, || unreachable!()).unwrap();
        assert!(created && !again && a.public == b.public && *a.pkcs8() == *b.pkcs8());
        #[cfg(unix)]
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(from_spki(&to_spki(&a.public)), Some(a.public));
        fs::remove_dir_all(dir).unwrap();
    }
}
