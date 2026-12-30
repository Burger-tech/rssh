//! The client's config file, a small subset of ssh's format: `Host` lines
//! with patterns, followed by the settings that apply to matching hosts. The
//! first value found for a setting wins, except forwards, which add up.

use crate::client::{Forward, Kind};
use anyhow::{Context, Result, bail, ensure};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, PartialEq)]
pub struct HostConfig {
    pub host_name: Option<String>,
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity: Option<PathBuf>,
    pub fingerprint: Option<String>,
    pub compress: Option<bool>,
    pub lossless: Option<bool>,
    pub hide_typing: Option<bool>,
    pub forwards: Vec<Forward>,
}

pub fn load(path: &Path, host: &str) -> Result<HostConfig> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse(&text, host).with_context(|| path.display().to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(HostConfig::default()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Match `*` and `?` wildcards, ignoring case.
fn matches(pattern: &[u8], name: &[u8]) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some((b'*', p)), _) => matches(p, name) || (!name.is_empty() && matches(pattern, &name[1..])),
        (Some((b'?', p)), Some((_, n))) => matches(p, n),
        (Some((a, p)), Some((b, n))) => a.eq_ignore_ascii_case(b) && matches(p, n),
        _ => false,
    }
}

fn applies(patterns: &str, host: &str) -> bool {
    let mut hit = false;
    for p in patterns.split_whitespace() {
        match p.strip_prefix('!') {
            Some(p) if matches(p.as_bytes(), host.as_bytes()) => return false,
            Some(_) => {}
            None => hit |= matches(p.as_bytes(), host.as_bytes()),
        }
    }
    hit
}

fn home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::home_dir()) {
        (Some(rest), Some(h)) => h.join(rest),
        _ => path.into(),
    }
}

fn parse(text: &str, host: &str) -> Result<HostConfig> {
    let mut c = HostConfig::default();
    let mut active = true;
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once(|c: char| c.is_whitespace() || c == '=').unwrap_or((line, ""));
        let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim_matches('"');
        // Report mistakes in every section, not only when it happens to apply.
        apply(&mut c, &mut active, key, value, host).with_context(|| format!("line {}", n + 1))?;
    }
    Ok(c)
}

fn apply(c: &mut HostConfig, active: &mut bool, key: &str, value: &str, host: &str) -> Result<()> {
    ensure!(!value.is_empty(), "{key} needs a value");
    let yes = || match value.to_ascii_lowercase().as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => bail!("{key} must be yes or no"),
    };
    fn set<T>(active: bool, slot: &mut Option<T>, value: T) {
        if active && slot.is_none() {
            *slot = Some(value);
        }
    }
    let on = *active;
    match key.to_ascii_lowercase().as_str() {
        "host" => *active = applies(value, host),
        "hostname" => set(on, &mut c.host_name, value.into()),
        "user" => set(on, &mut c.user, value.into()),
        "port" => set(on, &mut c.port, value.parse().context("bad port")?),
        "identityfile" => set(on, &mut c.identity, home(value)),
        "fingerprint" => set(on, &mut c.fingerprint, value.into()),
        "compression" => set(on, &mut c.compress, yes()?),
        "lossless" => set(on, &mut c.lossless, yes()?),
        "hidetyping" => set(on, &mut c.hide_typing, yes()?),
        k @ ("localforward" | "remoteforward" | "dynamicforward") => {
            let kind = match k {
                "localforward" => Kind::Local,
                "remoteforward" => Kind::Remote,
                _ => Kind::Dynamic,
            };
            // ssh separates the two halves with a space, the command line with
            // a colon.
            let f = Forward::parse(&value.split_whitespace().collect::<Vec<_>>().join(":"), kind)?;
            if on {
                c.forwards.push(f);
            }
        }
        _ => bail!("unknown setting {key}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "
        # defaults first would win, so they go last
        Host web db-*  !db-old
            HostName = 10.0.0.5
            Port 9000
            LocalForward 8080 localhost:80
        Host db-*
            User admin
            Port 1
            DynamicForward 1080
        Host *
            User me
            HideTyping yes
    ";

    #[test]
    fn first_match_wins() {
        let c = parse(TEXT, "DB-1").unwrap();
        assert_eq!((c.host_name.as_deref(), c.port, c.user.as_deref()), (Some("10.0.0.5"), Some(9000), Some("admin")));
        assert_eq!((c.forwards.len(), c.hide_typing), (2, Some(true)));
        let c = parse(TEXT, "db-old").unwrap();
        assert_eq!((c.host_name, c.port), (None, Some(1)));
        let c = parse(TEXT, "elsewhere").unwrap();
        assert_eq!((c.port, c.user.as_deref(), c.forwards.len()), (None, Some("me"), 0));
    }

    #[test]
    fn mistakes_are_reported() {
        for bad in ["Prot 1", "Port x", "User", "Compression maybe", "Host other\nLocalForward 1"] {
            assert!(parse(bad, "h").is_err(), "{bad}");
        }
    }
}
