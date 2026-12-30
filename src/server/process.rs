//! Spawning commands, with or without a pseudo-terminal.

use crate::wire::Pty;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::{CStr, CString, OsStr, OsString},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, process::CommandExt},
    },
    sync::{Arc, Mutex},
};
use tokio::{io::unix::AsyncFd, net::unix::pipe};

pub struct User {
    pub name: String,
    pub home: OsString,
    pub shell: OsString,
}

/// The account this process runs as.
pub fn current_user() -> Result<User> {
    // getpwuid's static buffer is safe here: called once, before any threads.
    let pw = unsafe { libc::getpwuid(libc::geteuid()) };
    ensure!(!pw.is_null(), "the current user has no passwd entry");
    let get = |p: *const libc::c_char| unsafe { CStr::from_ptr(p) }.to_bytes().to_vec();
    let (name, home, shell) = unsafe { (get((*pw).pw_name), get((*pw).pw_dir), get((*pw).pw_shell)) };
    let os = |b: Vec<u8>| OsStr::from_bytes(&b).to_owned();
    Ok(User {
        name: String::from_utf8(name).context("user name is not UTF-8")?,
        home: os(home),
        shell: if shell.is_empty() { "/bin/sh".into() } else { os(shell) },
    })
}

/// Client environment variables we accept. Anything else could change how
/// programs load code (LD_PRELOAD and friends).
fn env_allowed(name: &str) -> bool {
    matches!(name, "LANG" | "COLORTERM") || name.starts_with("LC_")
}

fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 }
}

pub struct Spawned {
    pub child: tokio::process::Child,
    pub pid: i32,
    pub io: Io,
}

/// Our side of what the command reads and writes.
pub enum Io {
    Pty(Arc<AsyncFd<OwnedFd>>),
    Pipes { stdin: pipe::Sender, stdout: pipe::Receiver, stderr: pipe::Receiver },
}

pub struct Spec<'a> {
    pub user: &'a User,
    /// Empty for a login shell.
    pub command: &'a str,
    /// What the client asked for, when a forced command replaced it.
    pub original: Option<&'a str>,
    pub pty: Option<&'a Pty>,
    pub env: &'a [(String, String)],
    pub peer: String,
}

pub fn spawn(spec: &Spec) -> Result<Spawned> {
    let shell = &spec.user.shell;
    let mut cmd = std::process::Command::new(shell);
    if spec.command.is_empty() {
        let base = std::path::Path::new(shell).file_name().unwrap_or(shell);
        let mut arg0 = OsString::from("-");
        arg0.push(base);
        cmd.arg0(arg0);
    } else {
        cmd.arg("-c").arg(spec.command);
    }
    cmd.current_dir(if std::path::Path::new(&spec.user.home).is_dir() { &spec.user.home } else { OsStr::new("/") });
    cmd.env_clear();
    for (k, v) in spec.env.iter().filter(|(k, v)| env_allowed(k) && !v.contains('\0') && !k.contains(['\0', '='])) {
        cmd.env(k, v);
    }
    for k in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("PATH", std::env::var_os("PATH").unwrap_or("/usr/local/bin:/usr/bin:/bin".into()))
        .env("HOME", &spec.user.home)
        .env("USER", &spec.user.name)
        .env("LOGNAME", &spec.user.name)
        .env("SHELL", shell)
        .env("RSSH_CLIENT", &spec.peer);
    if let Some(o) = spec.original.filter(|o| !o.contains('\0')) {
        cmd.env("RSSH_ORIGINAL_COMMAND", o);
    }

    // openpty cannot set close-on-exec atomically, so keep other spawns from
    // forking in between and leaking the master into an unrelated child.
    static SPAWN: Mutex<()> = Mutex::new(());
    let _guard = SPAWN.lock().unwrap_or_else(|e| e.into_inner());

    let io = if let Some(p) = spec.pty {
        cmd.env("TERM", CString::new(p.term.as_str()).map_or("dumb", |_| p.term.as_str()));
        let (mut m, mut s) = (-1, -1);
        // Some systems declare the last two parameters as mutable.
        let mut ws = winsize(p.cols, p.rows);
        #[allow(clippy::unnecessary_mut_passed)]
        let r = unsafe { libc::openpty(&mut m, &mut s, std::ptr::null_mut(), std::ptr::null_mut(), &mut ws) };
        ensure!(r == 0, "openpty: {}", io::Error::last_os_error());
        let (m, s) = unsafe { (OwnedFd::from_raw_fd(m), OwnedFd::from_raw_fd(s)) };
        unsafe {
            libc::fcntl(m.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(s.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(m.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK);
        }
        cmd.stdin(s.try_clone()?).stdout(s.try_clone()?).stderr(s);
        // SAFETY: the AsyncFd owns `m`, so the descriptor stays open and keeps
        // its number for as long as it is registered.
        Io::Pty(Arc::new(unsafe { AsyncFd::register(m) }.map_err(io::Error::from)?))
    } else {
        // Letting tokio make the pipes would register them only once the command
        // runs. If it has already ended by then, NetBSD refuses.
        let (stdin, i) = pipe::pipe()?;
        let (o, stdout) = pipe::pipe()?;
        let (e, stderr) = pipe::pipe()?;
        cmd.stdin(i.into_blocking_fd()?).stdout(o.into_blocking_fd()?).stderr(e.into_blocking_fd()?);
        Io::Pipes { stdin, stdout, stderr }
    };

    let has_pty = spec.pty.is_some();
    // Only async-signal-safe calls are allowed between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 || (has_pty && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0) {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = tokio::process::Command::from(cmd)
        .spawn()
        .with_context(|| format!("cannot run {}", shell.to_string_lossy()))?;
    let pid = child.id().context("child has no pid")? as i32;
    Ok(Spawned { child, pid, io })
}

pub fn set_size(master: &AsyncFd<OwnedFd>, cols: u16, rows: u16) {
    let ws = winsize(cols, rows);
    unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &ws) };
}

fn check(n: isize) -> io::Result<usize> {
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// Read from a pty. Linux reports EIO once the last slave is closed, which is
/// simply the end of the output.
pub async fn pty_read(fd: &AsyncFd<OwnedFd>, buf: &mut [u8]) -> io::Result<usize> {
    let r = fd
        .async_io(tokio::io::Interest::READABLE, |f| {
            check(unsafe { libc::read(f.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) })
        })
        .await;
    match r {
        Err(e) if e.raw_os_error() == Some(libc::EIO) => Ok(0),
        r => r,
    }
}

pub async fn pty_write(fd: &AsyncFd<OwnedFd>, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = fd
            .async_io(tokio::io::Interest::WRITABLE, |f| {
                check(unsafe { libc::write(f.as_raw_fd(), data.as_ptr().cast(), data.len()) })
            })
            .await?;
        data = &data[n..];
    }
    Ok(())
}
