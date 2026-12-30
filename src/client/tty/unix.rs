use anyhow::{Context, Result};
use std::{
    fs::File,
    io::{Read, Write},
    mem::MaybeUninit,
    os::fd::{AsRawFd, RawFd},
    sync::Mutex,
};

/// Settings to put back, whichever way the process exits.
static SAVED: Mutex<Option<libc::termios>> = Mutex::new(None);

fn attributes(fd: RawFd) -> Option<libc::termios> {
    let mut t = MaybeUninit::uninit();
    (unsafe { libc::tcgetattr(fd, t.as_mut_ptr()) } == 0).then(|| unsafe { t.assume_init() })
}

pub fn raw_mode() {
    if let Some(old) = attributes(0) {
        let mut raw = old;
        unsafe {
            libc::cfmakeraw(&mut raw);
            libc::tcsetattr(0, libc::TCSADRAIN, &raw);
        }
        SAVED.lock().unwrap().get_or_insert(old);
    }
}

pub fn restore() {
    if let Some(old) = SAVED.lock().unwrap().take() {
        unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &old) };
    }
}

/// Columns and rows.
pub fn size() -> (u16, u16) {
    let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    for fd in [0, 1, 2] {
        if unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
            return (ws.ws_col, ws.ws_row);
        }
    }
    (80, 24)
}

pub fn stdin() -> Box<dyn Read + Send> {
    Box::new(std::io::stdin())
}

pub fn stdout() -> Box<dyn Write + Send> {
    Box::new(std::io::stdout())
}

/// The terminal itself, even when standard input is redirected.
pub(super) fn open() -> Result<(File, File)> {
    let tty = File::options().read(true).write(true).open("/dev/tty").context("no terminal to ask on")?;
    Ok((tty.try_clone()?, tty))
}

/// Run `f` with echo off.
pub(super) fn quietly<T>(input: &File, f: impl FnOnce() -> T) -> Result<T> {
    let fd = input.as_raw_fd();
    let old = attributes(fd).context("no terminal to ask on")?;
    let mut quiet = old;
    quiet.c_lflag &= !libc::ECHO;
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) };
    let r = f();
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &old) };
    Ok(r)
}
