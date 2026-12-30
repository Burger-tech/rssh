//! The local terminal.

use anyhow::{Context, Result};
use std::{
    fs::File,
    io::{BufRead, BufReader, IsTerminal, Write},
    mem::MaybeUninit,
    os::fd::{AsRawFd, RawFd},
    sync::Mutex,
};
use zeroize::Zeroizing;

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

fn ask(prompt: &str) -> Result<(BufReader<File>, File)> {
    let mut tty = File::options().read(true).write(true).open("/dev/tty").context("no terminal to ask on")?;
    write!(tty, "{prompt}")?;
    Ok((BufReader::new(tty.try_clone()?), tty))
}

pub fn prompt(text: &str) -> Result<String> {
    let mut line = String::new();
    ask(text)?.0.read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

pub fn password(text: &str) -> Result<Zeroizing<String>> {
    let (mut input, mut tty) = ask(text)?;
    let fd = tty.as_raw_fd();
    let old = attributes(fd).context("no terminal to ask on")?;
    let mut quiet = old;
    quiet.c_lflag &= !libc::ECHO;
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) };
    let mut line = Zeroizing::new(String::new());
    let r = input.read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &old) };
    writeln!(tty)?;
    r?;
    Ok(Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_owned()))
}

pub fn interactive() -> bool {
    std::io::stdin().is_terminal()
}

/// What the user asked for with a `~` escape.
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Command {
    Quit,
    Detach,
    Help,
}

/// Recognizes `~.`, `~d` and `~?` at the start of a line, as ssh does.
#[derive(Default)]
pub struct Escapes {
    mid_line: bool,
    tilde: bool,
}

impl Escapes {
    /// Returns the bytes to send on, and at most one command, which ends the
    /// batch.
    pub fn filter(&mut self, input: &[u8]) -> (Vec<u8>, Option<Command>) {
        let mut out = Vec::with_capacity(input.len());
        for &b in input {
            if std::mem::take(&mut self.tilde) {
                let cmd = match b {
                    b'.' => Some(Command::Quit),
                    b'd' => Some(Command::Detach),
                    b'?' => Some(Command::Help),
                    _ => None,
                };
                if cmd.is_some() {
                    self.mid_line = false;
                    return (out, cmd);
                }
                out.push(b'~');
                self.mid_line = true;
                if b == b'~' {
                    continue;
                }
            } else if b == b'~' && !self.mid_line {
                self.tilde = true;
                continue;
            }
            out.push(b);
            self.mid_line = b != b'\r' && b != b'\n';
        }
        (out, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes() {
        let run = |parts: &[&str]| {
            let mut e = Escapes::default();
            let mut out = Vec::new();
            for p in parts {
                let (o, c) = e.filter(p.as_bytes());
                out.extend(o);
                if c.is_some() {
                    return (String::from_utf8(out).unwrap(), c);
                }
            }
            (String::from_utf8(out).unwrap(), None)
        };
        assert_eq!(run(&["~."]), ("".into(), Some(Command::Quit)));
        assert_eq!(run(&["ls\r", "~", "d"]), ("ls\r".into(), Some(Command::Detach)));
        assert_eq!(run(&["cd ~.\r"]), ("cd ~.\r".into(), None));
        assert_eq!(run(&["~~."]), ("~.".into(), None));
        assert_eq!(run(&["~/x"]), ("~/x".into(), None));
    }
}
