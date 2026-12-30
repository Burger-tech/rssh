//! The local terminal.

#[cfg(unix)]
#[path = "unix.rs"]
mod os;
#[cfg(windows)]
#[path = "windows.rs"]
mod os;

pub use os::{raw_mode, restore, size, stdin, stdout};

use anyhow::Result;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use zeroize::Zeroizing;

pub fn prompt(text: &str) -> Result<String> {
    let (input, mut output) = os::open()?;
    write!(output, "{text}")?;
    let mut line = String::new();
    BufReader::new(input).read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

pub fn password(text: &str) -> Result<Zeroizing<String>> {
    let (input, mut output) = os::open()?;
    write!(output, "{text}")?;
    let mut line = Zeroizing::new(String::new());
    os::quietly(&input, || BufReader::new(&input).read_line(&mut line))??;
    writeln!(output)?;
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
