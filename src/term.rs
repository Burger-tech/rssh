//! Terminal state tracking.
//!
//! The server keeps a model of each session's screen so it can send "what the
//! screen looks like now" in place of output the client has fallen behind on.
//! `vt100` models the cells. `Scanner` covers what that needs around it: the
//! modes vt100 ignores, line-drawing characters, and any escape sequence cut
//! in half at the point where a snapshot is taken.

use std::{collections::BTreeMap, num::NonZeroU16, panic::AssertUnwindSafe};

/// Cap on a half-received escape sequence that we are prepared to repeat.
const MAX_PARTIAL: usize = 64 * 1024;
/// Modes that switch to the alternate screen.
const ALT_SCREEN: [u16; 3] = [47, 1047, 1049];
/// Synchronized output only brackets a redraw; replaying it could freeze the
/// client's terminal.
const SYNC_OUTPUT: u16 = 2026;

#[derive(Clone, Copy, PartialEq, Default)]
enum State {
    #[default]
    Ground,
    Utf8(u8),
    Escape,
    /// ESC plus an intermediate byte such as `(`.
    EscapeInter,
    Csi,
    /// OSC, DCS, SOS, PM or APC: runs until ST or BEL.
    Str,
    StrEscape,
}

#[derive(Default)]
pub struct Scanner {
    state: State,
    /// Bytes of the sequence in progress; empty in the ground state.
    partial: Vec<u8>,
    /// Last value of every DEC private mode seen.
    modes: BTreeMap<u16, bool>,
    margins: Option<Vec<u8>>,
    /// Whether G0 and G1 hold line-drawing characters, and which is in use.
    drawing: [bool; 2],
    shifted: bool,
}

impl Scanner {
    /// Advance over `data`. Returns a translated copy if it contained
    /// line-drawing characters, which are rewritten as Unicode.
    pub fn scan(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        let mut out: Option<Vec<u8>> = None;
        for (i, &b) in data.iter().enumerate() {
            let was_ground = self.state == State::Ground;
            self.step(b);
            let glyph = (was_ground && self.drawing[self.shifted as usize]).then(|| line_glyph(b)).flatten();
            if let Some(g) = glyph {
                let o = out.get_or_insert_with(|| data[..i].to_vec());
                o.extend_from_slice(g.encode_utf8(&mut [0; 4]).as_bytes());
            } else if let Some(o) = &mut out {
                o.push(b);
            }
        }
        out
    }

    fn step(&mut self, b: u8) {
        use State::*;
        let next = match (self.state, b) {
            // CAN and SUB abort anything; ESC restarts, except inside a string
            // where it may begin the terminator.
            (_, 0x18 | 0x1a) => Ground,
            (Str, 0x1b) => StrEscape,
            (Str, 0x07) => Ground,
            (Str, _) => Str,
            (StrEscape, b'\\') => Ground,
            (_, 0x1b) => {
                self.partial.clear();
                Escape
            }
            (Ground, _) => match b {
                0x0e => {
                    self.shifted = true;
                    Ground
                }
                0x0f => {
                    self.shifted = false;
                    Ground
                }
                0xc2..=0xdf => Utf8(1),
                0xe0..=0xef => Utf8(2),
                0xf0..=0xf4 => Utf8(3),
                _ => Ground,
            },
            (Utf8(n), 0x80..=0xbf) if n > 1 => Utf8(n - 1),
            (Utf8(_), _) => Ground,
            (Escape | StrEscape, _) => match b {
                b'[' => {
                    self.partial.truncate(1);
                    Csi
                }
                b']' | b'P' | b'X' | b'^' | b'_' => Str,
                0x20..=0x2f => EscapeInter,
                b'c' => {
                    self.reset();
                    Ground
                }
                0x00..=0x1f => Escape,
                _ => Ground,
            },
            (EscapeInter, 0x20..=0x2f) => EscapeInter,
            (EscapeInter, _) => {
                match self.partial.get(1) {
                    Some(b'(') => self.drawing[0] = b == b'0',
                    Some(b')') => self.drawing[1] = b == b'0',
                    _ => {}
                }
                Ground
            }
            (Csi, 0x40..=0x7e) => {
                self.csi(b);
                Ground
            }
            (Csi, _) => Csi,
        };
        self.state = next;
        if next == Ground {
            self.partial.clear();
        } else if self.partial.len() < MAX_PARTIAL {
            self.partial.push(b);
        }
    }

    fn csi(&mut self, last: u8) {
        let params = self.partial.get(2..).unwrap_or_default();
        match (params.first(), last) {
            (Some(b'?'), b'h' | b'l') => {
                for p in params[1..].split(|&c| c == b';') {
                    if let Some(n) = std::str::from_utf8(p).ok().and_then(|p| p.parse().ok()) {
                        if ALT_SCREEN.contains(&n) {
                            self.modes.retain(|m, _| !ALT_SCREEN.contains(m));
                        }
                        if n != SYNC_OUTPUT {
                            self.modes.insert(n, last == b'h');
                        }
                    }
                }
            }
            (None | Some(b'0'..=b'9' | b';'), b'r') => {
                self.margins = (!params.is_empty()).then(|| params.to_vec());
            }
            (Some(b'!'), b'p') => self.margins = None,
            _ => {}
        }
    }

    fn reset(&mut self) {
        *self = Self { state: self.state, partial: std::mem::take(&mut self.partial), ..Self::default() };
    }

    /// Escape codes that undo whatever modes are still on, for a client that
    /// leaves while a full-screen program is running.
    pub fn restore(&self) -> Vec<u8> {
        let mut out = b"\x18\x1b[0m\x1b(B\x0f".to_vec();
        if self.margins.is_some() {
            out.extend(b"\x1b7\x1b[r\x1b8");
        }
        // Cursor visibility and autowrap are on by default; the rest are off.
        for (&mode, &on) in &self.modes {
            let default = mode == 25 || mode == 7;
            if on != default {
                set_mode(&mut out, mode, default);
            }
        }
        out
    }
}

fn set_mode(out: &mut Vec<u8>, mode: u16, on: bool) {
    out.extend(format!("\x1b[?{mode}{}", if on { 'h' } else { 'l' }).bytes());
}

/// The DEC Special Graphics set, as used by ncurses for boxes and lines.
fn line_glyph(b: u8) -> Option<char> {
    const GLYPHS: &str = "◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·";
    GLYPHS.chars().nth(b.checked_sub(0x60)? as usize)
}

pub struct Term {
    scanner: Scanner,
    parser: vt100::Parser,
}

fn dim(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n.clamp(1, 1000)).expect("clamped above zero")
}

impl Term {
    pub fn new(rows: u16, cols: u16) -> Self {
        Self { scanner: Scanner::default(), parser: vt100::Parser::new(dim(rows), dim(cols), 0) }
    }

    pub fn process(&mut self, data: &[u8]) {
        let translated = self.scanner.scan(data);
        let input = translated.as_deref().unwrap_or(data);
        // The output is arbitrary, so a bug in the emulator must cost us a
        // blank model of the screen rather than the session.
        let parser = &mut self.parser;
        if std::panic::catch_unwind(AssertUnwindSafe(|| parser.process(input))).is_err() {
            let (rows, cols) = parser.screen().size();
            *parser = vt100::Parser::new(rows, cols, 0);
        }
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        self.parser.screen_mut().set_size(dim(rows), dim(cols));
    }

    pub fn screen(&self) -> vt100::Screen {
        self.parser.screen().clone()
    }

    /// Bytes that bring a terminal to the current state, whatever it showed
    /// before, or cheaper ones if it is known to show `prev`.
    pub fn snapshot(&self, prev: Option<&vt100::Screen>) -> Vec<u8> {
        let screen = self.parser.screen();
        let prev = prev.filter(|p| p.size() == screen.size() && p.alternate_screen() == screen.alternate_screen());
        // CAN aborts any sequence the client is in the middle of.
        let mut out = b"\x18\x1b(B\x0f".to_vec();
        for (&mode, &on) in &self.scanner.modes {
            // Re-entering the alternate screen would clear it under a diff.
            if prev.is_none() || !ALT_SCREEN.contains(&mode) {
                set_mode(&mut out, mode, on);
            }
        }
        // The painting below positions absolutely over the whole screen.
        let origin = self.scanner.modes.get(&6) == Some(&true);
        if origin {
            set_mode(&mut out, 6, false);
        }
        if self.scanner.margins.is_some() || prev.is_none() {
            out.extend(b"\x1b[r");
        }
        match prev {
            // Homing for the margins moved the cursor, so say where it was.
            Some(p) => {
                let (r, c) = p.cursor_position();
                out.extend(format!("\x1b[{};{}H", r + 1, c + 1).bytes());
                out.extend(screen.state_diff(p).bytes());
            }
            None => {
                out.extend(b"\x1b[0m");
                out.extend(screen.state_formatted().bytes());
            }
        }
        if let Some(m) = &self.scanner.margins {
            let (r, c) = screen.cursor_position();
            out.extend(b"\x1b[");
            out.extend(m);
            out.extend(format!("r\x1b[{};{}H", r + 1, c + 1).bytes());
        }
        if origin {
            set_mode(&mut out, 6, true);
        }
        for (set, on) in [(b'(', self.scanner.drawing[0]), (b')', self.scanner.drawing[1])] {
            if on {
                out.extend([0x1b, set, b'0']);
            }
        }
        if self.scanner.shifted {
            out.push(0x0e);
        }
        out.extend(&self.scanner.partial);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(t: &Term) -> String {
        t.parser.screen().contents()
    }

    /// Cutting a stream anywhere and bridging the cut with a snapshot must
    /// leave a terminal exactly where the full stream would.
    #[test]
    fn snapshot_at_every_cut_point() {
        let stream = "$ ls\r\n\x1b[1;34mdir\x1b[0m héllo 日本 🦀\r\n\x1b]0;title\x07\x1b[?2004h\x1b(0lqk\x1b(B box\r\n\
            \x1b[?1049h\x1b[2J\x1b[3;5Hfull\x1b[2;6r\x1b[7mscreen\x1b[0m\x1b[6;1H\n\nx\x1b[?25l\x1b[?1049l\x1b[rback\x1b[31m red";
        let stream = stream.as_bytes();
        let mut whole = Term::new(8, 30);
        whole.process(stream);
        for cut in 0..=stream.len() {
            let mut server = Term::new(8, 30);
            server.process(&stream[..cut]);
            // A client whose terminal is in some unrelated, half-parsed state.
            let mut client = Term::new(8, 30);
            client.process(b"garbage \x1b[5;5Hon screen\x1b[44m \x1b]2;unfinished");
            client.process(&server.snapshot(None));
            assert_eq!(text(&client), text(&server), "cut {cut}");
            client.process(&stream[cut..]);
            // Leaving the alternate screen reveals a normal screen that this
            // client never saw; only compare when that is not involved.
            if !server.parser.screen().alternate_screen() {
                assert_eq!(text(&client), text(&whole), "cut {cut}");
                assert_eq!(
                    client.parser.screen().state_formatted(),
                    whole.parser.screen().state_formatted(),
                    "cut {cut}"
                );
            }
        }
    }

    #[test]
    fn diffs_track_the_screen() {
        let mut server = Term::new(10, 40);
        let mut client = Term::new(10, 40);
        let mut prev = None;
        let mut total = 0;
        for i in 0..200 {
            for j in 0..50 {
                server.process(format!("\x1b[3{}mline {i} {j}\x1b[0m\r\n", j % 8).as_bytes());
            }
            let snap = server.snapshot(prev.as_ref());
            total += snap.len();
            client.process(&snap);
            prev = Some(server.screen());
            assert_eq!(client.parser.screen().state_formatted(), server.parser.screen().state_formatted());
        }
        assert!(total < 200 * 50 * 20 / 2);
    }

    #[test]
    fn random_bytes_do_not_panic() {
        let mut t = Term::new(24, 80);
        for _ in 0..2000 {
            let mut b = [0u8; 512];
            getrandom::fill(&mut b).unwrap();
            // Bias towards bytes that mean something.
            for x in &mut b {
                if *x > 200 {
                    *x = b"\x1b[]?;0123hlHmr()P\\\x07"[*x as usize % 19];
                }
            }
            t.process(&b);
            let _ = t.snapshot(None);
        }
    }

    #[test]
    fn restore_only_touches_changed_modes() {
        let mut s = Scanner::default();
        s.scan(b"\x1b[?2004h\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1000l");
        let r = String::from_utf8(s.restore()).unwrap();
        assert!(r.contains("?2004l") && r.contains("?1049l") && r.contains("?25h") && !r.contains("?1000"), "{r:?}");
    }
}
