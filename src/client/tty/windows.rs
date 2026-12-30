//! The Windows console, put into the mode where it speaks the same escape
//! sequences as any other terminal.

use anyhow::{Context, Result};
use std::{
    fs::File,
    io::{self, Read, Write},
    mem::ManuallyDrop,
    os::windows::io::{AsRawHandle, FromRawHandle, RawHandle},
    sync::Mutex,
};
use windows_sys::Win32::System::Console::{
    CONSOLE_MODE, CONSOLE_SCREEN_BUFFER_INFO, DISABLE_NEWLINE_AUTO_RETURN, ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT,
    ENABLE_PROCESSED_INPUT, ENABLE_PROCESSED_OUTPUT, ENABLE_VIRTUAL_TERMINAL_INPUT, ENABLE_VIRTUAL_TERMINAL_PROCESSING,
    GetConsoleMode, GetConsoleOutputCP, GetConsoleScreenBufferInfo, GetStdHandle, ReadConsoleW, STD_INPUT_HANDLE,
    STD_OUTPUT_HANDLE, SetConsoleMode, SetConsoleOutputCP,
};

const UTF8: u32 = 65001;

/// Input mode, output mode and output code page to put back.
static SAVED: Mutex<Option<(CONSOLE_MODE, CONSOLE_MODE, u32)>> = Mutex::new(None);

fn handle(which: u32) -> RawHandle {
    unsafe { GetStdHandle(which) as RawHandle }
}

fn mode(h: RawHandle) -> Option<CONSOLE_MODE> {
    let mut m = 0;
    (unsafe { GetConsoleMode(h as _, &mut m) } != 0).then_some(m)
}

pub fn raw_mode() {
    let (input, output) = (handle(STD_INPUT_HANDLE), handle(STD_OUTPUT_HANDLE));
    let (Some(i), Some(o)) = (mode(input), mode(output)) else { return };
    unsafe {
        SAVED.lock().unwrap().get_or_insert((i, o, GetConsoleOutputCP()));
        let cooked = ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT;
        SetConsoleMode(input as _, i & !cooked | ENABLE_VIRTUAL_TERMINAL_INPUT);
        SetConsoleMode(
            output as _,
            o | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN,
        );
        SetConsoleOutputCP(UTF8);
    }
}

pub fn restore() {
    if let Some((i, o, cp)) = SAVED.lock().unwrap().take() {
        unsafe {
            SetConsoleMode(handle(STD_INPUT_HANDLE) as _, i);
            SetConsoleMode(handle(STD_OUTPUT_HANDLE) as _, o);
            SetConsoleOutputCP(cp);
        }
    }
}

/// Columns and rows of the visible window.
pub fn size() -> (u16, u16) {
    let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    if unsafe { GetConsoleScreenBufferInfo(handle(STD_OUTPUT_HANDLE) as _, &mut info) } != 0 {
        let w = info.srWindow;
        let (cols, rows) = (w.Right - w.Left + 1, w.Bottom - w.Top + 1);
        if cols > 0 && rows > 0 {
            return (cols as u16, rows as u16);
        }
    }
    (80, 24)
}

/// A standard handle used as a plain file. Rust's own stdout insists on valid
/// UTF-8 when it is a console, which arbitrary remote output is not.
struct Raw(ManuallyDrop<File>);

fn raw(which: u32) -> Raw {
    // SAFETY: never closed, because the File is never dropped.
    Raw(ManuallyDrop::new(unsafe { File::from_raw_handle(handle(which)) }))
}

impl Write for Raw {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads keys as UTF-16, the only way to get all of them from every version of
/// Windows. Rust's own stdin would also take Ctrl-Z for the end of the input.
struct Keys {
    pending: Vec<u8>,
    /// First half of a character that needs two UTF-16 units.
    high: Option<u16>,
}

impl Read for Keys {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pending.is_empty() {
            let mut buf = [0u16; 1024];
            let mut n = 0;
            let ok = unsafe {
                ReadConsoleW(
                    handle(STD_INPUT_HANDLE) as _,
                    buf.as_mut_ptr().cast(),
                    buf.len() as u32,
                    &mut n,
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut units: Vec<u16> = self.high.take().into_iter().chain(buf[..n as usize].iter().copied()).collect();
            if units.last().is_some_and(|u| (0xd800..0xdc00).contains(u)) {
                self.high = units.pop();
            }
            self.pending = String::from_utf16_lossy(&units).into_bytes();
        }
        let n = out.len().min(self.pending.len());
        out[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

pub fn stdin() -> Box<dyn Read + Send> {
    match mode(handle(STD_INPUT_HANDLE)) {
        Some(_) => Box::new(Keys { pending: vec![], high: None }),
        None => Box::new(std::io::stdin()),
    }
}

pub fn stdout() -> Box<dyn Write + Send> {
    Box::new(raw(STD_OUTPUT_HANDLE))
}

pub(super) fn open() -> Result<(File, File)> {
    let open = |name| File::options().read(true).write(true).open(name).context("no console to ask on");
    Ok((open("CONIN$")?, open("CONOUT$")?))
}

pub(super) fn quietly<T>(input: &File, f: impl FnOnce() -> T) -> Result<T> {
    let h = input.as_raw_handle();
    let old = mode(h).context("no console to ask on")?;
    unsafe { SetConsoleMode(h as _, old & !ENABLE_ECHO_INPUT) };
    let r = f();
    unsafe { SetConsoleMode(h as _, old) };
    Ok(r)
}
