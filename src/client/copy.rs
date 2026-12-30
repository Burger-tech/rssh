//! Copying files and directories. A copy is an ordinary session whose command
//! reads or writes the file, so it resumes like any other. Files appear under
//! their final name only once complete.

use super::{Options, Target, What, run};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{
    fs::{self, File},
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

/// Split `[user@]host:path`. As with scp, a slash before the colon means a
/// local file, and so does a drive letter on Windows.
pub fn remote(spec: &str) -> Option<(&str, &str)> {
    let from = if spec.contains("[") { spec.find(']')? } else { 0 };
    let colon = from + spec[from..].find(':')?;
    let (host, path) = (&spec[..colon], &spec[colon + 1..]);
    let drive = cfg!(windows) && host.len() == 1;
    (!host.is_empty() && !host.contains(['/', '\\']) && !drive).then_some((host, path))
}

/// Quote for a POSIX shell.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Wrap a script so it runs under sh, whatever the login shell is.
fn sh(script: &str) -> String {
    format!("exec sh -c {}", quote(script))
}

/// A remote path as a shell word. Commands start in the home directory.
fn word(path: &str) -> String {
    match path.strip_prefix("~/").unwrap_or(path) {
        "" | "~" => ".".into(),
        p if p.starts_with('-') => quote(&format!("./{p}")),
        p => quote(p),
    }
}

/// Counts bytes for the progress display.
struct Counted<T>(T, Arc<AtomicU64>);

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.fetch_add(n as u64, Relaxed);
        Ok(n)
    }
}

#[derive(Default)]
struct Progress {
    done: Arc<AtomicU64>,
    /// Zero while unknown.
    total: Arc<AtomicU64>,
}

impl Progress {
    /// Show progress on a terminal while `f` runs.
    async fn show<T>(&self, name: &str, f: impl Future<Output = T>) -> T {
        if !io::stderr().is_terminal() {
            return f.await;
        }
        let start = Instant::now();
        let name = crate::wire::printable(name);
        let draw = |end: &str| {
            let (done, total) = (self.done.load(Relaxed) as f64, self.total.load(Relaxed) as f64);
            let speed = done / 1e6 / start.elapsed().as_secs_f64().max(0.001);
            let share = if total > 0.0 { format!("{:3.0}%  ", done / total * 100.0) } else { String::new() };
            eprint!("\r{name}  {share}{:.1} MB  {speed:.1} MB/s\x1b[K{end}", done / 1e6);
        };
        tokio::pin!(f);
        let r = loop {
            tokio::select! {
                r = &mut f => break r,
                _ = tokio::time::sleep(Duration::from_millis(250)) => draw(""),
            }
        };
        draw("\n");
        r
    }
}

fn options(command: String, compress: bool, input: Box<dyn Read + Send>, output: Box<dyn Write + Send>) -> Options {
    Options {
        what: What::Run { command, pty: false, lossless: true },
        compress,
        escapes: false,
        hide_typing: false,
        forwards: vec![],
        give_up: Duration::from_secs(15 * 60),
        input,
        output,
    }
}

fn tar(args: &[&str], dir: &Path) -> Command {
    let mut c = Command::new("tar");
    c.args(args).arg("-C").arg(dir);
    c
}

/// Send a local file or directory. If `to` is an existing directory, it goes
/// inside.
pub async fn put(target: Arc<Target>, from: &Path, to: &str, compress: bool) -> Result<()> {
    let show = || from.display().to_string();
    let real = from.canonicalize().with_context(show)?;
    let name = real.file_name().context("cannot copy a whole disk")?.to_str().context("file name is not UTF-8")?;
    let into = format!("d={}; [ -d \"$d\" ] && d=\"$d\"/{}; ", word(to), quote(name));
    let progress = Progress::default();

    let mut packer: Option<Child> = None;
    let (script, input): (_, Box<dyn Read + Send>) = if real.is_dir() {
        let mut child = tar(&["-cf", "-"], &real).arg(".").stdout(Stdio::piped()).spawn().context("cannot run tar")?;
        let out = child.stdout.take().expect("piped");
        packer = Some(child);
        (format!("{into}mkdir -p \"$d\" && exec tar -xf - -C \"$d\""), Box::new(out))
    } else {
        let file = File::open(&real).with_context(show)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "{} is not a regular file", show());
        progress.total.store(meta.len(), Relaxed);
        #[cfg(unix)]
        let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
        #[cfg(windows)]
        let mode = 0o644;
        // Checking the size catches a file cut short by our own death, which
        // looks to cat like an ordinary end of file.
        let script = format!(
            "{into}t=\"$d.rssh-part\"; cat >\"$t\" && if [ $(wc -c <\"$t\") -eq {} ]; \
             then chmod {mode:o} \"$t\" && mv -f \"$t\" \"$d\"; else rm -f \"$t\"; echo 'file changed or was cut short' >&2; exit 1; fi",
            meta.len()
        );
        (script, Box::new(file))
    };
    let input = Box::new(Counted(input, progress.done.clone()));
    let session = run(target, options(sh(&script), compress, input, Box::new(io::sink())));
    let status = progress.show(name, session).await?;
    if let Some(mut p) = packer {
        // If the other side failed, tar may still be waiting to write.
        if status != 0 {
            let _ = p.kill();
        }
        ensure!(p.wait()?.success() || status != 0, "tar could not read all of {}", show());
    }
    ensure!(status == 0, "copying {} failed on the server", show());
    Ok(())
}

/// Receives a header line saying what follows, then the thing itself.
struct Sink {
    dest: PathBuf,
    progress: Progress,
    header: Vec<u8>,
    body: Option<Body>,
}

enum Body {
    File { file: File, part: PathBuf, size: u64, exec: bool },
    Dir(Child, Option<ChildStdin>),
}

impl Sink {
    fn begin(&mut self) -> Result<()> {
        let header = String::from_utf8_lossy(&self.header);
        let words: Vec<_> = header.split_whitespace().collect();
        self.body = Some(match words[..] {
            ["file", exec, size] => {
                let size = size.parse()?;
                self.progress.total.store(size, Relaxed);
                let mut part = self.dest.clone().into_os_string();
                part.push(".rssh-part");
                let part = PathBuf::from(part);
                Body::File { file: File::create(&part)?, part, size, exec: exec == "x" }
            }
            ["dir"] => {
                // Everything lands in a directory whose name we chose. tar
                // itself refuses paths that lead out of it.
                fs::create_dir_all(&self.dest)?;
                let mut c = tar(&["-xf", "-"], &self.dest).stdin(Stdio::piped()).spawn().context("cannot run tar")?;
                let stdin = c.stdin.take();
                Body::Dir(c, stdin)
            }
            _ => bail!("unexpected answer from server"),
        });
        Ok(())
    }

    fn accept(&mut self, mut data: &[u8]) -> Result<()> {
        if self.body.is_none() {
            let line = data.iter().position(|&b| b == b'\n');
            self.header.extend_from_slice(&data[..line.unwrap_or(data.len())]);
            ensure!(self.header.len() < 100, "unexpected answer from server");
            let Some(n) = line else { return Ok(()) };
            data = &data[n + 1..];
            self.begin()?;
        }
        match self.body.as_mut().expect("begun above") {
            Body::File { file, .. } => file.write_all(data)?,
            Body::Dir(_, stdin) => stdin.as_mut().expect("open until finished").write_all(data)?,
        }
        self.progress.done.fetch_add(data.len() as u64, Relaxed);
        Ok(())
    }

    fn finish(&mut self, ok: bool) -> Result<()> {
        match self.body.take() {
            Some(Body::File { file, part, size, exec }) => {
                let whole = ok && file.metadata()?.len() == size;
                #[cfg(unix)]
                if whole && exec {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = file.metadata()?.permissions().mode();
                    file.set_permissions(fs::Permissions::from_mode(mode | (mode & 0o444) >> 2))?;
                }
                #[cfg(windows)]
                let _ = exec;
                drop(file);
                if !whole {
                    let _ = fs::remove_file(&part);
                    bail!("the file did not arrive complete");
                }
                fs::rename(&part, &self.dest)?;
            }
            Some(Body::Dir(mut child, stdin)) => {
                drop(stdin);
                ensure!(child.wait()?.success() && ok, "the directory did not arrive complete");
            }
            None => bail!("nothing arrived"),
        }
        Ok(())
    }
}

#[derive(Clone)]
struct SharedSink(Arc<Mutex<(Sink, Option<anyhow::Error>)>>);

impl Write for SharedSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut s = self.0.lock().unwrap();
        match s.0.accept(data) {
            Ok(()) => Ok(data.len()),
            Err(e) => {
                s.1 = Some(e);
                Err(io::ErrorKind::Other.into())
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Fetch a remote file or directory. If `to` is an existing directory, it goes
/// inside.
pub async fn get(target: Arc<Target>, from: &str, to: &Path, compress: bool) -> Result<()> {
    let mut dest = to.to_owned();
    if to.is_dir() {
        let name = from.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        ensure!(!matches!(name, "" | "." | ".." | "~"), "say what to call the copy of {from:?}");
        dest.push(name);
    }
    let script = format!(
        "p={}; if [ -d \"$p\" ]; then echo dir; exec tar -cf - -C \"$p\" .; fi; \
         [ -r \"$p\" ] || {{ echo \"cannot read $p\" >&2; exit 1; }}; \
         if [ -x \"$p\" ]; then x=x; else x=-; fi; echo file $x $(wc -c <\"$p\"); exec cat \"$p\"",
        word(from)
    );
    let progress = Progress::default();
    let shown = Progress { done: progress.done.clone(), total: progress.total.clone() };
    let sink = Sink { dest, progress, header: vec![], body: None };
    let sink = SharedSink(Arc::new(Mutex::new((sink, None))));
    let session = run(target, options(sh(&script), compress, Box::new(io::empty()), Box::new(sink.clone())));
    let status = shown.show(from, session).await;
    let mut s = sink.0.lock().unwrap();
    let arrived = s.0.finish(matches!(status, Ok(0)));
    if let Some(e) = s.1.take() {
        return Err(e);
    }
    ensure!(status? == 0, "copying {from} failed on the server");
    arrived.map_err(|e| anyhow!("{from}: {e:#}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specs() {
        assert_eq!(remote("host:a/b:c"), Some(("host", "a/b:c")));
        assert_eq!(remote("me@[::1]:x"), Some(("me@[::1]", "x")));
        assert_eq!(remote("host:"), Some(("host", "")));
        for local in ["file", "./a:b", "/a:b", ":x"] {
            assert_eq!(remote(local), None, "{local}");
        }
    }

    #[test]
    fn words() {
        assert_eq!(word("it's"), r"'it'\''s'");
        assert_eq!(word("~/a b"), "'a b'");
        assert_eq!(word("-rf"), "'./-rf'");
        assert_eq!(word(""), ".");
    }
}
