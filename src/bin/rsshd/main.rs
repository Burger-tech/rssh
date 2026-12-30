#[cfg(unix)]
mod unix;

#[cfg(unix)]
fn main() {
    unix::main();
}

#[cfg(not(unix))]
fn main() {
    eprintln!("rsshd does not run on this system yet; only the client does.");
    std::process::exit(1);
}
