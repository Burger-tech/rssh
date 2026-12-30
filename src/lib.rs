//! rssh: a resumable secure shell over QUIC. See docs/PROTOCOL.md.

pub mod client;
pub mod codec;
pub mod keys;
pub mod server;
pub mod term;
pub mod transport;
pub mod wire;

pub const DEFAULT_PORT: u16 = 7722;
