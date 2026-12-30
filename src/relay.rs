//! Joins a TCP connection to a QUIC stream, for port forwarding.

use anyhow::Result;
use quinn::{RecvStream, SendStream};
use tokio::{
    io::{AsyncWriteExt, BufReader},
    net::TcpStream,
};

/// Shuttle bytes between a TCP connection and a stream until both directions
/// finish, passing on half-closes.
pub(crate) async fn pipe(tcp: TcpStream, send: &mut SendStream, recv: &mut BufReader<RecvStream>) -> Result<()> {
    let _ = tcp.set_nodelay(true);
    let (mut r, mut w) = tcp.into_split();
    let up = async {
        tokio::io::copy(&mut r, send).await?;
        let _ = send.finish();
        anyhow::Ok(())
    };
    let down = async {
        tokio::io::copy_buf(recv, &mut w).await?;
        w.shutdown().await?;
        anyhow::Ok(())
    };
    tokio::try_join!(up, down)?;
    Ok(())
}
