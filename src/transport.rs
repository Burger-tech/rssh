//! QUIC and TLS configuration.
//!
//! Nothing is left to negotiate: TLS 1.3 with X25519+ML-KEM-768 key exchange,
//! ChaCha20-Poly1305 and Ed25519 raw public keys (RFC 7250) on both sides. No
//! certificates, resumption tickets or 0-RTT.

use crate::keys::{Identity, PubKey, from_spki, to_spki};
use anyhow::{Context, Result};
use quinn::{
    EndpointConfig, IdleTimeout, TransportConfig, VarInt,
    congestion::BbrConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use quinn_proto::RandomConnectionIdGenerator;
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs, verify_tls13_signature_with_raw_key},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
    sign::CertifiedKey,
};
use std::{
    net::{SocketAddr, UdpSocket},
    os::fd::AsRawFd,
    sync::{Arc, Mutex},
    time::Duration,
};

const ALPN: &[u8] = b"rssh/1";
/// Shorter than the 30 s after which common NATs forget a UDP flow.
const KEEP_ALIVE: Duration = Duration::from_secs(25);
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            // QUIC protects its first packets with a fixed, public AES-128 key,
            // so rustls insists on having this. The server never selects it
            // for a session: see `ignore_client_order` below.
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

fn certified(id: &Identity) -> Result<Arc<CertifiedKey>> {
    let pkcs8 = id.pkcs8();
    let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(&pkcs8[..]));
    let signer = provider().key_provider.load_private_key(der.clone_key())?;
    Ok(Arc::new(CertifiedKey::new(vec![CertificateDer::from(to_spki(&id.public))], signer)))
}

fn verify(
    msg: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, Error> {
    let algs = aws_lc_rs::default_provider().signature_verification_algorithms;
    verify_tls13_signature_with_raw_key(msg, &SubjectPublicKeyInfoDer::from(cert.as_ref()), dss, &algs)
}

fn no_tls12() -> Error {
    Error::General("TLS 1.2 is not supported".into())
}

/// Accepts exactly one server key, and records whatever key was presented so
/// the caller can explain a refusal or ask the user about a new host.
#[derive(Debug)]
struct PinnedServer {
    expected: Option<PubKey>,
    seen: Arc<Mutex<Option<PubKey>>>,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let key = from_spki(cert).ok_or_else(|| Error::General("server key is not Ed25519".into()))?;
        *self.seen.lock().unwrap() = Some(key);
        if self.expected == Some(key) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::General("host key not trusted".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify(msg, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

type Authorize = dyn Fn(&PubKey) -> bool + Send + Sync;

struct KnownClients(Arc<Authorize>);

impl std::fmt::Debug for KnownClients {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KnownClients")
    }
}

impl ClientCertVerifier for KnownClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        match from_spki(cert) {
            Some(key) if (self.0)(&key) => Ok(ClientCertVerified::assertion()),
            _ => Err(Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure)),
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(no_tls12())
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify(msg, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

fn transport(incoming_streams: u32) -> TransportConfig {
    let mut t = TransportConfig::default();
    t.max_idle_timeout(Some(IdleTimeout::try_from(IDLE_TIMEOUT).expect("fits")))
        .max_concurrent_bidi_streams(incoming_streams.into())
        .max_concurrent_uni_streams(0u32.into())
        .datagram_receive_buffer_size(None)
        .stream_receive_window(VarInt::from_u32(8 << 20))
        .receive_window(VarInt::from_u32(32 << 20))
        .send_window(16 << 20)
        // Probing for a bigger MTU costs kilobytes per connection and could
        // save about 1% of a bulk transfer.
        .mtu_discovery_config(None)
        // Unlike Cubic, BBR does not take every lost packet for congestion,
        // which makes it many times faster on a lossy link. Its cost is extra
        // loss at bottlenecks with very small buffers. It paces itself by the
        // acknowledgements, so asking for fewer of them makes it overshoot.
        .congestion_controller_factory(Arc::new(BbrConfig::default()));
    t
}

/// The client never needs routing by connection id, so its id is empty; four
/// bytes are plenty for a server. The defaults would cost 8 bytes a packet.
fn endpoint_config(cid_len: usize) -> EndpointConfig {
    let mut c = EndpointConfig::default();
    c.cid_generator(move || Box::new(RandomConnectionIdGenerator::new(cid_len)));
    c
}

fn endpoint(addr: SocketAddr, cid_len: usize, server: Option<quinn::ServerConfig>) -> Result<quinn::Endpoint> {
    let socket = UdpSocket::bind(addr)?;
    // Best effort: the kernel caps these at net.core.{r,w}mem_max.
    let size: libc::c_int = 4 << 20;
    for opt in [libc::SO_RCVBUF, libc::SO_SNDBUF] {
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                (&raw const size).cast(),
                size_of_val(&size) as libc::socklen_t,
            );
        }
    }
    let runtime = Arc::new(quinn::TokioRuntime);
    Ok(quinn::Endpoint::new(endpoint_config(cid_len), server, socket, runtime)?)
}

pub fn listen(addr: SocketAddr, id: &Identity, authorize: Arc<Authorize>) -> Result<quinn::Endpoint> {
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(KnownClients(authorize)))
        .with_cert_resolver(Arc::new(rustls::server::AlwaysResolvesServerRawPublicKeys::new(certified(id)?)));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.ignore_client_order = true;
    tls.send_tls13_tickets = 0;
    let crypto = QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(Arc::new(transport(256)));
    endpoint(addr, 4, Some(config)).with_context(|| format!("cannot listen on {addr}"))
}

/// Outcome of a connection attempt that got as far as seeing a host key.
pub enum Dial {
    Connected(quinn::Endpoint, quinn::Connection),
    Untrusted(PubKey),
}

pub async fn dial(addr: SocketAddr, id: &Identity, expected: Option<PubKey>, remote_forwards: bool) -> Result<Dial> {
    let seen = Arc::new(Mutex::new(None));
    let mut tls = rustls::ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServer { expected, seen: seen.clone() }))
        .with_client_cert_resolver(Arc::new(rustls::client::AlwaysResolvesClientRawPublicKeys::new(certified(id)?)));
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.resumption = rustls::client::Resumption::disabled();
    tls.enable_sni = false;
    let mut config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    let mut t = transport(if remote_forwards { 256 } else { 0 });
    t.keep_alive_interval(Some(KEEP_ALIVE));
    config.transport_config(Arc::new(t));

    let any: SocketAddr = if addr.is_ipv4() { ([0u8; 4], 0).into() } else { ([0u16; 8], 0).into() };
    let endpoint = endpoint(any, 0, None)?;
    match endpoint.connect_with(config, addr, "rssh")?.await {
        Ok(conn) => Ok(Dial::Connected(endpoint, conn)),
        Err(e) => match *seen.lock().unwrap() {
            Some(key) if expected != Some(key) => Ok(Dial::Untrusted(key)),
            _ => Err(e.into()),
        },
    }
}

/// The key a peer proved it holds during the handshake.
pub fn peer_key(conn: &quinn::Connection) -> Option<PubKey> {
    let certs = conn.peer_identity()?.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    from_spki(certs.first()?)
}
