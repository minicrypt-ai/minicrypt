//! TLS for the command-line client: which groups it offers, and what it records of a
//! connection.
//!
//! A network component is worth the key exchange of the connection it came over (6.2, 9.3 of
//! the specification). The HTTP profile, 4.1: "Each side takes the group from its own TLS
//! library, for the handshake that made the connection's keys". So two things are kept apart
//! here.
//!
//! - **What is offered.** `provider` puts the hybrid group `X25519MLKEM768` first, and the
//!   classical groups after it. A centre that knows the hybrid group takes it, and the
//!   component is then recorded with key exchange 1. A centre that does not takes a classical
//!   group, and the connection is made all the same.
//! - **What is recorded.** `Watching` completes the handshake, asks the connection which
//!   group made its keys, and places that group by the table of the profile (`tls_kex`).
//!   Nothing of what was offered enters: a connection that fell back to `x25519` is recorded
//!   as key exchange 0, though the hybrid group was offered on it.
//!
//! The library is `rustls` with the `aws-lc-rs` provider, which has ML-KEM-768. This module
//! is built with the feature `cli` only.

use std::io::{Read, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

use crate::facade::tls_kex;

/// The provider of every TLS connection the client makes. Its groups, in the order they are
/// preferred: the hybrid group, then classical groups alone.
pub fn provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
    rustls::crypto::CryptoProvider { kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1], ..default_provider() }
}

/// The certificates a connection is checked against: the built-in roots, and those of the
/// PEM file `ca`.
pub fn roots(ca: Option<&Path>) -> Result<rustls::RootCertStore, String> {
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = ca {
        let mut found = 0;
        for cert in rustls::pki_types::CertificateDer::pem_file_iter(path).map_err(|e| e.to_string())? {
            roots.add(cert.map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            found += 1;
        }
        if found == 0 {
            return Err("no certificate in that file".into());
        }
    }
    Ok(roots)
}

/// The TLS configuration of every connection the client makes.
pub fn config(roots: rustls::RootCertStore) -> Result<Arc<rustls::ClientConfig>, String> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider())).with_safe_default_protocol_versions().map_err(|e| e.to_string())?.with_root_certificates(roots).with_no_client_auth();
    Ok(Arc::new(config))
}

/// Makes the TLS connection for a `ComponentRequest`, and notes the key-exchange identifier
/// (5.9) of each handshake it completes, in `seen`.
#[derive(Debug)]
pub struct Watching {
    pub config: Arc<rustls::ClientConfig>,
    pub seen: Arc<Mutex<Vec<u8>>>,
}

impl ureq::TlsConnector for Watching {
    fn connect(&self, dns_name: &str, mut io: Box<dyn ureq::ReadWrite>) -> Result<Box<dyn ureq::ReadWrite>, ureq::Error> {
        let other = |e: String| ureq::Error::from(std::io::Error::other(e));
        let name = rustls::pki_types::ServerName::try_from(dns_name.to_owned()).map_err(|e| other(e.to_string()))?;
        let mut conn = rustls::ClientConnection::new(self.config.clone(), name).map_err(|e| other(e.to_string()))?;
        // The handshake is finished here, before any request is written.
        while conn.is_handshaking() {
            let _ = conn.complete_io(&mut io)?;
        }
        // 4.1: "A party that cannot learn the group neither asks for a component on that
        // connection nor issues one." The connection is dropped, and nothing was sent on it.
        let kex = recorded(&conn).ok_or_else(|| other("the key exchange of the connection is not known".into()))?;
        self.seen.lock().map_err(|_| other("a lock".into()))?.push(kex);
        Ok(Box::new(Tls(rustls::StreamOwned::new(conn, io))))
    }
}

/// The key-exchange identifier of a connection whose handshake is complete: from the group
/// the connection itself names, and from nothing else.
pub fn recorded(conn: &rustls::ClientConnection) -> Option<u8> {
    let tls13 = conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
    let group = conn.negotiated_key_exchange_group().map(|g| u16::from(g.name()));
    tls_kex(tls13, group)
}

/// A TLS connection, as the HTTP library wants one.
struct Tls(rustls::StreamOwned<rustls::ClientConnection, Box<dyn ureq::ReadWrite>>);

impl std::fmt::Debug for Tls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tls")
    }
}

impl Read for Tls {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Tls {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

impl ureq::ReadWrite for Tls {
    fn socket(&self) -> Option<&std::net::TcpStream> {
        self.0.sock.socket()
    }
}
