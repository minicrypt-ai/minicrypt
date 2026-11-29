//! What the command-line client offers on a TLS connection, and what it records of one
//! (`src/tls.rs`; the HTTP profile, 4.1; 5.9 and 9.3 of the specification).
//!
//! Each test makes a real connection, at the loopback address, to a server of the same TLS
//! library that is configured with the groups the test names. The server says which group its
//! own end of the connection negotiated, and that is compared with what the client recorded.

#![cfg(feature = "cli")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use minicrypt_device::tls::{self, Watching};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A certificate for `localhost` and for 127.0.0.1, and its key, made for these tests by the
/// `openssl` command (Ed25519, self-signed, in date until 2126). The key guards nothing.
const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBXDCCAQ6gAwIBAgIUNAZIt8wbPQQQ5INm5J7B2kBcadwwBQYDK2VwMBQxEjAQ
BgNVBAMMCWxvY2FsaG9zdDAgFw0yNjExMjkwODI0MjdaGA8yMTI2MTEwNTA4MjQy
N1owFDESMBAGA1UEAwwJbG9jYWxob3N0MCowBQYDK2VwAyEALQDGpQmf4liC4oxR
p8BqS9oJjDb2LbtG3M5GrXSJmvSjcDBuMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/
BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMBoGA1UdEQQTMBGCCWxvY2FsaG9z
dIcEfwAAATAdBgNVHQ4EFgQUGulnXWfHv9oAiR4hGc9htB5UDkQwBQYDK2VwA0EA
dWnNiW/JVQv98xb1ebFDWh15BxWcDO/ckyl3gzE8mKUYIDIK0IxR75RETa15gkFW
dH6sle0oUJ61o1IN5kSVBg==
-----END CERTIFICATE-----
";
const KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIMbiCfFl+VFaCpxvx8y7C48610idcjJUrYFWu6Pz1ZUL
-----END PRIVATE KEY-----
";

/// The numbers of the groups in the IANA registry of TLS supported groups.
const X25519: u16 = 29;
const SECP256R1: u16 = 23;
const X25519MLKEM768: u16 = 4588;

type Group = &'static dyn SupportedKxGroup;

/// What the server's end of one connection was: its group, and whether it was TLS 1.3.
type Served = Option<(Option<u16>, bool)>;

/// A server that takes one connection with these groups and versions, answers one request on
/// it, and says what the connection was. `None`: the handshake did not complete.
fn server(groups: Vec<Group>, versions: &'static [&'static rustls::SupportedProtocolVersion]) -> (u16, JoinHandle<Served>) {
    let provider = rustls::crypto::CryptoProvider { kx_groups: groups, ..default_provider() };
    let cert = CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap();
    let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider)).with_protocol_versions(versions).unwrap().with_no_client_auth().with_single_cert(vec![cert], key).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        // A client that never arrives fails the test. It does not hold it for ever.
        listener.set_nonblocking(true).unwrap();
        let waited = Instant::now();
        let mut sock = loop {
            match listener.accept() {
                Ok((sock, _)) => break sock,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && waited.elapsed() < Duration::from_secs(30) => std::thread::sleep(Duration::from_millis(2)),
                Err(_) => return None,
            }
        };
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut conn = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut sock).is_err() {
                return None;
            }
        }
        let was = (conn.negotiated_key_exchange_group().map(|g| u16::from(g.name())), conn.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3));
        let mut stream = rustls::Stream::new(&mut conn, &mut sock);
        // One request, which ends with its body.
        let (mut seen, mut buf) = (Vec::new(), [0u8; 1024]);
        while !seen.ends_with(b"ask") {
            match stream.read(&mut buf) {
                Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                _ => return Some(was),
            }
        }
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nreply");
        let _ = stream.flush();
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
        Some(was)
    });
    (port, handle)
}

/// The client's configuration, as `mc --ca FILE` makes it: the test certificate is read from
/// a file.
fn client_config(trusting: bool) -> Arc<rustls::ClientConfig> {
    let path = std::env::temp_dir().join(format!("minicrypt-tls-test-{}-{:?}.pem", std::process::id(), std::thread::current().id()));
    std::fs::write(&path, CERT).unwrap();
    let roots = tls::roots(trusting.then_some(path.as_path())).unwrap();
    let _ = std::fs::remove_file(&path);
    tls::config(roots).unwrap()
}

/// One request as `mc` sends a `ComponentRequest`: an agent of its own, with the connector
/// that watches. Returns whether a reply came, and every key exchange the connector recorded.
///
/// The server is asked for at the address it listens at, and not as `localhost`: that name
/// is `::1` first on many machines, where another program may listen at the same port.
fn ask(port: u16, config: Arc<rustls::ClientConfig>) -> (bool, Vec<u8>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let watching = Watching { config, seen: seen.clone() };
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(Duration::from_secs(20)).tls_connector(Arc::new(watching)).build();
    let reply = agent.post(&format!("https://127.0.0.1:{port}/")).send_bytes(b"ask");
    let answered = reply.is_ok_and(|r| r.into_string().is_ok_and(|body| body == "reply"));
    let recorded = seen.lock().unwrap().clone();
    (answered, recorded)
}

const BOTH: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];
const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

#[test]
fn the_hybrid_group_is_offered_first_and_classical_groups_after_it() {
    let offered: Vec<u16> = tls::provider().kx_groups.iter().map(|g| u16::from(g.name())).collect();
    assert_eq!(offered.first(), Some(&X25519MLKEM768));
    assert!(offered.contains(&X25519) && offered.contains(&SECP256R1), "{offered:?}");
    // The table of the profile places each of them.
    let placed: Vec<Option<u8>> = offered.iter().map(|g| minicrypt_device::facade::tls_kex(true, Some(*g))).collect();
    assert_eq!(placed.first(), Some(&Some(1)));
    assert!(placed.iter().skip(1).all(|k| *k == Some(0)), "{placed:?}");
}

#[test]
fn a_connection_that_negotiated_the_hybrid_group_is_recorded_as_1() {
    let (port, served) = server(vec![kx_group::X25519MLKEM768, kx_group::X25519], BOTH);
    let (answered, recorded) = ask(port, client_config(true));
    assert_eq!(served.join().unwrap(), Some((Some(X25519MLKEM768), true)), "the server's own end of the connection");
    assert!(answered);
    assert_eq!(recorded, vec![1]);
}

#[test]
fn a_connection_that_negotiated_x25519_is_recorded_as_0_though_the_hybrid_group_was_offered() {
    // The client is the same, and offers the hybrid group first. The server has none.
    let (port, served) = server(vec![kx_group::X25519], BOTH);
    let (answered, recorded) = ask(port, client_config(true));
    assert_eq!(served.join().unwrap(), Some((Some(X25519), true)), "the server's own end of the connection");
    assert!(answered);
    assert_eq!(recorded, vec![0]);
    // And a group the client sent no share for, which the server asks for.
    let (port, served) = server(vec![kx_group::SECP256R1], BOTH);
    let (answered, recorded) = ask(port, client_config(true));
    assert_eq!(served.join().unwrap(), Some((Some(SECP256R1), true)));
    assert!(answered);
    assert_eq!(recorded, vec![0]);
}

#[test]
fn a_connection_before_tls_1_3_is_recorded_as_0() {
    // 4.1: "Any version of TLS before 1.3" is 0, whatever the group.
    let (port, served) = server(vec![kx_group::X25519MLKEM768, kx_group::X25519], TLS12);
    let (answered, recorded) = ask(port, client_config(true));
    assert_eq!(served.join().unwrap().map(|s| s.1), Some(false));
    assert!(answered);
    assert_eq!(recorded, vec![0]);
}

#[test]
fn a_server_whose_certificate_is_not_trusted_gets_no_request_and_nothing_is_recorded() {
    let (port, served) = server(vec![kx_group::X25519MLKEM768], BOTH);
    let (answered, recorded) = ask(port, client_config(false));
    assert!(!answered);
    assert_eq!(recorded, Vec::<u8>::new());
    assert_eq!(served.join().unwrap(), None, "the handshake did not complete");
}
