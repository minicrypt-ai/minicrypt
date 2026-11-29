//! `demo-util`: three helpers of `demo/run.sh`. None is a party of the protocol.
//!
//! - `tls-front` ends TLS in front of `minicrypt-site`, which speaks plain HTTP: "A TLS
//!   carrier is a TLS terminator in front of it" (sitekit's README). A centre validates a new
//!   name over HTTPS (10.7), so the site of the demonstration needs one. It carries one
//!   request for each connection and adds nothing to it.
//! - `bench` times SLH-DSA through `minicrypt-core`, for the table the script prints.
//! - `show` and `sizes` name messages and count bytes. They verify nothing: every check of
//!   the demonstration is made by the party that reads the message.

use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use minicrypt_core::layer5::{ManifestMessage, PolicyMessage, SignedRecord, SiteAnswer, SnapshotMessage};
use minicrypt_core::pq;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{message_type, to_hex, ty};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const USAGE: &str = "demo-util: helpers of demo/run.sh

  tls-front --listen ADDR:PORT --to ADDR:PORT --cert PEM --key PEM
              Ends TLS and passes each request on over plain HTTP.
  bench     [--runs 21]
              SLH-DSA through minicrypt-core: the median time to sign and to verify.
  show      FILE...
              One line for each message: its type, its size, and what it names.
  sizes       Reads the lines `mc --verbose` writes, and prints each message with its bytes.";

type R<T> = Result<T, String>;

fn value(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|at| args.get(at + 1)).cloned()
}

// ------------------------------------------------------------------ TLS in front of the site

/// A request or a response head ends at the first empty line.
fn head_end(b: &[u8]) -> Option<usize> {
    b.windows(4).position(|w| w == b"\r\n\r\n").map(|at| at + 4)
}

fn content_length(head: &str) -> Option<usize> {
    head.lines().find_map(|l| l.split_once(':').filter(|(n, _)| n.trim().eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok()))
}

/// One request in, one response out, and the connection is closed. The request line and the
/// headers pass as they came, but for `Connection`, which is `close` both ways.
fn carry(client: &mut impl ReadWrite, to: &str) -> std::io::Result<()> {
    // The largest request of a site is 1 MiB (the HTTP profile, 3.3).
    const LIMIT: usize = (1 << 20) + (64 << 10);
    let bad = |what: &str| std::io::Error::other(what.to_string());
    let (mut got, mut chunk) = (Vec::new(), [0u8; 16384]);
    let end = loop {
        if let Some(end) = head_end(&got) {
            break end;
        }
        let n = client.read(&mut chunk)?;
        if n == 0 || got.len() > LIMIT {
            return Err(bad("no request"));
        }
        got.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding")) {
        client.write_all(b"HTTP/1.1 411 Length Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        return client.flush();
    }
    let length = content_length(&head).unwrap_or(0);
    if length > LIMIT {
        client.write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
        return client.flush();
    }
    while got.len() < end + length {
        let n = client.read(&mut chunk)?;
        if n == 0 {
            return Err(bad("the body ended early"));
        }
        got.extend_from_slice(&chunk[..n]);
    }
    let mut out: Vec<u8> = Vec::new();
    for line in head.trim_end().split("\r\n").filter(|l| !l.to_ascii_lowercase().starts_with("connection:")) {
        out.extend_from_slice(line.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&got[end..end + length]);
    let mut server = TcpStream::connect(to)?;
    server.set_read_timeout(Some(Duration::from_secs(60)))?;
    server.write_all(&out)?;
    let mut answer = Vec::new();
    server.read_to_end(&mut answer)?;
    client.write_all(&answer)?;
    client.flush()
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn tls_front(args: &[String]) -> R<()> {
    let need = |name: &str| value(args, name).ok_or_else(|| format!("{name} is needed"));
    let (listen, to, cert, key) = (need("--listen")?, need("--to")?, need("--cert")?, need("--key")?);
    let certs: Vec<CertificateDer> = CertificateDer::pem_file_iter(&cert).map_err(|e| format!("{cert}: {e}"))?.collect::<Result<_, _>>().map_err(|e| format!("{cert}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(&key).map_err(|e| format!("{key}: {e}"))?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| e.to_string())?;
    let config = Arc::new(config);
    let listener = TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
    eprintln!("demo-util: TLS on {listen}, passing to {to}");
    for stream in listener.incoming().flatten() {
        let (config, to) = (config.clone(), to.clone());
        std::thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
            let Ok(conn) = rustls::ServerConnection::new(config) else { return };
            let mut tls = rustls::StreamOwned::new(conn, stream);
            if carry(&mut tls, &to).is_ok() {
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
    }
    Ok(())
}

// ------------------------------------------------------------------ the times of SLH-DSA

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

/// Signs and verifies through `minicrypt_core::pq`, as every program of the tree does.
///
/// `pq::sign` verifies each signature before it returns it (5.5: "A signer SHOULD verify its
/// own signature before releasing it"), so the time to sign has one verification in it.
/// Signing is hedged, as 5.5 requires of signers, with fresh random bytes for each.
fn bench(args: &[String]) -> R<()> {
    let runs: usize = value(args, "--runs").map_or(Ok(21), |r| r.parse().map_err(|_| "--runs is a number"))?;
    if runs == 0 {
        return Err("--runs is at least 1".into());
    }
    println!("sig_alg  parameter set       signature bytes  sign        verify      runs");
    for (sig_alg, name, seed_len) in [(1u8, "SLH-DSA-SHA2-256s", 96usize), (2, "SLH-DSA-SHA2-128s", 48), (3, "SLH-DSA-SHA2-128f", 48)] {
        let mut seed = vec![0u8; seed_len];
        getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
        let (sk, pk) = pq::sig_keygen(sig_alg, &seed).map_err(|e| e.to_string())?;
        let (mut sign, mut verify, mut len) = (Vec::new(), Vec::new(), 0);
        for i in 0..runs {
            let message = [b"minicrypt demo bench ".as_slice(), &(i as u64).to_be_bytes(), &[0x5a; 256]].concat();
            let mut hedge = vec![0u8; seed_len / 3];
            getrandom::getrandom(&mut hedge).map_err(|e| e.to_string())?;
            let t = Instant::now();
            let signature = pq::sign(sig_alg, &sk, &message, Some(&hedge)).map_err(|e| e.to_string())?;
            sign.push(t.elapsed());
            let t = Instant::now();
            pq::verify(sig_alg, &pk, &message, &signature).map_err(|e| e.to_string())?;
            verify.push(t.elapsed());
            len = signature.len();
        }
        println!("{sig_alg:<8} {name:<19} {len:<16} {:<11} {:<11} {runs}", format!("{:.1?}", median(sign)), format!("{:.2?}", median(verify)));
    }
    Ok(())
}

// ------------------------------------------------------------------ names and sizes

fn type_name(t: u8) -> &'static str {
    match t {
        ty::ACTIVATE_REQUEST => "ActivateRequest",
        ty::ACTIVATE_RESPONSE => "ActivateResponse",
        ty::SITE_ACTIVATE_REQUEST => "SiteActivateRequest",
        ty::SITE_ACTIVATE_RESPONSE => "SiteActivateResponse",
        ty::SITE_COMPONENT_REQUEST => "SiteComponentRequest",
        ty::REVOKE_REQUEST => "RevokeRequest",
        ty::SITE_COMPONENT_REPLY => "SiteComponentReply",
        ty::COMPONENT_REQUEST => "ComponentRequest",
        ty::COMPONENT_REPLY => "ComponentReply",
        ty::REFUSED => "Refused",
        ty::EXCHANGE_REQUEST => "ExchangeRequest",
        ty::EXCHANGE_RESPONSE => "ExchangeResponse",
        ty::FIRST_CONTACT => "FirstContact",
        ty::FIRST_CONTACT_RESPONSE => "FirstContactResponse",
        ty::SESSION_OPEN => "SessionOpen",
        ty::SESSION_ACCEPT => "SessionAccept",
        ty::RECORD => "Record",
        ty::MANIFEST => "Manifest",
        ty::POLICY_TABLE => "PolicyTable",
        ty::SNAPSHOT => "Snapshot",
        ty::ONLINE_KEY_CERT => "OnlineKeyCert",
        ty::WITNESS_SIGNATURE => "WitnessSignature",
        ty::SNAPSHOT_MESSAGE => "SnapshotMessage",
        ty::WITNESS_REQUEST => "WitnessRequest",
        ty::SIGNED_RECORD => "SignedRecord",
        ty::SITE_REGISTRATION => "SiteRegistration",
        ty::MANIFEST_MESSAGE => "ManifestMessage",
        ty::POLICY_MESSAGE => "PolicyMessage",
        ty::SITE_ANSWER => "SiteAnswer",
        _ => "another type",
    }
}

/// One line for a message in a file. It decodes with the core and checks no signature.
fn show(paths: &[String]) -> R<()> {
    for path in paths {
        let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        if b.is_empty() {
            println!("{path}: empty");
            continue;
        }
        let t = message_type(&b).map_err(|e| format!("{path}: {e}"))?;
        let said = match t {
            ty::MANIFEST_MESSAGE => {
                let m = ManifestMessage::decode(&b).map_err(|e| format!("{path}: {e}"))?;
                let operators = |ids: Vec<(u16, u16)>| ids.iter().map(|(id, o)| format!("{id} (operator {o})")).collect::<Vec<_>>().join(", ");
                format!(
                    "manifest {}, {} of {} governance keys sign, centres {}, witnesses {}, quorum {}",
                    m.manifest.version,
                    m.manifest.threshold,
                    m.manifest.gov_keys.len(),
                    operators(m.manifest.centres.iter().map(|c| (c.centre_id, c.operator_id)).collect()),
                    operators(m.manifest.witnesses.iter().map(|w| (w.witness_id, w.operator_id)).collect()),
                    m.manifest.quorum
                )
            }
            ty::POLICY_MESSAGE => {
                let p = PolicyMessage::decode(&b).map_err(|e| format!("{path}: {e}"))?;
                format!("policy table {} under manifest {}, kex_trusted {:#06b}, flags {}, {} breach rows", p.table.version, p.table.manifest_version, p.table.kex_trusted, p.table.flags, p.table.rows.len())
            }
            ty::SNAPSHOT_MESSAGE => {
                let s = SnapshotMessage::decode(&b).map_err(|e| format!("{path}: {e}"))?.shown;
                let witnesses: Vec<String> = s.witness_signatures.iter().map(|w| w.witness_id.to_string()).collect();
                format!(
                    "centre {} snapshot {} at {}, {} leaves, manifest {}, table {}, the centre's signature {}, witness signatures from [{}]",
                    s.snapshot.centre_id,
                    s.snapshot.seq,
                    s.snapshot.time,
                    s.snapshot.n,
                    s.snapshot.manifest_version,
                    s.snapshot.policy_version,
                    if s.signature.is_some() { "present" } else { "absent" },
                    witnesses.join(",")
                )
            }
            ty::SITE_ANSWER => {
                let a = SiteAnswer::decode(&b).map_err(|e| format!("{path}: {e}"))?;
                format!("centre {} under snapshot {}, present {}, {} proof leaves, record {}", a.centre_id, a.seq, a.present, a.proof.leaves.len(), a.signed.map_or("absent".into(), |r| format!("version {} with {} certificates", r.record.version, r.certificates.len())))
            }
            ty::SIGNED_RECORD => {
                let r = SignedRecord::decode(&b).map_err(|e| format!("{path}: {e}"))?;
                format!("{} version {}, identity_hash {}, {} certificates", String::from_utf8_lossy(&r.record.name.0), r.record.version, to_hex(&r.record.identity_hash()), r.certificates.len())
            }
            _ => String::new(),
        };
        println!("{} {} bytes{}{said}", type_name(t), b.len(), if said.is_empty() { "" } else { ": " });
    }
    Ok(())
}

/// What answers each request, by its type (12.1).
fn reply_name(t: u8, bytes: usize) -> &'static str {
    match t {
        _ if bytes == 0 => "(empty body)",
        ty::COMPONENT_REQUEST => "ComponentReply",
        ty::ACTIVATE_REQUEST => "ActivateResponse",
        ty::EXCHANGE_REQUEST => "ExchangeResponse",
        ty::FIRST_CONTACT => "FirstContactResponse",
        ty::SESSION_OPEN => "SessionAccept",
        ty::RECORD => "Record",
        _ => "reply",
    }
}

/// `mc --verbose` writes `-> URL type 0xNN, N bytes` for each request and `<- N bytes` for
/// each usable reply. This prints one line for each exchange, in order:
/// `host:port|request|bytes|reply|bytes`. A request that got no usable reply has `-`.
fn sizes() -> R<()> {
    let mut waiting: Option<(String, u8, usize)> = None;
    let flush = |w: &mut Option<(String, u8, usize)>, reply: Option<usize>| {
        if let Some((host, t, sent)) = w.take() {
            match reply {
                Some(r) => println!("{host}|{}|{sent}|{}|{r}", type_name(t), reply_name(t, r)),
                None => println!("{host}|{}|{sent}|-|-", type_name(t)),
            }
        }
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        // `mc enrol` writes its question and the first request on one line.
        let line = line.trim();
        if let Some(at) = line.find("-> ") {
            let rest = &line[at + 3..];
            flush(&mut waiting, None);
            let host = rest.split("://").nth(1).and_then(|s| s.split('/').next()).unwrap_or("");
            let t = rest.split("type 0x").nth(1).and_then(|s| s.get(..2)).and_then(|h| u8::from_str_radix(h, 16).ok());
            let n = rest.rsplit(", ").find_map(|s| s.strip_suffix(" bytes")).and_then(|n| n.parse().ok());
            if let (Some(t), Some(n)) = (t, n) {
                waiting = Some((host.to_string(), t, n));
            }
        } else if let Some(rest) = line.strip_prefix("<- ") {
            flush(&mut waiting, rest.split(' ').next().and_then(|n| n.parse().ok()));
        }
    }
    flush(&mut waiting, None);
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or(&[]);
    let done = match args.first().map(String::as_str) {
        Some("tls-front") => tls_front(rest),
        Some("bench") => bench(rest),
        Some("show") => show(rest),
        Some("sizes") => sizes(),
        _ => Err(USAGE.to_string()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
