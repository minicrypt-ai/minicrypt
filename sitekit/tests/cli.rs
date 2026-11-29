//! The two binaries, end to end: the offline tool makes the keys and signs the record, the
//! server is started with the public half, takes a key from a centre, and serves a device
//! over HTTP. Run with `--features inspect,cli`.
#![cfg(feature = "cli")]

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use minicrypt_core::kdf;
use minicrypt_core::structs::RecordContent;
use minicrypt_core::wire::{header, ty, Blob};
use minicrypt_sitekit::offline::KeyFile;

const SITE: &str = env!("CARGO_BIN_EXE_minicrypt-site");
const KEY: &str = env!("CARGO_BIN_EXE_minicrypt-site-key");

fn clock() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// Reads base64 with padding (RFC 4648), as a check on what `wg-psk` wrote.
fn unbase64(text: &str) -> Vec<u8> {
    let value = |c: u8| b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".iter().position(|a| *a == c).expect("a base64 character") as u32;
    let mut out = Vec::new();
    for chunk in text.as_bytes().chunks(4) {
        assert_eq!(chunk.len(), 4, "base64 comes in fours");
        let kept = chunk.iter().take_while(|c| **c != b'=').count();
        assert!(kept >= 2 && chunk[kept..].iter().all(|c| *c == b'='));
        let n = chunk[..kept].iter().enumerate().fold(0u32, |n, (i, c)| n | (value(*c) << (18 - 6 * i)));
        out.extend_from_slice(&n.to_be_bytes()[1..kept]);
    }
    out
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("sitekit-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        Dir(d)
    }
    fn at(&self, name: &str) -> String {
        self.0.join(name).to_string_lossy().into_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(bin: &str, args: &[&str]) -> Output {
    Command::new(bin).args(args).output().unwrap()
}

/// Runs a command that must succeed, and gives what it printed.
fn ok(bin: &str, args: &[&str]) -> String {
    let out = run(bin, args);
    assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Runs a command that must fail, and gives what it said.
fn fails(bin: &str, args: &[&str]) -> String {
    let out = run(bin, args);
    assert!(!out.status.success(), "{args:?} succeeded");
    String::from_utf8(out.stderr).unwrap()
}

struct Served {
    child: Child,
    addr: String,
}

impl Served {
    fn start(state: &str, echo: bool) -> Served {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let addr = format!("127.0.0.1:{port}");
        let mut args = vec!["serve", state, "--listen", &addr];
        if echo {
            args.push("--echo");
        }
        let child = Command::new(SITE).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
        let served = Served { child, addr };
        for _ in 0..200 {
            if TcpStream::connect(&served.addr).is_ok() && Path::new(&format!("{state}.sock")).exists() {
                return served;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("the server did not start");
    }

    /// One request. Gives the status, the headers in lower case, and the body.
    fn request(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(&self.addr).unwrap();
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: site\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
        for (name, value) in headers {
            head += &format!("{name}: {value}\r\n");
        }
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(b"\r\n").unwrap();
        s.write_all(body).unwrap();
        let mut got = Vec::new();
        s.read_to_end(&mut got).unwrap();
        let split = got.windows(4).position(|w| w == b"\r\n\r\n").expect("a response");
        let head = String::from_utf8_lossy(&got[..split]).to_lowercase();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, head, got[split + 4..].to_vec())
    }

    fn post(&self, body: &[u8]) -> Vec<u8> {
        let (status, head, body) = self.request("POST", "/.well-known/minicrypt", &[("Content-Type", "application/vnd.minicrypt")], body);
        assert_eq!(status, 200);
        assert!(head.contains("content-type: application/vnd.minicrypt") && head.contains("cache-control: no-store"), "{head}");
        body
    }

    /// Stops the server, and gives everything it logged.
    fn stop(mut self) -> String {
        self.child.kill().unwrap();
        let mut log = String::new();
        self.child.stderr.take().unwrap().read_to_string(&mut log).unwrap();
        log
    }
}

/// A test that fails leaves no server behind.
impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_offline_tool_and_the_server_carry_a_site_from_its_keys_to_a_session() {
    let d = Dir::new("cli");
    let state = d.at("site.state");

    // ---------------------------------------------------------------- the offline machine
    // A key is made into a file only its owner reads, and is never written over.
    ok(KEY, &["generate", "--alg", "3", "--out", &d.at("online.key")]);
    assert_eq!(std::fs::metadata(d.at("online.key")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(fails(KEY, &["generate", "--alg", "3", "--out", &d.at("online.key")]).contains("exists"));
    assert!(fails(KEY, &["generate", "--alg", "4", "--out", &d.at("none.key")]).contains("--alg is 1, 2 or 3"));
    ok(KEY, &["generate", "--alg", "1", "--out", &d.at("made.key")]);
    assert_eq!(KeyFile::from_bytes(&std::fs::read(d.at("made.key")).unwrap()).unwrap().public.len(), 64);
    // The identity key of the fixture, so that the fixture's centre and device know the site.
    std::fs::write(d.at("identity.key"), identity().to_bytes()).unwrap();
    ok(KEY, &["public", "--key", &d.at("identity.key"), "--out", &d.at("identity.pub")]);
    ok(KEY, &["public", "--key", &d.at("online.key"), "--out", &d.at("online.pub")]);
    let public = KeyFile::from_bytes(&std::fs::read(d.at("identity.pub")).unwrap()).unwrap();
    assert!(!public.has_secret() && public.public == identity().public);
    // The certificate is made from the public half of the online key.
    let cert_id = ok(KEY, &["certificate", "--identity", &d.at("identity.key"), "--name", NAME, "--online", &d.at("online.pub"), "--days", "30", "--out", &d.at("online.cert")]);
    assert_eq!(ok(KEY, &["cert-id", "--cert", &d.at("online.cert")]), cert_id);
    assert!(fails(KEY, &["certificate", "--identity", &d.at("identity.key"), "--name", NAME, "--online", &d.at("online.pub"), "--days", "91", "--out", &d.at("long.cert")]).contains("CertSpan"));
    // A public half signs nothing.
    assert!(fails(KEY, &["certificate", "--identity", &d.at("identity.pub"), "--name", NAME, "--online", &d.at("online.pub"), "--days", "30", "--out", &d.at("no.cert")]).contains("public half only"));
    ok(KEY, &["record", "--identity", &d.at("identity.key"), "--name", NAME, "--version", "1", "--cert", &d.at("online.cert"), "--out", &d.at("record")]);
    ok(KEY, &["grant", "--identity", &d.at("identity.key"), "--name", NAME, "--centre", "1", "--account", &"ab".repeat(16), "--not-after", &(clock() + 1000).to_string(), "--out", &d.at("grant")]);
    ok(KEY, &["withdrawal", "--identity", &d.at("identity.key"), "--name", NAME, "--pending", &"cd".repeat(32), "--pending-from", "5", "--out", &d.at("withdrawal"), "--witness-centre", "1", "--witness-out", &d.at("withdrawal.witness")]);
    ok(KEY, &["announcement", "--record", &d.at("record"), "--out", &d.at("announcement")]);
    for f in ["grant", "withdrawal", "withdrawal.witness", "announcement"] {
        assert!(std::fs::read(d.at(f)).unwrap().starts_with(&header(0)[..3]), "{f}");
    }

    // ---------------------------------------------------------------- the server, before it serves
    // It is started with the public half, and refuses the file that holds the secret.
    assert!(fails(SITE, &["init", &state, "--name", NAME, "--identity", &d.at("identity.key")]).contains("The server never holds it"));
    assert!(!Path::new(&state).exists());
    ok(SITE, &["init", &state, "--name", NAME, "--identity", &d.at("identity.pub")]);
    assert!(fails(SITE, &["init", &state, "--name", NAME, "--identity", &d.at("identity.pub")]).contains("exists"));
    assert_eq!(std::fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o600);
    // An online key before the record that lists its certificate.
    assert!(fails(SITE, &["online-key", &state, "--cert", &d.at("online.cert"), "--key", &d.at("online.key")]).contains("NoRecord"));
    assert_eq!(ok(SITE, &["record", &state, "--in", &d.at("record")]), "New\n");
    assert_eq!(ok(SITE, &["online-key", &state, "--cert", &d.at("online.cert"), "--key", &d.at("online.key")]), cert_id);
    assert!(fails(SITE, &["registration", &state]).contains("--out is needed"));
    ok(SITE, &["registration", &state, "--out", &d.at("registration")]);

    // A key at centre 1, by relay: the component as the operator's device hands it over.
    let mut w = bare(1);
    w.at(clock());
    let c = w.centres[0].issue_relay();
    std::fs::write(d.at("component"), [&c.component_id[..], &c.sk[..]].concat()).unwrap();
    assert!(fails(SITE, &["activate-begin", &state, "--centre", "1", "--out", &d.at("request")]).contains("refused"));
    ok(SITE, &["component-relay", &state, "--centre", "1", "--in", &d.at("component"), "--asked-at", &c.asked_at.to_string(), "--hop", "2"]);
    ok(SITE, &["activate-begin", &state, "--centre", "1", "--out", &d.at("request")]);
    // The request is stored: it is there to send again.
    ok(SITE, &["activate-resend", &state, "--centre", "1", "--out", &d.at("request.again")]);
    assert_eq!(std::fs::read(d.at("request")).unwrap(), std::fs::read(d.at("request.again")).unwrap());
    let response = w.centres[0].activate(&std::fs::read(d.at("request")).unwrap()).expect("the centre accepts");
    std::fs::write(d.at("response"), &response).unwrap();
    assert!(ok(SITE, &["activate-finish", &state, "--centre", "1", "--in", &d.at("response")]).starts_with("generation 1 in effect from epoch "));
    let told = ok(SITE, &["status", &state]);
    assert!(told.contains("name example.com\n") && told.contains("record 1\n") && told.contains("centre 1 generation 1 ") && told.contains(&format!("online key {}", cert_id.trim())), "{told}");

    // ---------------------------------------------------------------- the one URL
    let served = Served::start(&state, true);
    let online_pub = KeyFile::from_bytes(&std::fs::read(d.at("online.pub")).unwrap()).unwrap().public;
    // Sections 3.1, 3.2 and 7.1 of the profile.
    let (status, head, body) = served.request("GET", "/.well-known/minicrypt", &[], &[]);
    assert_eq!((status, body), (200, std::fs::read(d.at("record")).unwrap()));
    assert!(head.contains("content-type: application/vnd.minicrypt"));
    assert_eq!(served.request("GET", "/.well-known/minicrypt/policy", &[], &[]).0, 404);
    assert_eq!(served.request("PUT", "/.well-known/minicrypt", &[], &[]).0, 405);
    assert_eq!(served.request("POST", "/.well-known/minicrypt", &[("Content-Type", "text/plain")], b"x").0, 415);
    // 3.1 of the profile: "A parameter after it is ignored."
    let (status, _, body) = served.request("POST", "/.well-known/minicrypt", &[("Content-Type", "application/vnd.minicrypt; v=1")], b"x");
    assert_eq!((status, body), (200, header(ty::REFUSED).to_vec()));
    assert_eq!(served.request("POST", "/.well-known/minicrypt", &[("Content-Type", "application/vnd.minicrypt"), ("Content-Encoding", "gzip")], b"x").0, 415);
    assert_eq!(served.request("POST", "/.well-known/minicrypt", &[("Content-Type", "application/vnd.minicrypt")], &vec![0; (1 << 20) + 1]).0, 413);
    assert_eq!(served.post(b"not a message"), header(ty::REFUSED));

    // A device pairs, opens a session, and sends data. The server echoes it.
    w.at(clock());
    let sent = w.contact(&[0], 2, true).build();
    let response = served.post(&sent.bytes);
    let p = sent.finish(&response, &online_pub).expect("the device accepts the response");
    assert_eq!(served.post(&sent.bytes), response);
    let open = p.session_open([7; 32]);
    let mut ch = p.accept(&open, &served.post(&open)).expect("the device accepts the session");
    let body = [ch.record(&RecordContent::Advance { base: 0 }), ch.record(&RecordContent::Data(Blob(b"hello".to_vec())))].concat();
    let reply = served.post(&body);
    let next = p.advanced();
    assert!(matches!(ch.read(&reply), Some(RecordContent::State { generation: 1, .. })));
    let reply = served.post(&ch.record(&RecordContent::Data(Blob(Vec::new()))));
    assert_eq!(ch.read(&reply), Some(RecordContent::Data(Blob(b"hello".to_vec()))));

    // The operator's commands reach the running server, which stays the one writer.
    let listed = ok(SITE, &["pairings", &state]);
    assert_eq!(listed, format!("{} generation 1 active profile 2 level 2\n", hex(&p.pairing_id)));
    ok(SITE, &["wg-psk", &state, "--pairing", &hex(&p.pairing_id), "--out", &d.at("wg.psk")]);
    // One line of base64, as `wg` reads a pre-shared key: 43 characters and a `=` for 32 bytes.
    let wg = std::fs::read_to_string(d.at("wg.psk")).unwrap();
    assert_eq!((wg.len(), wg.ends_with("=\n")), (45, true));
    assert_eq!(unbase64(wg.trim_end()), kdf::wg_psk(&next.pk).to_vec());
    assert_eq!(std::fs::metadata(d.at("wg.psk")).unwrap().permissions().mode() & 0o777, 0o600);
    let tls = ok(SITE, &["tls-psk", &state, "--pairing", &hex(&p.pairing_id), "--out", &d.at("tls.psk")]);
    assert_eq!(std::fs::read(d.at("tls.psk")).unwrap(), kdf::tls_psk(&next.pk).to_vec());
    assert!(tls.contains(&hex(&kdf::sid(&next.pk))));
    assert!(fails(SITE, &["wg-psk", &state, "--pairing", &"00".repeat(16), "--out", &d.at("none.psk")]).contains("refused: Pairing"));
    assert!(fails(SITE, &["serve", &state, "--listen", "127.0.0.1:0"]).contains("another process holds the state"));

    // ---------------------------------------------------------------- a restart
    // The server is stopped with no warning. What it answered is on the disk.
    let log = served.stop();
    for line in [format!("paired {}", hex(&p.pairing_id)), format!("active {}", hex(&p.pairing_id)), "data ".to_string(), "refused Malformed".to_string()] {
        assert!(log.contains(&line), "{line}: {log}");
    }
    // Nothing printed or logged holds a key.
    let secrets = [hex(&p.pk), hex(&next.pk), hex(&*kdf::wg_psk(&next.pk)), wg.trim_end().to_string(), hex(&*kdf::tls_psk(&next.pk)), hex(&ch.k_d2s), hex(&ch.k_s2d), hex(&c.sk)];
    for text in [&log, &listed, &tls, &told] {
        assert!(secrets.iter().all(|s| !text.contains(s.as_str())) && !text.contains("hello"));
    }
    assert_eq!(ok(SITE, &["pairings", &state]), listed);
    let served = Served::start(&state, false);
    // The session is gone with the process. The pairing and its key are not.
    assert_eq!(served.post(&ch.record(&RecordContent::Data(Blob(vec![1])))), header(ty::REFUSED));
    let open = next.session_open([8; 32]);
    assert!(next.accept(&open, &served.post(&open)).is_some());

    // ---------------------------------------------------------------- a store that fails
    // Section 3.2 of the profile: "A server that has decided on a request and cannot store what
    // it decided answers 503 with an empty body, whatever the message was." A directory stands
    // where the server writes the new state before it renames it, so no write succeeds.
    std::fs::create_dir(format!("{state}.tmp")).unwrap();
    w.at(clock());
    let late = w.contact(&[0], 2, false).build();
    let (status, head, body) = served.request("POST", "/.well-known/minicrypt", &[("Content-Type", "application/vnd.minicrypt")], &late.bytes);
    assert_eq!((status, body.len()), (503, 0), "{head}");
    assert!(!head.contains("content-type: application/vnd.minicrypt") && head.contains("cache-control: no-store"), "{head}");
    // The operator's command is not done either, and says so.
    assert!(fails(SITE, &["pending-limit", &state, "--limit", "5"]).contains("the state was not stored"));
    // The server goes on, from what the disk holds: one pairing, and no session.
    assert_eq!(ok(SITE, &["pairings", &state]), listed);
    let open = next.session_open([10; 32]);
    assert!(next.accept(&open, &served.post(&open)).is_some());
    // The store works again. "A client treats it as silence and sends again": the request is
    // decided now, and answered.
    std::fs::remove_dir(format!("{state}.tmp")).unwrap();
    let response = served.post(&late.bytes);
    let q = late.finish(&response, &online_pub).expect("the device accepts the response");
    assert!(ok(SITE, &["pairings", &state]).contains(&hex(&q.pairing_id)));
    ok(SITE, &["delete", &state, "--pairing", &hex(&q.pairing_id)]);

    // ---------------------------------------------------------------- what a witness serves
    // 10.7: a reading is asked of one witness, by its number. With no manifest held there is no
    // roster to find it in.
    std::fs::write(d.at("empty"), b"").unwrap();
    assert!(fails(SITE, &["witness", &state, "--centre", "1", "--in", &d.at("empty"), "--answer", &d.at("empty")]).contains("--witness is needed"));
    assert!(fails(SITE, &["witness", &state, "--witness", "2", "--centre", "1", "--in", &d.at("empty"), "--answer", &d.at("empty")]).contains("refused"));

    ok(SITE, &["delete", &state, "--pairing", &hex(&p.pairing_id)]);
    let open = next.session_open([9; 32]);
    assert_eq!(served.post(&open), header(ty::REFUSED));
    served.stop();
    assert_eq!(ok(SITE, &["pairings", &state]), "");
}
