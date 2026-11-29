//! The witness behind the one URL of "Minicrypt over HTTP", Draft 0.2: the media type, the
//! status rules, the `GET` paths, and the file its state lives in.

#![allow(unknown_lints, clippy::cloned_ref_to_slice_refs)]

mod common;

use std::io::{Read, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

use common::*;
use minicrypt_core::layer5::*;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{header, to_hex, ty};
use minicrypt_witness::http::{serve, Config, Event, Store, MEDIA_TYPE, PATH};
use minicrypt_witness::Refused;

// ------------------------------------------------------------------ a server and a client

static DIRS: AtomicUsize = AtomicUsize::new(0);

/// A directory of this test's own, under the build's.
fn dir() -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("witness-http-{}-{}", std::process::id(), DIRS.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Running {
    addr: SocketAddr,
    state: PathBuf,
    clock: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<(W, Vec<Event>)>>,
}

/// Serves a witness from `dir`. With `w` it is stored first, as `init` does. Without, the
/// stored state is read, as at a restart.
fn run(dir: &Path, w: Option<W>, sk: [u8; 32], config: Config, random: bool) -> Running {
    let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let addr = server.server_addr().to_ip().unwrap();
    let state = dir.join("state");
    let store = Store::open(&state).unwrap();
    let mut w = match w {
        Some(w) => {
            store.write(&w.to_bytes()).unwrap();
            w
        }
        None => W::from_bytes(&store.read().unwrap().unwrap()).unwrap(),
    };
    let (clock, stop) = (Arc::new(AtomicU64::new(NOW)), Arc::new(AtomicBool::new(false)));
    let (clock2, stop2) = (clock.clone(), stop.clone());
    let thread = std::thread::spawn(move || {
        let mut events = Vec::new();
        serve(&server, &mut w, &store, &sk, &config, &|| clock2.load(Ordering::Relaxed), &|| random.then_some([7; 32]), &stop2, &mut |e| events.push(e.clone()));
        (w, events)
    });
    Running { addr, state, clock, stop, thread: Some(thread) }
}

impl Running {
    /// Stops the server. Returns the witness as it stood, and what was logged of everything
    /// but the `GET`s.
    fn stop(mut self) -> (W, Vec<Event>) {
        self.stop.store(true, Ordering::Relaxed);
        let (w, events) = self.thread.take().unwrap().join().unwrap();
        (w, events.into_iter().filter(|e| !matches!(e, Event::Served { .. })).collect())
    }
    fn at(&self, now: u64) {
        self.clock.store(now, Ordering::Relaxed);
    }
    fn stored(&self) -> W {
        W::from_bytes(&std::fs::read(&self.state).unwrap()).unwrap()
    }
    fn post(&self, body: &[u8]) -> Reply {
        send(self.addr, "POST", PATH, &[("Content-Type", MEDIA_TYPE)], Some(body))
    }
    fn get(&self, below: &str) -> Reply {
        send(self.addr, "GET", &format!("{PATH}{below}"), &[], None)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Witness 1 of a first manifest, and its centre with one site.
fn fresh() -> (World, Wit, Centre) {
    let world = World::new(&[1, 2, 3, 4], 3, &[CENTRE]);
    let w = Wit::new(&world, 1);
    let mut c = Centre::new(CENTRE, &world);
    c.add("a.example");
    (world, w, c)
}

fn refused() -> Vec<u8> {
    header(ty::REFUSED).to_vec()
}

// ------------------------------------------------------------------ POST

#[test]
fn a_signature_is_stored_and_then_answered() {
    let (world, w, mut c) = fresh();
    let d = dir();
    let server = run(&d, Some(w.w.clone()), w.sk, Config::default(), true);
    c.publish(NOW);
    let reply = server.post(&c.ask_last());
    assert_eq!(reply.status, 200);
    // Section 3 of the profile: the media type, and "A server sends `Cache-Control: no-store`."
    assert_eq!(reply.header("content-type"), Some(MEDIA_TYPE));
    assert_eq!(reply.header("cache-control"), Some("no-store"));
    let sig = WitnessSignature::decode(&reply.body).unwrap();
    assert!(verifies(&sig, 1, &c.last().snapshot, &world.hash()));
    // The decision is in the file.
    assert_eq!(server.stored().centre(CENTRE).unwrap().signed, Some(point(c.last())));
    let (held, events) = server.stop();
    assert!(held.to_bytes() == std::fs::read(d.join("state")).unwrap());
    assert_eq!(events, vec![Event::Taken { message_type: Some(ty::WITNESS_REQUEST), stored: true }]);
    // Nothing else is left beside it but the lock.
    let mut names: Vec<String> = std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["state", "state.lock"]);
}

#[test]
fn every_refusal_is_status_200_with_the_same_headers_and_the_same_body() {
    let (_, w, mut c) = fresh();
    let server = run(&dir(), Some(w.w.clone()), w.sk, Config::default(), true);
    c.publish(NOW);
    let mut forged = c.last().clone();
    forged.signature = Some(signed_by(&key("somebody else"), &forged.snapshot.signed_message()));
    let mut late = c.draft_after(None, NOW - 301);
    c.resign(&mut late);
    let bodies = [
        request(1, &[forged]),
        request(1, &[late]),
        objection(CENTRE, &withdrawal(&key("a stranger"), site_id("a.example"), [1; 32], NOW)),
        start_message(CENTRE, &[], &[]),
        c.ask_catch_up(0),
        // A type a witness does not serve, and bodies that are no message.
        c.last().snapshot.encode().unwrap(),
        vec![],
        vec![0; 40],
        b"{\"ask\": 1}".to_vec(),
    ];
    let replies: Vec<Reply> = bodies.iter().map(|b| server.post(b)).collect();
    // Section 3.2 of the profile: "A server MUST NOT add a header or choose a status that
    // depends on which check failed."
    for reply in &replies {
        assert_eq!(reply, &replies[0]);
    }
    assert_eq!((replies[0].status, &replies[0].body), (200, &refused()));
    assert_eq!(replies[0].header("content-type"), Some(MEDIA_TYPE));
    assert_eq!(replies[0].header("cache-control"), Some("no-store"));
    assert_eq!(server.get("/witness/7/snapshot").status, 404);
    let (_, events) = server.stop();
    let why: Vec<Refused> = events.iter().filter_map(|e| if let Event::Refused(why) = e { Some(*why) } else { None }).collect();
    assert_eq!(&why[..6], &[Refused::CentreSignature, Refused::Clock, Refused::NoRegistry, Refused::AlreadyStarted, Refused::CatchUpOff, Refused::Type]);
    assert!(why[6..].iter().all(|w| matches!(w, Refused::Malformed(_))) && why.len() == 9);
}

#[test]
fn a_body_of_another_media_type_or_with_a_content_coding_is_415() {
    let (_, w, mut c) = fresh();
    let server = run(&dir(), Some(w.w.clone()), w.sk, Config::default(), true);
    c.publish(NOW);
    let ask = c.ask_last();
    let post = |headers: &[(&str, &str)]| send(server.addr, "POST", PATH, headers, Some(&ask));
    let cases: [&[(&str, &str)]; 10] = [
        &[],
        &[("Content-Type", "application/octet-stream")],
        &[("Content-Type", "application/json")],
        &[("Content-Type", "application/vnd.minicrypt+json")],
        &[("Content-Type", "text/plain")],
        // A parameter does not make another media type this one.
        &[("Content-Type", "application/vnd.minicrypt+json; charset=utf-8")],
        &[("Content-Type", "text/plain; application/vnd.minicrypt")],
        // Section 3.1 of the profile: "A server MUST answer 415 to a request whose
        // `Content-Encoding` names one."
        &[("Content-Type", MEDIA_TYPE), ("Content-Encoding", "gzip")],
        &[("Content-Type", MEDIA_TYPE), ("Content-Encoding", "br")],
        &[("Content-Type", MEDIA_TYPE), ("Content-Encoding", "identity, gzip")],
    ];
    for headers in cases {
        let reply = post(headers);
        assert_eq!((reply.status, reply.body.len()), (415, 0), "{headers:?}");
    }
    // Nothing was read from those.
    assert_eq!(server.get("/witness/7/snapshot").status, 404);
    // "`identity` is not a coding."
    assert_eq!(post(&[("Content-Type", MEDIA_TYPE), ("Content-Encoding", "identity")]).status, 200);
    assert_eq!(server.get("/witness/7/snapshot").status, 200);
    // Section 3.1 of the profile: "A parameter after it is ignored."
    for with in ["application/vnd.minicrypt; charset=utf-8", "application/vnd.minicrypt;v=1", "Application/Vnd.Minicrypt ; a=b; c=d"] {
        let reply = post(&[("Content-Type", with)]);
        assert_eq!((reply.status, reply.header("content-type")), (200, Some(MEDIA_TYPE)), "{with}");
        assert!(!reply.body.is_empty(), "{with}");
    }
    let (_, events) = server.stop();
    assert_eq!(events.iter().filter(|e| **e == Event::Status(415)).count(), 10);
}

#[test]
fn another_method_is_405_another_path_404_and_a_body_over_the_limit_413() {
    let (_, w, mut c) = fresh();
    c.publish(NOW);
    let ask = c.ask_last();
    let config = Config { max_body: ask.len() };
    let server = run(&dir(), Some(w.w.clone()), w.sk, config, true);
    let typed = [("Content-Type", MEDIA_TYPE)];
    for method in ["PUT", "DELETE", "PATCH", "OPTIONS"] {
        let reply = send(server.addr, method, PATH, &typed, Some(&ask));
        assert_eq!((reply.status, reply.body.len()), (405, 0), "{method}");
    }
    for path in ["/", "/.well-known/minicrypt/", "/.well-known/minicrypt/witness/7/snapshot", "/.well-known/other", "/minicrypt"] {
        let reply = send(server.addr, "POST", path, &typed, Some(&ask));
        assert_eq!((reply.status, reply.body.len()), (404, 0), "{path}");
    }
    // Section 7.2 of the profile: a witness sets its own limit. One byte over it.
    let over = [ask.clone(), vec![0]].concat();
    let reply = server.post(&over);
    assert_eq!((reply.status, reply.body.len()), (413, 0));
    // The same without a length, in chunks.
    let mut chunked = format!("{:x}\r\n", over.len()).into_bytes();
    chunked.extend_from_slice(&over);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let mut s = TcpStream::connect(server.addr).unwrap();
    s.write_all(format!("POST {PATH} HTTP/1.1\r\nHost: w\r\nConnection: close\r\nContent-Type: {MEDIA_TYPE}\r\nTransfer-Encoding: chunked\r\n\r\n").as_bytes()).unwrap();
    s.write_all(&chunked).unwrap();
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    assert!(raw.starts_with(b"HTTP/1.1 413 "), "{}", String::from_utf8_lossy(&raw[..raw.len().min(40)]));
    assert_eq!(server.get("/witness/7/snapshot").status, 404);
    // At the limit.
    assert_eq!(server.post(&ask).status, 200);
    assert_eq!(server.get("/witness/7/snapshot").status, 200);
}

// ------------------------------------------------------------------ GET

#[test]
fn a_get_is_200_with_the_structure_or_404_with_nothing() {
    let mut r = roster();
    let site = r.centre.add("a.example");
    let d = dir();
    let (sk, id) = (r.wits[0].sk, r.wits[0].id);
    let server = run(&d, Some(r.wits[0].w.clone()), sk, Config::default(), true);
    let hex = to_hex(&site);
    // Section 7.1 of the profile: "A centre and a witness answer 404 to a `GET` of the URL
    // itself".
    for below in ["", "/", "/witness/7/snapshot", "/witness/8/snapshot", &format!("/witness/7/site/{hex}"), "/witness/7/seal/2", "/manifest", "/witness/07/snapshot"] {
        let reply = server.get(below);
        assert_eq!((reply.status, reply.body.len()), (404, 0), "{below}");
    }
    r.centre.publish(NOW);
    assert_eq!(server.post(&r.centre.ask_last()).status, 200);
    let held = server.stored();
    let reply = server.get("/witness/7/snapshot");
    assert_eq!((reply.status, reply.header("content-type")), (200, Some(MEDIA_TYPE)));
    assert_eq!(Some(&reply.body), held.snapshot(CENTRE).as_ref());
    // It is served below the path of the profile, and nowhere else.
    for elsewhere in ["/witness/7/snapshot", "/minicrypt/witness/7/snapshot", "/.well-known/witness/7/snapshot"] {
        let reply = send(server.addr, "GET", elsewhere, &[], None);
        assert_eq!((reply.status, reply.body.len()), (404, 0), "{elsewhere}");
    }
    let shown = SnapshotMessage::decode(&reply.body).unwrap().shown;
    assert_eq!((shown.snapshot, shown.witness_signatures.len()), (r.centre.last().snapshot.clone(), 1));
    let reply = server.get(&format!("/witness/7/site/{hex}"));
    assert_eq!((reply.status, Some(&reply.body)), (200, held.site(CENTRE, &site).as_ref()));
    assert_eq!(SiteAnswer::decode(&reply.body).unwrap().proof.leaves.len(), 1);
    assert_eq!(server.get(&format!("/witness/7/site/{}", to_hex(&site_id("b.example")))).status, 200);
    assert_eq!(server.get(&format!("/witness/7/site/{}", hex.to_uppercase())).status, 404);
    // A manifest is taken at the same URL, and the seal is then served.
    let manifest = r.world.next(add_five);
    let reply = server.post(&manifest);
    assert_eq!((reply.status, reply.body.len()), (200, 0));
    let reply = server.get("/witness/7/seal/2");
    assert_eq!(reply.status, 200);
    let seal = WitnessSeal::decode(&reply.body).unwrap();
    assert_eq!((seal.witness_id, seal.centre_id, seal.seq), (id, CENTRE, 1));
    assert_eq!(server.get("/witness/7/seal/1").status, 404);
    // A `GET` changes nothing and is not logged as a message.
    let before = std::fs::read(d.join("state")).unwrap();
    let _ = server.get("/witness/7/snapshot");
    assert!(std::fs::read(d.join("state")).unwrap() == before);
    let (_, events) = server.stop();
    assert_eq!(events.iter().filter(|e| matches!(e, Event::Taken { .. })).count(), 2);
}

// ------------------------------------------------------------------ the store

#[test]
fn a_decision_that_cannot_be_stored_is_not_answered_and_is_not_made() {
    let (_, w, mut c) = fresh();
    let d = dir();
    let server = run(&d, Some(w.w.clone()), w.sk, Config::default(), true);
    c.publish(NOW);
    // The directory is gone: the state cannot be written.
    std::fs::remove_dir_all(&d).unwrap();
    let reply = server.post(&c.ask_last());
    assert_eq!((reply.status, reply.body.len()), (503, 0));
    // The witness is as it was: it serves no snapshot, and it will sign another first one.
    assert_eq!(server.get("/witness/7/snapshot").status, 404);
    std::fs::create_dir_all(&d).unwrap();
    let other = c.draft_after(None, NOW + 9);
    let reply = server.post(&request(1, &[other.clone()]));
    assert_eq!(reply.status, 200);
    assert!(WitnessSignature::decode(&reply.body).is_ok());
    assert_eq!(server.stored().centre(CENTRE).unwrap().signed, Some(point(&other)));
    let (_, events) = server.stop();
    assert!(matches!(events[0], Event::StoreFailed(_)));
    assert_eq!(events.len(), 2);
}

#[test]
fn a_restart_reads_the_state_back_and_the_witness_is_bound_by_it() {
    let (_, w, mut c) = fresh();
    let d = dir();
    let server = run(&d, Some(w.w.clone()), w.sk, Config::default(), true);
    c.publish(NOW);
    let first = server.post(&c.ask_last());
    assert_eq!(first.status, 200);
    let _ = server.stop();
    let server = run(&d, None, w.sk, Config::default(), true);
    // Asked again, the same signature.
    assert_eq!(server.post(&c.ask_last()), first);
    // A second snapshot under number 1 is refused, and the witness stops.
    let other = c.draft_after(None, NOW + 9);
    assert_eq!(server.post(&request(1, &[other])).body, refused());
    assert!(server.stored().centre(CENTRE).unwrap().stopped);
    c.publish(NOW + 60);
    assert_eq!(server.post(&c.ask_last()).body, refused());
    let (_, events) = server.stop();
    assert_eq!(events[1..], [Event::Refused(Refused::TwoHistories), Event::Refused(Refused::Stopped)]);
}

#[test]
fn one_state_is_held_by_one_process() {
    let d = dir();
    let path = d.join("state");
    let first = Store::open(&path).unwrap();
    assert!(Store::open(&path).is_err());
    assert_eq!(first.read().unwrap(), None);
    first.write(b"one").unwrap();
    first.write(b"two").unwrap();
    assert_eq!(first.read().unwrap(), Some(b"two".to_vec()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    drop(first);
    let second = Store::open(&path).unwrap();
    assert_eq!(second.read().unwrap(), Some(b"two".to_vec()));
    // A write that was cut off left a file beside the state. The state is whole.
    std::fs::write(d.join("state.tmp"), b"half a st").unwrap();
    assert_eq!(second.read().unwrap(), Some(b"two".to_vec()));
    second.write(b"three").unwrap();
    assert_eq!(second.read().unwrap(), Some(b"three".to_vec()));
    assert!(!d.join("state.tmp").exists());
}

#[test]
fn a_catch_up_is_taken_only_at_the_operators_word_which_no_request_gives() {
    let mut r = roster();
    r.centre.add("a.example");
    r.round(NOW);
    r.round_of(NOW + HOUR, &[0, 1, 2]);
    let sk = r.wits[3].sk;
    let server = run(&dir(), Some(r.wits[3].w.clone()), sk, Config::default(), true);
    server.at(NOW + HOUR);
    assert_eq!(server.post(&r.centre.ask_catch_up(1)).body, refused());
    assert_eq!(server.stored().centre(CENTRE).unwrap().head, Some(point(&r.centre.chain[0])));
    let _ = server.stop();
    // The word is in the state the server starts from.
    r.wits[3].allow(CENTRE).unwrap();
    let server = run(&dir(), Some(r.wits[3].w.clone()), sk, Config::default(), true);
    server.at(NOW + HOUR);
    assert!(server.stored().centre(CENTRE).unwrap().catch_up);
    let reply = server.post(&r.centre.ask_catch_up(1));
    assert_eq!((reply.status, reply.body.len(), reply.header("content-type")), (200, 0, Some(MEDIA_TYPE)));
    let stored = server.stored().centre(CENTRE).unwrap();
    assert_eq!(stored.head, Some(point(r.centre.last())));
    // One catch-up spends it, and what is stored says so.
    assert!(!stored.catch_up);
    // Caught up, the witness serves nothing until it signs.
    assert_eq!(server.get("/witness/7/snapshot").status, 404);
    let signed = server.post(&r.centre.ask_last());
    assert_eq!((signed.status, signed.body.len()), (200, 29_800));
    assert_eq!(server.get("/witness/7/snapshot").status, 200);
}

#[test]
fn without_randomness_no_message_is_taken() {
    let (_, w, mut c) = fresh();
    let server = run(&dir(), Some(w.w.clone()), w.sk, Config::default(), false);
    c.publish(NOW);
    let reply = server.post(&c.ask_last());
    assert_eq!((reply.status, reply.body.len()), (503, 0));
    // A `GET` signs nothing.
    assert_eq!(server.get("/witness/7/snapshot").status, 404);
    assert_eq!(server.stored().centre(CENTRE).unwrap().signed, None);
}
