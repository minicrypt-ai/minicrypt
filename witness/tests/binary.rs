//! `minicrypt-witness`, the program: its key file, its state file, and one snapshot signed
//! over HTTP with the scheme it runs, SLH-DSA.

mod common;

use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{send, Reply};
use minicrypt_core::layer5::{self, *};
use minicrypt_core::pq;
use minicrypt_core::prim::h;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{from_hex, header, ty, Bytes};

const BIN: &str = env!("CARGO_BIN_EXE_minicrypt-witness");
const PATH: &str = "/.well-known/minicrypt";
const MEDIA_TYPE: &str = "application/vnd.minicrypt";

fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("witness-binary-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Runs the program to its end. One that is to refuse and serves instead is stopped after
/// twenty seconds, and the test then fails on what it said.
fn run(args: &[&str]) -> Output {
    let mut child = Command::new(BIN).args(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    for _ in 0..400 {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// The server, with what it writes going to a file.
struct Serving {
    child: Child,
    addr: SocketAddr,
}

fn serve(d: &Path, log: &str, more: &[&str]) -> Serving {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let out = std::fs::File::create(d.join(log)).unwrap();
    let child = Command::new(BIN)
        .args(["serve", "--state", d.join("state").to_str().unwrap(), "--key", d.join("key").to_str().unwrap(), "--listen", &addr.to_string()])
        .args(more)
        .stdout(Stdio::from(out.try_clone().unwrap()))
        .stderr(Stdio::from(out))
        .spawn()
        .unwrap();
    let mut s = Serving { child, addr };
    for _ in 0..600 {
        if TcpStream::connect(addr).is_ok() {
            return s;
        }
        if let Some(status) = s.child.try_wait().unwrap() {
            panic!("the server stopped: {status}: {}", std::fs::read_to_string(d.join(log)).unwrap());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the server did not start");
}

impl Serving {
    fn post(&self, body: &[u8]) -> Reply {
        send(self.addr, "POST", PATH, &[("Content-Type", MEDIA_TYPE)], Some(body))
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn the_program_makes_a_key_keeps_a_state_and_signs_over_http() {
    let d = dir("flow");
    let path = |name: &str| d.join(name).to_str().unwrap().to_string();
    let mut said = String::new();

    // keygen: the key goes to a file nobody else can read, and the public key is printed.
    let o = run(&["keygen", "--key", &path("key")]);
    assert!(o.status.success(), "{}", text(&o));
    said += &text(&o);
    let public: [u8; 64] = from_hex(String::from_utf8(o.stdout.clone()).unwrap().trim()).unwrap().try_into().unwrap();
    let key_text = std::fs::read_to_string(d.join("key")).unwrap();
    let sk = from_hex(key_text.trim()).unwrap();
    assert_eq!((sk.len(), &sk[64..]), (128, &public[..]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(std::fs::metadata(d.join("key")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    // It does not write over a key.
    let o = run(&["keygen", "--key", &path("key")]);
    assert!(!o.status.success());
    said += &text(&o);
    assert_eq!(std::fs::read_to_string(d.join("key")).unwrap(), key_text);

    // A first manifest that names the key, and a centre with a key of its own.
    let seed = [h(b"a centre for the program").to_vec(), h(b"and more")[..32].to_vec()].concat();
    let (centre_sk, centre_pk) = pq::sig_keygen(1, &seed).unwrap();
    let mut witnesses = vec![ManifestWitness { witness_id: 1, operator_id: 101, key: Bytes(public) }];
    witnesses.extend((2u8..=4).map(|i| ManifestWitness { witness_id: u16::from(i), operator_id: 100 + u16::from(i), key: Bytes([i; 64]) }));
    let manifest = Manifest {
        version: 1,
        issued_at: 1_700_000_000,
        prev: Bytes([0; 64]),
        threshold: 1,
        gov_keys: vec![Bytes([9; 64])],
        quorum: 3,
        witnesses,
        centres: vec![ManifestCentre { centre_id: 7, operator_id: 7, status: 1, key: Bytes(centre_pk.clone().try_into().unwrap()) }],
    };
    std::fs::write(d.join("manifest"), manifest.encode().unwrap()).unwrap();

    // Nothing is served without a state.
    let o = run(&["serve", "--state", &path("state"), "--key", &path("key"), "--listen", "127.0.0.1:0"]);
    assert!(!o.status.success() && text(&o).contains("Run init first"), "{}", text(&o));
    said += &text(&o);
    let o = run(&["init", "--state", &path("state"), "--key", &path("key"), "--manifest", &path("manifest")]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("witness_id  1"), "{}", text(&o));
    said += &text(&o);
    // A second init would forget what was signed. It is refused.
    let before = std::fs::read(d.join("state")).unwrap();
    let o = run(&["init", "--state", &path("state"), "--key", &path("key"), "--manifest", &path("manifest")]);
    assert!(!o.status.success() && text(&o).contains("already there"), "{}", text(&o));
    assert!(std::fs::read(d.join("state")).unwrap() == before);
    said += &text(&o);

    // A key file that others can read is not used, and a key the state was not made for.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(d.join("open-key"), &key_text).unwrap();
        std::fs::set_permissions(d.join("open-key"), std::fs::Permissions::from_mode(0o644)).unwrap();
        let o = run(&["serve", "--state", &path("state"), "--key", &path("open-key"), "--listen", "127.0.0.1:0"]);
        assert!(!o.status.success() && text(&o).contains("0600"), "{}", text(&o));
        said += &text(&o);
    }
    let o = run(&["keygen", "--key", &path("other-key")]);
    assert!(o.status.success());
    let o = run(&["serve", "--state", &path("state"), "--key", &path("other-key"), "--listen", "127.0.0.1:0"]);
    assert!(!o.status.success() && text(&o).contains("not the one this state was made for"), "{}", text(&o));
    said += &text(&o);

    // One snapshot, signed by the centre and sent to the server.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let leaves = Leaves(vec![Leaf::first(), Leaf::last()]);
    let snapshot = |time: u64| Snapshot {
        centre_id: 7,
        seq: 1,
        time,
        prev: Bytes([0; 64]),
        root: Bytes(leaves.root().unwrap()),
        n: 2,
        manifest_version: 1,
        manifest_hash: Bytes(manifest.hash()),
        policy_version: 0,
        policy_hash: Bytes([0; 64]),
    };
    let ask = |s: &Snapshot| {
        let signature = layer5::sign(&centre_sk, &s.signed_message(), None).unwrap();
        WitnessRequest { ask: 1, snapshots: vec![ShownSnapshot { snapshot: s.clone(), flags: 3, signature: Some(signature), witness_signatures: vec![], leaves: Some(leaves.clone()) }] }.encode().unwrap()
    };
    let first = snapshot(now);
    let server = serve(&d, "log-1", &[]);
    let reply = server.post(&ask(&first));
    assert_eq!((reply.status, reply.header("content-type"), reply.header("cache-control")), (200, Some(MEDIA_TYPE), Some("no-store")));
    let sig = WitnessSignature::decode(&reply.body).unwrap();
    assert_eq!(sig.witness_id, 1);
    assert!(layer5::verify(&public, &first.witness_message(&manifest.hash()), &sig.signature.0).is_ok());
    // It is served to a reader.
    let served = send(server.addr, "GET", &format!("{PATH}/witness/7/snapshot"), &[], None);
    assert_eq!(served.status, 200);
    assert_eq!(SnapshotMessage::decode(&served.body).unwrap().shown.witness_signatures, vec![sig.clone()]);
    // The process is stopped without warning.
    drop(server);
    let o = run(&["status", "--state", &path("state")]);
    assert!(o.status.success() && text(&o).contains("centre 7: started true, stopped false, signed 1, head 1, holds 1, serves 1, counts 0, settled 0, objections 0, may catch up false"), "{}", text(&o));
    said += &text(&o);

    // Started again, it gives the signature it stored, and refuses a second first snapshot.
    let server = serve(&d, "log-2", &[]);
    assert_eq!(server.post(&ask(&first)).body, reply.body);
    let refused = server.post(&ask(&snapshot(now + 1)));
    assert_eq!((refused.status, &refused.body), (200, &header(ty::REFUSED).to_vec()));
    // One state is served by one process.
    let o = run(&["serve", "--state", &path("state"), "--key", &path("key"), "--listen", "127.0.0.1:0"]);
    assert!(!o.status.success() && text(&o).contains("another process"), "{}", text(&o));
    drop(server);
    let o = run(&["status", "--state", &path("state")]);
    assert!(text(&o).contains("stopped true"), "{}", text(&o));
    said += &text(&o);
    // 10.5: "Nothing a centre sends starts it again." Nor does the program: there is no
    // command that does.
    let o = run(&["resume", "--state", &path("state"), "--centre", "7"]);
    assert!(!o.status.success() && text(&o).contains("minicrypt-witness serve"), "{}", text(&o));
    // The operator's word that the witness may catch up for a centre, written while no server
    // holds the state.
    let o = run(&["catch-up", "--state", &path("state"), "--centre", "8"]);
    assert!(!o.status.success() && text(&o).contains("centre 8"), "{}", text(&o));
    let o = run(&["catch-up", "--state", &path("state")]);
    assert!(!o.status.success() && text(&o).contains("--centre is needed"), "{}", text(&o));
    let o = run(&["status", "--state", &path("state")]);
    assert!(text(&o).contains("may catch up false"), "{}", text(&o));
    let o = run(&["catch-up", "--state", &path("state"), "--centre", "7"]);
    assert!(o.status.success(), "{}", text(&o));
    said += &text(&o);
    let o = run(&["status", "--state", &path("state")]);
    assert!(text(&o).contains("stopped true, signed 1") && text(&o).contains("may catch up true"), "{}", text(&o));
    said += &text(&o);
    // A server holds the state: the word is not written under it.
    let server = serve(&d, "log-3", &[]);
    let o = run(&["catch-up", "--state", &path("state"), "--centre", "7"]);
    assert!(!o.status.success() && text(&o).contains("another process"), "{}", text(&o));
    drop(server);

    // The signing key is in its file and nowhere else: not in anything the program printed or
    // logged, and not in the state.
    said += &std::fs::read_to_string(d.join("log-1")).unwrap();
    said += &std::fs::read_to_string(d.join("log-2")).unwrap();
    assert!(said.contains("TwoHistories"), "{said}");
    let secret = &key_text.trim()[..128];
    for part in [&secret[..64], &secret[64..]] {
        assert!(!said.contains(part), "the signing key was printed");
    }
    let state = std::fs::read(d.join("state")).unwrap();
    assert!(!state.windows(32).any(|w| w == &sk[..32] || w == &sk[32..64]));
}

#[test]
fn the_program_says_how_it_is_run_and_refuses_what_it_does_not_understand() {
    let d = dir("usage");
    let o = run(&[]);
    assert!(!o.status.success() && text(&o).contains("minicrypt-witness serve"));
    let o = run(&["status"]);
    assert!(!o.status.success() && text(&o).contains("--state is needed"));
    let o = run(&["keygen", "--key", d.join("k").to_str().unwrap(), "--print"]);
    assert!(!o.status.success() && text(&o).contains("--print is not understood"));
    assert!(!d.join("k").exists());
    let o = run(&["status", "--state", d.join("none").to_str().unwrap()]);
    assert!(!o.status.success());
    std::fs::write(d.join("junk"), b"not a state").unwrap();
    let o = run(&["status", "--state", d.join("junk").to_str().unwrap()]);
    assert!(!o.status.success() && text(&o).contains("the stored state is refused"), "{}", text(&o));
}
