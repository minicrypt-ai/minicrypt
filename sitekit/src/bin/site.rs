//! `minicrypt-site`: a small HTTP server for the one URL of *Minicrypt over HTTP* (Draft 0.2,
//! sections 3, 5, 6 and the `GET` of 7.1), and the operator's steps on the same state.
//!
//! The state is one file. One process writes it: the server while it runs, and otherwise the
//! command that was asked for. A command given while the server runs is carried out by the
//! server, through a socket beside the state file, so the file still has one writer (5.10).
//! Every change is on the disk before its answer leaves.
//!
//! Keys come from files and go to files. None is printed or logged. The identity key is never
//! here: the server is started with its public half.

#[path = "shared/mod.rs"]
mod shared;

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use minicrypt_sitekit::facade::{Event, Http, Server, MAX_BODY, MEDIA_TYPE};
use minicrypt_sitekit::offline::KeyFile;
use minicrypt_sitekit::{Alert, Component, Refused, Site, Step};
use shared::{hex, now, random, read, replace, unhex, write, Args};
use zeroize::Zeroizing;

const USAGE: &str = "minicrypt-site COMMAND STATE [options]

  init STATE --name NAME --identity PUBLIC     a new site, under the public half of its
                                               identity key (minicrypt-site-key public)
  serve STATE --listen ADDR:PORT [--echo]      serve POST and GET of /.well-known/minicrypt
  status STATE                                 what the site holds, and what it has to tell

 its record and online keys (10.7, 10.8)
  record STATE --in SIGNED-RECORD
  online-key STATE --cert CERT --key KEY
  registration STATE --out FILE                the SiteRegistration to send a centre

 what layer 5 publishes (10.3)
  pin-manifest STATE --in MANIFEST             the manifest a new reader starts from
  manifest | policy | snapshot STATE --in MESSAGE
  answer STATE --centre N --in SITE-ANSWER
  witness STATE --witness W --centre N --in SNAPSHOT-MESSAGE --answer SITE-ANSWER
                                               the entry as witness W serves it for centre N
  evidence STATE --centre N --out FILE         two snapshots that prove two histories

 a key at a centre (6.10)
  component-request STATE --centre N --out REQUEST
  component-resend STATE --centre N --out REQUEST
  component-reply STATE --centre N --request REQUEST --kex BIT --in REPLY
  component-forget STATE --centre N
  component-relay STATE --centre N --in FILE --asked-at TIME --hop 1|2|3 [--kex BIT]
                                               FILE is component_id || sk, 48 bytes
  activate-begin STATE --centre N --out REQUEST
  activate-resend STATE --centre N --out REQUEST [--n 1|2]
  activate-finish STATE --centre N --in RESPONSE
  give-up STATE --centre N

 pairings (8.6, 8.8)
  pairings STATE
  wg-psk STATE --pairing HEX32 --out FILE      the WireGuard pre-shared key, in base64 as wg reads it
  tls-psk STATE --pairing HEX32 --out FILE     the TLS external pre-shared key, 32 bytes
  delete STATE --pairing HEX32
  delete-unused STATE
  delete-all STATE
  pending-limit STATE --limit N";

/// Options whose value names a file to read. Its contents are what the command is given.
const FILES: [&str; 5] = ["in", "key", "cert", "answer", "request"];
/// Commands that answer with a file, and so need `--out` before they change anything.
const WRITES: [&str; 8] = ["registration", "evidence", "component-request", "component-resend", "activate-begin", "activate-resend", "wg-psk", "tls-psk"];
/// The largest value a command is given: a `SnapshotMessage` with every witness's signature
/// is well below it.
const MAX_VALUE: usize = 16 << 20;

type In = HashMap<String, Vec<u8>>;

#[derive(Default)]
struct Out {
    store: Option<Vec<u8>>,
    file: Option<Zeroizing<Vec<u8>>>,
    text: String,
    /// The command changed the state and then failed: the state is stored, and then the
    /// operator is told this.
    fail: Option<String>,
}

const NOT_STORED: &str = "the state was not stored: nothing was done";

fn bytes<'a>(i: &'a In, name: &str) -> Result<&'a [u8], String> {
    i.get(name).map(Vec::as_slice).ok_or_else(|| format!("--{name} is needed"))
}

fn text<'a>(i: &'a In, name: &str) -> Result<&'a str, String> {
    std::str::from_utf8(bytes(i, name)?).map_err(|_| format!("--{name} is not text"))
}

fn num<T: std::str::FromStr>(i: &In, name: &str) -> Result<T, String> {
    shared::parse_num(name, text(i, name)?)
}

/// Base64 with padding (RFC 4648) and a newline after it: a key as `wg` reads one from a file.
fn base64_line(bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len().div_ceil(3) * 4 + 1));
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= chunk.len() { ALPHABET[((n >> shift) & 63) as usize] } else { b'=' });
        }
    }
    out.push(b'\n');
    out
}

fn refused(e: Refused) -> String {
    format!("refused: {e:?}")
}

fn alert(a: &Alert) -> String {
    match a {
        Alert::TwoHistories { centre_id } => format!("centre {centre_id} signed two histories: it is used no more, and the proof is kept (evidence)"),
        Alert::ManifestSignedTwice { version } => format!("governance signed two manifests numbered {version}"),
        Alert::TableSignedTwice { version } => format!("governance signed two policy tables numbered {version}"),
        Alert::RecordSignedTwice { version } => format!("the identity key signed two records numbered {version}"),
        Alert::OtherIdentity { centre_id } => format!("the entry at centre {centre_id} names another identity key"),
        Alert::Announced { centre_id, pending, pending_from } => format!("the entry at centre {centre_id} announces identity key {} from {pending_from}", hex(pending)),
        Alert::Absent { centre_id } => format!("the registry of centre {centre_id} does not hold this site"),
        Alert::Suspended { centre_id } => format!("the entry at centre {centre_id} is suspended"),
        Alert::Unread { centre_id } => format!("nothing in date is held from centre {centre_id}"),
        Alert::WitnessUnread { centre_id, witness_id } => format!("the entry at centre {centre_id} has not been read at witness {witness_id} under the manifest held"),
        Alert::WitnessAnnounced { centre_id, witness_id, pending, pending_from } => format!("witness {witness_id} serves an entry at centre {centre_id} that announces identity key {} from {pending_from}", hex(pending)),
        Alert::WitnessOtherIdentity { centre_id, witness_id } => format!("witness {witness_id} serves an entry at centre {centre_id} that names another identity key"),
    }
}

fn status(s: &Server, now: u64) -> String {
    let site = s.site();
    let mut t = format!("name {}\nsite_id {}\n", site.name(), hex(&site.site_id()));
    t += &format!("record {}\n", site.record_version().map_or("none".into(), |v| v.to_string()));
    t += &format!("manifest {}\n", site.manifest_version().map_or("none".into(), |v| v.to_string()));
    t += &format!("policy table {}\n", site.view().policy_version);
    for (cert_id, from, to) in site.online_keys() {
        t += &format!("online key {} from {from} to {to}\n", hex(&cert_id));
    }
    for l in site.legs() {
        t += &format!("centre {} generation {} epoch {} in effect from {}", l.centre_id, l.g, l.e, l.e_eff);
        if l.asking {
            t += &format!(", {} component request(s) waiting for a reply", l.asked.len());
        }
        if let Some((id, requests)) = l.pending {
            t += &format!(", component {} in hand with {requests} request(s) built", hex(&id));
        }
        if let Some((g, e)) = l.scheduled {
            t += &format!(", generation {g} from epoch {e}");
        }
        t += "\n";
    }
    t += &format!("pairings {}\n", site.pairing_ids().len());
    for r in site.witness_readings() {
        t += &format!("witness {} serves snapshot {} of centre {}, dated {}\n", r.witness_id, r.seq, r.centre_id, r.time);
    }
    for a in site.alerts(now) {
        t += &format!("ALERT {}\n", alert(&a));
    }
    t
}

/// One command of the operator's, on the machine.
fn operate(s: &mut Server, op: &str, i: &In, now: u64) -> Result<Out, String> {
    let mut out = Out::default();
    fn kept<T>(out: &mut Out, step: Result<Step<T>, Refused>) -> Result<T, String> {
        let step = step.map_err(refused)?;
        out.store = step.store;
        Ok(step.out)
    }
    let centre = || num::<u16>(i, "centre");
    let pairing = || unhex::<16>("pairing", text(i, "pairing")?);
    match op {
        "status" => out.text = status(s, now),
        "record" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().take_record(bytes(i, "in")?, now))?),
        "online-key" => {
            let key = KeyFile::from_bytes(bytes(i, "key")?).map_err(|e| format!("--key: {e:?}"))?;
            let id = kept(&mut out, s.site_mut().install_online_key(bytes(i, "cert")?, key.secret(), now))?;
            out.text = format!("{}\n", hex(&id));
        }
        "registration" => out.file = Some(Zeroizing::new(s.site().registration().ok_or("the site holds no record")?)),
        "pin-manifest" => kept(&mut out, s.site_mut().pin_manifest(bytes(i, "in")?))?,
        "manifest" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().take_manifest(bytes(i, "in")?))?),
        "policy" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().take_policy(bytes(i, "in")?))?),
        "snapshot" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().take_snapshot(bytes(i, "in")?, now))?),
        "answer" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().take_answer(centre()?, bytes(i, "in")?, now))?),
        "witness" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().read_witness(num(i, "witness")?, centre()?, bytes(i, "in")?, bytes(i, "answer")?))?),
        "evidence" => {
            let ((s1, sig1), (s2, sig2)) = s.site().evidence(centre()?).ok_or("no proof is held for that centre")?;
            // Each of the four parts with its length before it, as four bytes: a snapshot, the
            // centre's signature of it, the other snapshot, and its signature.
            let mut f = Vec::new();
            for part in [s1, sig1, s2, sig2] {
                f.extend_from_slice(&u32::try_from(part.len()).map_err(|_| "too long")?.to_be_bytes());
                f.extend_from_slice(&part);
            }
            out.file = Some(Zeroizing::new(f));
        }
        "component-request" => {
            let request = kept(&mut out, s.site_mut().component_request(centre()?, now, random()?, random()?))?;
            out.file = Some(Zeroizing::new(request));
        }
        "component-resend" => out.file = Some(Zeroizing::new(s.site().component_asking(centre()?).ok_or("no request is waiting for a reply")?)),
        "component-reply" => {
            // A reply that answered a request and brought a component the site does not take:
            // the request is dropped, which is stored, and the operator is told why.
            match kept(&mut out, s.site_mut().component_reply(centre()?, bytes(i, "request")?, bytes(i, "in")?, num(i, "kex")?, now))? {
                Ok(id) => out.text = format!("component {}\n", hex(&id)),
                Err(e) => out.fail = Some(format!("{}: the request it answered is dropped", refused(e))),
            }
        }
        "component-forget" => kept(&mut out, s.site_mut().component_forget(centre()?))?,
        "component-relay" => {
            // 6.10: "An operator carries five things to the server: the `component_id`, `sk`, that
            // time, and the hop and the key exchange the component came over, which the site states
            // as `observed_hop` and `observed_kex`. How they are carried is the deployment's affair."
            // Here the first two are a file of 48 bytes, `component_id || sk`, as `RelaySiteComponent`
            // returns them (12.6), and the other three are options.
            let f = bytes(i, "in")?;
            let (id, sk) = f.split_at_checked(16).filter(|_| f.len() == 48).ok_or("--in: expected component_id || sk, 48 bytes")?;
            let c = Component {
                component_id: id.try_into().map_err(|_| "--in")?,
                sk: sk.try_into().map_err(|_| "--in")?,
                asked_at: num(i, "asked-at")?,
                hop: num(i, "hop")?,
                kex: if i.contains_key("kex") { num(i, "kex")? } else { 255 },
            };
            kept(&mut out, s.site_mut().component_relayed(centre()?, &c, now))?;
        }
        "activate-begin" => {
            let request = kept(&mut out, s.site_mut().activate_begin(centre()?, now, random()?))?;
            out.file = Some(Zeroizing::new(request));
        }
        "activate-resend" => {
            let mut requests = s.site().activation_requests(centre()?);
            let n: usize = if i.contains_key("n") { num(i, "n")? } else { requests.len() };
            if n == 0 || n > requests.len() {
                return Err(format!("{} request(s) are built for that component", requests.len()));
            }
            out.file = Some(Zeroizing::new(requests.swap_remove(n - 1)));
        }
        "activate-finish" => {
            let a = kept(&mut out, s.site_mut().activate_finish(centre()?, bytes(i, "in")?, now))?;
            out.text = format!("generation {} in effect from epoch {}\n", a.g, a.e_eff);
        }
        "give-up" => out.text = format!("{:?}\n", kept(&mut out, s.site_mut().give_up(centre()?, now))?),
        "pairings" => {
            for p in s.pairings() {
                let (level, protected) = s.assurance(&p.pairing_id, now).unwrap_or((0, false));
                let standing = if p.active { "active" } else { "pending" };
                out.text += &format!("{} generation {} {standing} profile {} level {level}{}\n", hex(&p.pairing_id), p.generation, p.policy.profile, if protected { "" } else { " UNPROTECTED" });
            }
        }
        // `wg` reads a pre-shared key as one line of base64, and `mc wg-psk` writes the same.
        "wg-psk" => out.file = Some(base64_line(&s.wg_psk(&pairing()?, now).map_err(refused)?[..])),
        "tls-psk" => {
            let psk = s.tls_psk(&pairing()?, now).map_err(refused)?;
            out.text = format!("identity {}\ncontext {}\n", hex(&psk.identity), hex(&psk.context));
            out.file = Some(Zeroizing::new(psk.epsk.to_vec()));
        }
        "delete" => kept(&mut out, s.delete_pairing(&pairing()?))?,
        "delete-unused" => {
            for id in kept(&mut out, s.delete_unused(now))? {
                out.text += &format!("{}\n", hex(&id));
            }
        }
        "delete-all" => out.text = format!("{}\n", kept(&mut out, s.delete_all())?),
        "pending-limit" => {
            let step = s.site_mut().set_pending_limit(num(i, "limit")?);
            out.store = step.store;
        }
        _ => return Err(USAGE.into()),
    }
    Ok(out)
}

// ------------------------------------------------------------------ the socket beside the state

fn beside(state: &Path, suffix: &str) -> PathBuf {
    let mut p = state.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

fn put(w: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    let n = u32::try_from(bytes.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    w.write_all(&n.to_be_bytes())?;
    w.write_all(bytes)
}

fn take(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n > MAX_VALUE {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut out = vec![0u8; n];
    r.read_exact(&mut out)?;
    Ok(out)
}

/// A command for the running server: the command's name, then each option and its value.
fn ask(stream: &mut UnixStream, op: &str, i: &In) -> std::io::Result<Result<Out, String>> {
    put(stream, op.as_bytes())?;
    put(stream, &u32::try_from(i.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?.to_be_bytes())?;
    for (name, value) in i {
        put(stream, name.as_bytes())?;
        put(stream, value)?;
    }
    stream.flush()?;
    let mut ok = [0u8; 2];
    stream.read_exact(&mut ok)?;
    let text = String::from_utf8_lossy(&take(stream)?).into_owned();
    let file = Zeroizing::new(take(stream)?);
    Ok(match ok {
        [0, has_file] => Ok(Out { store: None, text, file: (has_file == 1).then_some(file), fail: None }),
        _ => Err(text),
    })
}

fn answer(stream: &mut UnixStream, app: &Mutex<App>) -> std::io::Result<()> {
    let op = String::from_utf8_lossy(&take(stream)?).into_owned();
    let count = take(stream)?;
    let count = u32::from_be_bytes(count.as_slice().try_into().map_err(|_| std::io::ErrorKind::InvalidData)?);
    let mut i = In::new();
    for _ in 0..count.min(64) {
        let name = String::from_utf8_lossy(&take(stream)?).into_owned();
        i.insert(name, take(stream)?);
    }
    let result = {
        let mut app = locked(app);
        if app.down && !app.recover() {
            Err(NOT_STORED.to_string())
        } else {
            // Stored before the operator is answered. What could not be stored was not done,
            // and nothing it made is handed out.
            match operate(&mut app.server, &op, &i, now()) {
                Ok(out) if !app.persist(out.store.as_deref()) => Err(NOT_STORED.to_string()),
                Ok(Out { fail: Some(e), .. }) => Err(e),
                result => result,
            }
        }
    };
    match result {
        Ok(out) => {
            stream.write_all(&[0, u8::from(out.file.is_some())])?;
            put(stream, out.text.as_bytes())?;
            put(stream, out.file.as_deref().map_or(&[][..], |f| f.as_slice()))
        }
        Err(e) => {
            stream.write_all(&[1, 0])?;
            put(stream, e.as_bytes())?;
            put(stream, &[])
        }
    }
}

// ------------------------------------------------------------------ the server

struct App {
    server: Server,
    state: PathBuf,
    echo: bool,
    told: Vec<Alert>,
    /// A store failed, and the state on the disk could not be read back either. The machine
    /// is ahead of the disk, so nothing is asked of it: every request gets 503.
    down: bool,
}

/// A thread that stopped while it held the machine may have left it between two states. The
/// state on the disk is whole: the process ends, and the next one starts from the disk.
fn locked(app: &Mutex<App>) -> MutexGuard<'_, App> {
    app.lock().unwrap_or_else(|_| {
        eprintln!("the server stops: a thread failed while it held the state");
        std::process::exit(1)
    })
}

impl App {
    /// 5.10: "what must be durable is written before the answer leaves". False if the write
    /// failed: the answer that was made does not leave, and neither does anything it made.
    /// Section 3.2 of the profile: "A server that has decided on a request and cannot store
    /// what it decided answers 503 with an empty body".
    fn persist(&mut self, store: Option<&[u8]>) -> bool {
        let Some(bytes) = store else {
            return true;
        };
        match replace(&self.state, bytes) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("the state was not stored: {e}");
                self.recover();
                false
            }
        }
    }

    /// The machine goes back to what the disk holds, as a restart would have it: what was
    /// decided and not stored was not decided, and the sessions are gone. While the disk
    /// cannot be read either, the server is down. True if the machine is the disk's again.
    fn recover(&mut self) -> bool {
        let back = std::fs::read(&self.state).map_err(|e| e.to_string()).and_then(|held| self.server.not_stored(&held).map_err(|e| format!("{e:?}")));
        match back {
            Ok(_) => {
                if self.down {
                    eprintln!("the state is read again: the server goes on from it");
                }
                self.down = false;
            }
            Err(e) => {
                if !self.down {
                    eprintln!("the state cannot be read back ({e}): every request gets 503 until it can");
                }
                self.down = true;
            }
        }
        !self.down
    }

    /// One line for each event. No line holds a key or what a device sent.
    fn log(&mut self, events: &[Event]) {
        for e in events {
            match e {
                Event::Paired { pairing_id } => eprintln!("paired {}", hex(pairing_id)),
                Event::Active { pairing_id } => eprintln!("active {}", hex(pairing_id)),
                Event::SessionOpened { sess_id, pairing_id } => eprintln!("session {} of {}", hex(sess_id), hex(pairing_id)),
                Event::Data { sess_id, data, protected, .. } => {
                    eprintln!("data {} {} bytes{}", hex(sess_id), data.len(), if *protected { "" } else { " UNPROTECTED" });
                    if self.echo {
                        let _ = self.server.send(sess_id, data);
                    }
                }
                Event::Advanced { pairing_id, generation } => eprintln!("advanced {} to generation {generation}", hex(pairing_id)),
                Event::Refreshed { pairing_id, generation } => eprintln!("refreshed {} to generation {generation}", hex(pairing_id)),
                Event::Closed { sess_id, .. } => eprintln!("closed {}", hex(sess_id)),
                Event::Refused(r) => eprintln!("refused {r:?}"),
            }
        }
    }

    fn tick(&mut self) {
        let now = now();
        if self.down && !self.recover() {
            return;
        }
        match self.server.tick(now) {
            Ok(step) => {
                self.persist(step.store.as_deref());
            }
            Err(e) => eprintln!("tick: {e:?}"),
        }
        let alerts = self.server.site().alerts(now);
        for a in &alerts {
            if !self.told.contains(a) {
                eprintln!("ALERT {}", alert(a));
            }
        }
        self.told = alerts;
    }
}

fn respond(req: tiny_http::Request, status: u16, minicrypt: bool, body: Vec<u8>) {
    // A body goes out whole, with its length: a record or a response is never sent in chunks.
    let mut resp = tiny_http::Response::from_data(body).with_status_code(status).with_chunked_threshold(usize::MAX);
    if minicrypt {
        if let Ok(h) = tiny_http::Header::from_bytes(&b"Content-Type"[..], MEDIA_TYPE.as_bytes()) {
            resp.add_header(h);
        }
    }
    // 3.2 of the profile: "A server sends `Cache-Control: no-store`."
    if let Ok(h) = tiny_http::Header::from_bytes(&b"Cache-Control"[..], &b"no-store"[..]) {
        resp.add_header(h);
    }
    let _ = req.respond(resp);
}

fn handle(app: &Mutex<App>, mut req: tiny_http::Request) {
    let method = req.method().to_string();
    let path = req.url().split('?').next().unwrap_or("").to_string();
    let header = |name: &'static str| req.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str().to_string());
    let (content_type, coding) = (header("Content-Type"), header("Content-Encoding"));
    // 3.2 of the profile: 413 before the body is looked at.
    if req.body_length().is_some_and(|n| n > MAX_BODY) {
        return respond(req, 413, false, Vec::new());
    }
    let mut body = Vec::new();
    if method == "POST" && req.as_reader().take(MAX_BODY as u64 + 1).read_to_end(&mut body).is_err() {
        return;
    }
    let Ok(random) = random::<128>() else {
        return respond(req, 503, false, Vec::new());
    };
    let (status, minicrypt, body) = {
        let mut app = locked(app);
        let h = if app.down && !app.recover() {
            Http::not_stored()
        } else {
            let h = app.server.http(&method, &path, content_type.as_deref(), coding.as_deref(), &body, now(), &random);
            // Stored, and only then answered. What is not stored is answered 503, with nothing
            // of the answer that was made and none of its events.
            if app.persist(h.store.as_deref()) {
                app.log(&h.events);
                h
            } else {
                Http::not_stored()
            }
        };
        (h.status, h.minicrypt, h.body)
    };
    respond(req, status, minicrypt, body);
}

/// One writer for the state: a lock on a file beside it, held while the process lives.
fn lock(state: &Path) -> Result<File, String> {
    let path = beside(state, ".lock");
    let f = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.try_lock().map_err(|_| "another process holds the state".to_string())?;
    Ok(f)
}

fn load(state: &Path) -> Result<Server, String> {
    let stored = std::fs::read(state).map_err(|e| format!("{}: {e}", state.display()))?;
    Server::open(&stored).map_err(|e| format!("{}: {e:?}", state.display()))
}

fn serve(state: &Path, a: &Args) -> Result<(), String> {
    let listen = a.get("listen")?;
    let _lock = lock(state)?;
    let app = Arc::new(Mutex::new(App { server: load(state)?, state: state.to_path_buf(), echo: a.has("echo"), told: Vec::new(), down: false }));
    locked(&app).tick();
    let http = Arc::new(tiny_http::Server::http(listen).map_err(|e| format!("{listen}: {e}"))?);

    // The operator's socket. The lock is held, so a socket file found here is a dead one.
    let sock = beside(state, ".sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).map_err(|e| format!("{}: {e}", sock.display()))?;
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).map_err(|e| format!("{}: {e}", sock.display()))?;
    let for_operator = app.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let _ = answer(&mut stream, &for_operator);
        }
    });

    // What the clock alone changes: chain keys, stores that expire, sessions, alerts.
    let for_clock = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(30));
        locked(&for_clock).tick();
    });

    eprintln!("serving {} on {listen}", locked(&app).server.site().name());
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let (http, app) = (http.clone(), app.clone());
            std::thread::spawn(move || {
                while let Ok(req) = http.recv() {
                    handle(&app, req);
                }
            })
        })
        .collect();
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

fn run(words: &[String]) -> Result<(), String> {
    let (Some(command), Some(state)) = (words.first(), words.get(1)) else {
        return Err(USAGE.into());
    };
    let a = Args::parse(words.get(2..).unwrap_or(&[]), &["echo"])?;
    let state = Path::new(state);
    match command.as_str() {
        "init" => {
            let key = KeyFile::from_bytes(&read(a.get("identity")?)?).map_err(|e| format!("--identity: {e:?}"))?;
            // 10.8: "A site's identity key stays offline."
            if key.has_secret() {
                return Err("--identity: this file holds the secret half of the key. The server never holds it: give the file that `minicrypt-site-key public` writes.".into());
            }
            let site = Site::new(a.get("name")?, &key.identity().map_err(refused)?).map_err(refused)?;
            write(&state.to_string_lossy(), &site.to_bytes(), true)
        }
        "serve" => serve(state, &a),
        op => {
            let out_path = a.opt("out")?;
            if WRITES.contains(&op) && out_path.is_none() {
                return Err("--out is needed".into());
            }
            let mut i = In::new();
            for name in a.0.keys().filter(|n| n.as_str() != "out") {
                let value = a.get(name)?;
                i.insert(name.clone(), if FILES.contains(&name.as_str()) { read(value)? } else { value.as_bytes().to_vec() });
            }
            // The server, if it runs, is the one writer. Otherwise this process is.
            let out = match UnixStream::connect(beside(state, ".sock")) {
                Ok(mut stream) => ask(&mut stream, op, &i).map_err(|e| format!("the server did not answer: {e}"))??,
                Err(_) => {
                    let _lock = lock(state)?;
                    let mut server = load(state)?;
                    let out = operate(&mut server, op, &i, now())?;
                    if let Some(bytes) = &out.store {
                        replace(state, bytes).map_err(|e| format!("{NOT_STORED} ({e})"))?;
                    }
                    if let Some(e) = out.fail {
                        return Err(e);
                    }
                    out
                }
            };
            if let (Some(path), Some(file)) = (out_path, &out.file) {
                write(path, file, false)?;
            }
            print!("{}", out.text);
            Ok(())
        }
    }
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&words) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
