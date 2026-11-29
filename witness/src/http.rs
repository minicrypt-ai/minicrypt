//! The witness over HTTP, as "Minicrypt over HTTP", Draft 0.2, has it: one URL that takes a
//! message in a `POST`, and paths below it that serve what the witness publishes to a `GET`
//! (sections 3 and 7 of the profile). And the file the state lives in.
//!
//! One thread takes one request at a time: the state has one writer (5.10). The state is
//! stored before the answer is written.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tiny_http::{Header, Method, Request, Response, Server};

use crate::scheme::Scheme;
use crate::{Refused, Witness};

/// Section 3 of the profile.
pub const PATH: &str = "/.well-known/minicrypt";
pub const MEDIA_TYPE: &str = "application/vnd.minicrypt";

/// Where the state is kept: one file, replaced whole.
///
/// A write is to a file beside it, which is synced and then renamed over it, and the directory
/// is synced after. So the file holds the state before a write or after it, and never part of
/// one. A second file, locked for as long as the store is open, keeps a second process out.
pub struct Store {
    path: PathBuf,
    _lock: File,
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

fn private() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    o
}

impl Store {
    /// Opens the store, and takes its lock. Fails if another process holds it.
    pub fn open(path: &Path) -> io::Result<Store> {
        let lock = private().truncate(false).open(beside(path, ".lock"))?;
        lock.try_lock().map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "another process holds this state"))?;
        Ok(Store { path: path.to_owned(), _lock: lock })
    }

    /// The stored state, or `None` where nothing has been stored.
    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Replaces the stored state. When this returns, the new state is on the disk.
    pub fn write(&self, state: &[u8]) -> io::Result<()> {
        let tmp = beside(&self.path, ".tmp");
        let mut f = private().truncate(true).open(&tmp)?;
        f.write_all(state)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        File::open(dir)?.sync_all()
    }
}

/// What the operator of the server has chosen.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// The largest request body taken. Section 7.2 of the profile: a witness "sets one large
    /// enough for the registries it reads".
    pub max_body: usize,
}

impl Default for Config {
    fn default() -> Self {
        Config { max_body: 256 << 20 }
    }
}

/// What happened to one request, for a log on this machine. It holds no key and no body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A message was taken and answered.
    Taken { message_type: Option<u8>, stored: bool },
    /// A message was refused, and why. The peer is told only that it was.
    Refused(Refused),
    /// The state could not be stored. Nothing was answered, and the state is as it was.
    StoreFailed(String),
    /// A `GET`, and whether there was something to serve.
    Served { found: bool },
    /// A request that was not handled as Minicrypt, and its status.
    Status(u16),
}

fn header(name: &str, value: &str) -> Option<Header> {
    Header::from_bytes(name.as_bytes(), value.as_bytes()).ok()
}

fn find<'a>(request: &'a Request, name: &'static str) -> Option<&'a str> {
    request.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str())
}

/// A status with an empty body.
fn status(request: Request, code: u16) -> Event {
    let _ = request.respond(Response::empty(code));
    Event::Status(code)
}

/// A body of the profile's media type, with status 200.
fn minicrypt(request: Request, body: Vec<u8>, store: bool) {
    // The body goes whole, with its length: a structure is not sent in chunks.
    let mut response = Response::from_data(body).with_status_code(200).with_chunked_threshold(usize::MAX);
    if let Some(h) = header("Content-Type", MEDIA_TYPE) {
        response.add_header(h);
    }
    // Section 3.2 of the profile: "A server sends `Cache-Control: no-store`." Section 7.1: a
    // server MAY let the answer to a `GET` be cached.
    if store {
        if let Some(h) = header("Cache-Control", "no-store") {
            response.add_header(h);
        }
    }
    let _ = request.respond(response);
}

/// Answers one request. `now` is the witness's clock and `random` 32 fresh random bytes.
///
/// Section 3.2 of the profile: "A server MUST NOT add a header or choose a status that depends
/// on which check failed." Every message handled as Minicrypt is answered with status 200,
/// and every refusal with the same six bytes.
pub fn answer<S: Scheme>(mut request: Request, witness: &mut Witness<S>, store: &Store, sk: &[u8], config: &Config, now: u64, random: Option<&[u8; 32]>) -> Event {
    let url = request.url().to_owned();
    let method = request.method().clone();
    match method {
        Method::Get => {
            // Section 7.1 of the profile: "status 200 with the structure as the body, or
            // status 404 with an empty body".
            match url.strip_prefix(PATH).and_then(|path| witness.get(path)) {
                Some(body) => {
                    minicrypt(request, body, false);
                    Event::Served { found: true }
                }
                None => {
                    let _ = request.respond(Response::empty(404));
                    Event::Served { found: false }
                }
            }
        }
        Method::Post => {
            if url != PATH {
                return status(request, 404);
            }
            // Section 3.1 of the profile: "A server MUST answer 415 to a request whose
            // `Content-Encoding` names one. `identity` is not a coding."
            if find(&request, "Content-Encoding").is_some_and(|v| !v.trim().eq_ignore_ascii_case("identity")) {
                return status(request, 415);
            }
            // Section 3.1 of the profile: "The media type is `application/vnd.minicrypt`. A
            // parameter after it is ignored."
            if !find(&request, "Content-Type").is_some_and(|v| v.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case(MEDIA_TYPE))) {
                return status(request, 415);
            }
            // Section 3.2 of the profile: 413 "to a body larger than" the server takes.
            if request.body_length().is_some_and(|n| n > config.max_body) {
                return status(request, 413);
            }
            let mut body = Vec::new();
            let limit = u64::try_from(config.max_body).unwrap_or(u64::MAX).saturating_add(1);
            if request.as_reader().take(limit).read_to_end(&mut body).is_err() {
                return status(request, 400);
            }
            if body.len() > config.max_body {
                return status(request, 413);
            }
            let before = witness.clone();
            let handled = witness.handle(&body, now, sk, random);
            // 5.10 and 10.11: the decision is stored before the signature leaves.
            //
            // Section 3.2 of the profile: "A server that has decided on a request and cannot
            // store what it decided answers 503 with an empty body, whatever the message was."
            //
            // UNSAID: the status where the body cannot be read off the connection. It is 400.
            if let Some(state) = &handled.state {
                if let Err(e) = store.write(state) {
                    // Nothing has left the witness, so it is as if the request never came.
                    *witness = before;
                    let _ = request.respond(Response::empty(503));
                    return Event::StoreFailed(e.to_string());
                }
            }
            let event = match handled.refused {
                Some(why) => Event::Refused(why),
                None => Event::Taken { message_type: body.get(5).copied(), stored: handled.state.is_some() },
            };
            minicrypt(request, handled.body, true);
            event
        }
        // Section 3.2 of the profile: 405 "to another method".
        _ => status(request, 405),
    }
}

/// Serves until `stop` is set. `clock` gives the time in seconds, `random` 32 fresh random
/// bytes, and `log` is told of each request.
#[allow(clippy::too_many_arguments)]
pub fn serve<S: Scheme>(
    server: &Server,
    witness: &mut Witness<S>,
    store: &Store,
    sk: &[u8],
    config: &Config,
    clock: &dyn Fn() -> u64,
    random: &dyn Fn() -> Option<[u8; 32]>,
    stop: &AtomicBool,
    log: &mut dyn FnMut(&Event),
) {
    while !stop.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(50)) {
            Ok(Some(request)) => {
                // 5.5: a signer uses the hedged variant. Without randomness no message is
                // taken, since any of them may sign. A `GET` signs nothing and needs none.
                let fresh = if request.method() == &Method::Get { None } else { random() };
                if fresh.is_none() && request.method() == &Method::Post {
                    log(&status(request, 503));
                    continue;
                }
                log(&answer(request, witness, store, sk, config, clock(), fresh.as_ref()));
            }
            Ok(None) => {}
            Err(_) => break,
        }
    }
}
