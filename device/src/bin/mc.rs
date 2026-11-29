//! `mc`: a command-line client. It drives the engine (`facade`) over HTTP as the profile
//! "Minicrypt over HTTP", Draft 0.2, has it, and keeps the engine's state in one file.
//!
//! A link that names a centre (section 7.3 of the profile) is opened by asking that centre for
//! a network component over TLS. The connection is made by a connector of this crate's own
//! (`minicrypt_device::tls`), which offers the hybrid group `X25519MLKEM768` before the
//! classical ones, asks the TLS library for the group of the handshake that was made (4.1),
//! and sends nothing on a connection whose key exchange it cannot learn. What is recorded is
//! what the connection negotiated, whatever was offered.
//!
//! Before that, the three guards of 7.3. The engine refuses a link whose centre is not an
//! active centre of the manifest held (`mc operators`), and keeps the origin it has for a
//! centre the device has an account at. This client then prints the origin and the centre's
//! number, and asks. It goes on only when the answer on its input is `y` or `yes`.
//!
//! `--development` is the setting of section 4.1 of the profile, off by default: a link may
//! then name a centre at `http` on the loopback address, the component is asked for over that
//! plain connection, and the device reports key exchange 15. A client run with it "does not
//! conform to this profile".
//!
//! An enrolment that replaces an account in doubt leaves a revoke request for the old account
//! (6.6). The client sends it when the enrolment ends, and `mc resume` sends it again.
//!
//! **Layer 5.** `mc sync` and `mc pin` fetch what the centres and a site publish, with a `GET`
//! as section 7.1 of the profile has it, and hand every byte to the engine's reader, which
//! verifies it (section 10 of the specification). Nothing is believed because of where it
//! came from. `--sizes` prints the size of each fetch.
//!
//! The file holds every secret of the device. It is written with mode 0600 and replaced
//! atomically: a new file is written beside it, synced, and renamed over it. The state is
//! stored before each request is sent (5.10).
//!
//! One process at a time may use a state file. Nothing here locks it.

#![deny(unsafe_code)]

use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use minicrypt_device::core::layer5 as l5;
use minicrypt_device::core::prim::h;
use minicrypt_device::core::structs::Wire;
use minicrypt_device::core::wire::{from_hex, to_hex};
use minicrypt_device::facade::{AgreedLink, Endpoint, Engine, EnrolOptions, Incoming, Outcome, Outgoing, PairTerms, PinnedTerms, Reason, RefreshTerms, Step, MEDIA_TYPE, RANDOM_LEN};
use minicrypt_device::layer5::{Alarm, Check};
use minicrypt_device::policy::{Operators, PolicyTable};
use minicrypt_device::tls::{self, Watching};
use minicrypt_device::{Observed, OnlineKey, Refused};
use zeroize::Zeroizing;

const USAGE: &str = "\
mc [--state FILE] [--tries N] [--timeout SECONDS] [--ca FILE] [--development] [--verbose]
   <command>

  enrol <code> --centre-url URL [--centre-id N] [--observed C.S.K] [--checked]
        Associate with a centre from a code: a QrPayload as text (12.4), and nothing
        around it. A code does not say where its centre is, so --centre-url does. A
        code is never a network component (6.2). --checked says the introducer has
        been checked (6.3).
  enrol <link>
        Open a link that names a centre, minicrypt:centre?v=1&u=..&c=.. (the HTTP
        profile, 7.3): ask that centre for a network component over TLS, and associate
        with it. The centre must be an active centre of the manifest held (`operators`).
        The origin and the centre's number are printed first, and the enrolment goes on
        only when the answer read from the input is `y` or `yes`. Where the device has
        an account at that centre, it keeps the origin it has. Where the enrolment
        replaces an account in doubt (6.6), the old account is then closed with a
        revoke request.
  sync [--manifest HASH | --manifest-file FILE] [--from URL]... [--sizes]
        Read layer 5 (section 10): the chain of manifests from the pinned one, the
        policy table, and each centre's latest snapshot with the witness signatures it
        holds. Every signature is checked. The first time, the manifest this device
        begins with is named: --manifest is its hash, 128 hex digits, and
        --manifest-file a file that holds that hash, or the manifest itself. Each
        --from is a centre's URL. Without one, every centre the device is with is
        asked. --sizes prints the bytes of each fetch, and their total.
  pin <site-url> [--manifest HASH | --manifest-file FILE] [--profile f|t]
        [--centres N,N] [--no-site] [--sizes]
        Pin a site's identity key (7.2, 10.8), from the centres the device will use:
        --centres, or every centre it is with. What `sync` stored is used where it
        still holds at the moment of the pin: each of those centres is active in the
        manifest held and not stopped, and its snapshot was taken under that manifest,
        is witnessed, and is no more than 24 hours old by this device's clock. If not,
        layer 5 is read again first, as `sync` reads it. Then each centre's answer for
        the site, with its proof under the snapshot held, the site's record and its
        certificates. Over https the site itself is asked too, unless --no-site. The
        profile is fixed before any answer is read: --profile, or F where the centres
        have two operators or more, and T otherwise. Under F every snapshot must be
        witnessed. A site pinned under T may be pinned again under F.
  pair <site-url> [--symmetric] [--profile f|t] [--centres N,N]
        Pair with a pinned site. The identity key, the site's policy and its online
        keys are those that `pin` verified. Under profile F the pin must be one made
        under F.
  pair <site-url> --identity HEX [--key CERT_ID:SIG_ALG:PUBLIC_KEY]... [--symmetric]
        [--profile f|t] [--centres N,N] [--min-centres N] [--tolerance-f N]
        [--tolerance-t N] [--min-assurance N] [--max-age-days N] [--record-version N]
        Pair with a site that whoever runs this client has read layer 5 for.
        --identity is the hash of its identity key, and each --key an online key whose
        certificate has been verified, all in hex. The rest is the site's published
        policy and the version of its record (10.8).
  operators [C:O[:STATUS]]...
        Who runs each centre, from the manifest held (10.3). STATUS is the centre's
        status there, 1 where it is left out: 1 is active, and any other is not.
        Refused once `sync` has read a manifest: the manifest then says.
  policy-table <version> <trusted-kex> [C:START:END]...
        The policy table held (9.5): its version, the trusted key exchanges as a
        number, and each breach. END is `open` for a breach that has not ended.
        Refused once `sync` has read a manifest.
  sign-in <site> [--send TEXT]... [--advance]
        Open a session with a paired site, named by URL, service name or site_id.
  refresh <site> [--profile f|t] [--centres N,N]
        Refresh a pairing (8.4): a new ticket from each centre, mixed into the pair
        key in a session with the site. --profile is the pairing's own where it is
        left out, and `f` moves a pairing made under T to F. If the site does not
        commit, the refresh is given up with an advance, and the exit status is 1.
  wg-psk <site> --out FILE
        Write the pre-shared key of a WireGuard peer for this pairing (8.6):
        Derive(PK_i, \"MC1 wg psk\", 32) of the generation the device is at, in base64
        as `wg` takes it. FILE is replaced, with mode 0600. The key is never printed.
        It changes with every advance and every refresh.
  status                    What the state file holds. No secret is printed.
  resume                    Continue an enrolment or a pairing that was interrupted, and
                            send again a revoke request that got no answer.
  cancel                    Give up the flow in progress.
  remove-site <site>        Forget a pairing (8.8).
  checked <centre-id> <enrol-id>   Mark a component's introducer as checked (6.3).

The state file is --state, or $MC_STATE, or ./mc.state. --ca names a file of PEM
certificates to trust beside the built-in roots. --development is the setting of
section 4.1 of the HTTP profile, for a centre on this machine: a link may name
http://127.0.0.1 or http://[::1], the component is asked for with no TLS, and the
device reports key exchange 15, which earns no credit. It is off unless given.
";

/// A failure, with the exit status it gives: 1 for a flow that failed, 2 for misuse.
struct Fail(i32, String);

impl From<Reason> for Fail {
    fn from(r: Reason) -> Self {
        let text = match &r {
            Reason::Busy => "a flow is in progress: `mc resume` continues it, `mc cancel` gives it up".to_string(),
            Reason::NothingToDo => "no flow is in progress".to_string(),
            Reason::Input(what) => format!("not usable: {what}"),
            Reason::Stored(what) => format!("the state file does not read back: {what}"),
            Reason::NoCentre => "no association with a centre: `mc enrol` first".to_string(),
            Reason::NoTickets(statuses) => format!("no centre gave a ticket: {statuses:?} (centre, status of 12.6)"),
            Reason::Status { centre_id, status } => format!("centre {centre_id} answered status {status} (12.6)"),
            Reason::NoPairing => "no pairing with that site: `mc pair` first".to_string(),
            Reason::NoSession => "no session is open".to_string(),
            Reason::SessionLost => "the reply was lost and the session is abandoned: sign in again".to_string(),
            Reason::AdvanceTried => "the site did not advance in this session, and one try a session is all (8.3)".to_string(),
            Reason::GaveUp => "no usable answer. The flow is stored: `mc resume` continues it, `mc cancel` gives it up".to_string(),
            Reason::RefreshNotMade => "the site did not commit the refresh. The pairing goes on with the key an advance gives (8.4)".to_string(),
            Reason::NoManifest => "no manifest is held: `mc sync --manifest HASH` first".to_string(),
            Reason::Refused(Refused::Layer5(check)) => {
                let more = match check {
                    Check::SnapshotOld => ": a centre's snapshot is more than 24 hours old by this device's clock (10.3)",
                    Check::NoSnapshot => ": no snapshot of a centre is held under the manifest held (10.3)",
                    Check::CentreStopped => ": this device has stopped using a centre that signed two histories (10.3)",
                    Check::CentreNotActive => ": a centre is not active in the manifest held (10.3)",
                    Check::PinWitnessed => ": profile F rests on snapshots a quorum of witnesses signed (7.2)",
                    Check::Pinned => ": the site is pinned already (10.8)",
                    Check::ManifestBegin => ": a reader begins from manifest 1, which names none before it, or from a later one that names the one before it (10.3)",
                    _ => "",
                };
                format!("refused by a check of layer 5 (section 10): {check:?}{more}")
            }
            Reason::Refused(Refused::CentreNotInUse) => "refused: a centre is not active in the manifest held, or this device has stopped using it (7.5). `mc sync` reads the manifest".to_string(),
            Reason::Refused(why) => format!("refused: {why:?}"),
        };
        Fail(if matches!(r, Reason::Input(_)) { 2 } else { 1 }, text)
    }
}

fn usage(text: impl Into<String>) -> Fail {
    Fail(2, text.into())
}

/// For tests only, behind the feature `inspect`: seconds added to the clock (`--inspect-clock`).
#[cfg(feature = "inspect")]
static CLOCK_AHEAD: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    #[cfg(feature = "inspect")]
    let now = now.saturating_add(CLOCK_AHEAD.load(std::sync::atomic::Ordering::Relaxed));
    now
}

/// `RANDOM_LEN` bytes from the system's generator, fresh for each call of the engine.
fn random() -> Result<Zeroizing<[u8; RANDOM_LEN]>, Fail> {
    let mut b = Zeroizing::new([0u8; RANDOM_LEN]);
    getrandom::getrandom(&mut b[..]).map_err(|e| Fail(1, format!("the system gave no random bytes: {e}")))?;
    Ok(b)
}

struct Client {
    state: PathBuf,
    tries: u32,
    timeout: Duration,
    verbose: bool,
    /// Each `GET` that was answered, and how many bytes came.
    fetched: std::cell::RefCell<Vec<(String, usize)>>,
    agent: ureq::Agent,
    tls: Arc<rustls::ClientConfig>,
    /// The development setting of section 4.1 of the profile.
    development: bool,
}

/// The TLS configuration of every connection `mc` makes (`minicrypt_device::tls`): the
/// hybrid group offered first, the built-in roots, and those of `--ca`.
fn tls_config(ca: Option<&Path>) -> Result<Arc<rustls::ClientConfig>, Fail> {
    let roots = tls::roots(ca).map_err(|e| match ca {
        Some(path) => usage(format!("--ca {}: {e}", path.display())),
        None => Fail(1, format!("TLS: {e}")),
    })?;
    tls::config(roots).map_err(|e| Fail(1, format!("TLS: {e}")))
}

impl Client {
    fn load(&self) -> Result<Engine, Fail> {
        let mut engine = match std::fs::read(&self.state) {
            Ok(bytes) => Engine::open(Some(&Zeroizing::new(bytes)))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Engine::open(None)?,
            Err(e) => return Err(Fail(1, format!("{}: {e}", self.state.display()))),
        };
        // 7.7: every repeat is bounded, and `--tries` is the bound.
        engine.set_repeat_limit(self.tries);
        Ok(engine)
    }

    /// Replaces the state file atomically: the new bytes are synced to a file beside it,
    /// which is then renamed over it, and the directory is synced.
    fn save(&self, engine: &Engine) -> Result<(), Fail> {
        let bytes = Zeroizing::new(engine.state());
        let err = |e: std::io::Error| Fail(1, format!("{}: {e}", self.state.display()));
        let dir = match self.state.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        let name = self.state.file_name().ok_or_else(|| usage("--state names no file"))?;
        let mut tmp_name = name.to_os_string();
        tmp_name.push(format!(".new-{}", std::process::id()));
        let tmp = dir.join(tmp_name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let written = (|| {
            let mut f = options.open(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.state)?;
            // The rename is durable once the directory is. Not every system lets one be opened.
            if let Ok(d) = std::fs::File::open(dir) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written.map_err(err)
    }

    /// One POST (the HTTP profile, section 3). Anything but status 200 with the media type
    /// of the profile is silence: 429, 503, 413, 405 and 415 among them (3.2), and a redirect,
    /// which is not followed (3.1). The body goes out as it is, with no content coding.
    fn post(&self, out: &Outgoing) -> Incoming {
        self.post_with(&self.agent, out)
    }

    fn post_with(&self, agent: &ureq::Agent, out: &Outgoing) -> Incoming {
        if self.verbose {
            eprintln!("-> {} type 0x{:02x}, {} bytes{}", out.url, out.body.get(5).copied().unwrap_or(0), out.body.len(), if out.resend { ", again" } else { "" });
        }
        let reply = (|| {
            let resp = agent.post(&out.url).set("Content-Type", MEDIA_TYPE).send_bytes(&out.body).ok()?;
            if resp.status() != 200 || !resp.content_type().eq_ignore_ascii_case(MEDIA_TYPE) {
                return None;
            }
            // The HTTP profile, 3.1: "A client treats a response that names one as silence."
            // `identity` is not a coding.
            if resp.header("Content-Encoding").is_some_and(|c| !c.eq_ignore_ascii_case("identity")) {
                return None;
            }
            // The HTTP profile, 3.3: a response body is at most 1 MiB + 52 bytes.
            const LIMIT: u64 = (1 << 20) + 52;
            let mut body = Vec::new();
            resp.into_reader().take(LIMIT + 1).read_to_end(&mut body).ok()?;
            (body.len() as u64 <= LIMIT).then_some(body)
        })();
        if self.verbose {
            match &reply {
                Some(b) => eprintln!("<- {} bytes", b.len()),
                None => eprintln!("<- nothing usable"),
            }
        }
        reply.map(Incoming::Reply).unwrap_or(Incoming::Nothing)
    }

    /// One `GET` of what layer 5 publishes (the HTTP profile, 7.1). "The answer is status 200
    /// with the structure as the body, or status 404 with an empty body", and "a reader treats
    /// anything but a body that decodes as silence". No redirect is followed, and no header is
    /// particular to the device.
    ///
    /// "The limits of section 3.3 of this profile do not apply to these answers." The bound
    /// here is this client's own, against a server that never ends its answer.
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        const LIMIT: u64 = 64 << 20;
        let body = (|| {
            let resp = self.agent.get(url).set("Accept", MEDIA_TYPE).call().ok()?;
            if resp.status() != 200 || resp.header("Content-Encoding").is_some_and(|c| !c.eq_ignore_ascii_case("identity")) {
                return None;
            }
            let mut body = Vec::new();
            resp.into_reader().take(LIMIT + 1).read_to_end(&mut body).ok()?;
            (body.len() as u64 <= LIMIT).then_some(body)
        })();
        if self.verbose {
            match &body {
                Some(b) => eprintln!("GET {url}: {} bytes", b.len()),
                None => eprintln!("GET {url}: nothing usable"),
            }
        }
        if let Some(b) = &body {
            self.fetched.borrow_mut().push((url.to_string(), b.len()));
        }
        body
    }

    /// `--sizes`: what each fetch brought, and the total.
    fn print_sizes(&self) {
        let fetched = self.fetched.borrow();
        for (url, bytes) in fetched.iter() {
            println!("fetched {bytes} bytes {url}");
        }
        println!("fetched total {} bytes in {} answers", fetched.iter().map(|(_, b)| b).sum::<usize>(), fetched.len());
    }

    /// Opens a link that names a centre (the HTTP profile, 7.3): asks that centre for a
    /// network component over a TLS connection of this client's own (6.2), and starts the
    /// enrolment with it. Returns the `ActivateRequest`.
    ///
    /// Section 7 of the profile: a `ComponentRequest` that gets no `ComponentReply` is asked
    /// again, and "each reply is a new component". `--tries` bounds it.
    fn open_link(&self, engine: &mut Engine, link: &AgreedLink) -> Result<Outgoing, Fail> {
        // Section 4 of the profile: "a client MUST NOT send one" on a plain connection. The
        // one plain origin the engine offers is the development setting's, at the loopback
        // address.
        let plain = !link.url().starts_with("https://");
        let ask = Outgoing { url: link.url().to_string(), body: link.request()?, resend: false };
        for again in 0..self.tries.max(1) {
            if again > 0 {
                std::thread::sleep(Duration::from_millis(250 << again.min(4)));
            }
            // A new agent each time, so that one connection carries the request and its
            // reply, and the handshake noted is that connection's.
            let seen = Arc::new(Mutex::new(Vec::new()));
            let watching = Watching { config: self.tls.clone(), seen: seen.clone() };
            let agent = ureq::AgentBuilder::new().redirects(0).timeout(self.timeout).user_agent("minicrypt").tls_connector(Arc::new(watching)).build();
            let Incoming::Reply(reply) = self.post_with(&agent, &ask) else { continue };
            let began = if plain {
                // 4.1, the development setting: the plain connection is taken "as if it were
                // TLS", and the identifier is 15.
                engine.enrol_link_begin(link, &reply, 15, now(), &random()?[..])
            } else {
                let kex = match seen.lock().map(|s| s.clone()).unwrap_or_default().as_slice() {
                    [kex] => *kex,
                    _ => continue,
                };
                engine.enrol_link_begin(link, &reply, kex, now(), &random()?[..])
            };
            match began {
                // `Refused`, or anything else that is no `ComponentReply`.
                Err(Reason::Input("a component reply")) => continue,
                other => return Ok(other?),
            }
        }
        Err(Fail(1, format!("centre {} gave no network component", link.centre_id())))
    }

    /// 6.6: sends each revoke request that is still to be sent, for an account that a new
    /// enrolment replaced. The answer is empty, always (section 3 of the profile). A request
    /// that gets no such answer stays in the state file, and is sent again: here, up to
    /// `--tries` times, and by `mc resume`.
    fn close_replaced(&self, engine: &mut Engine) -> Result<(), Fail> {
        for out in engine.revokes() {
            let mut answered = false;
            for again in 0..self.tries.max(1) {
                if again > 0 {
                    std::thread::sleep(Duration::from_millis(250 << again.min(4)));
                }
                if engine.revoke_answered(&out, &self.post(&out)) {
                    answered = true;
                    break;
                }
            }
            if !answered {
                return Err(Fail(1, "a revoke request for the account that was replaced got no answer. It is stored: `mc resume` sends it again".into()));
            }
            self.save(engine)?;
            println!("sent the revoke request for the account that was replaced. A centre answers one with nothing (6.5).");
        }
        Ok(())
    }

    /// Runs a flow to its end. The state is stored before each request is sent, and after
    /// the last reply is read.
    fn drive(&self, engine: &mut Engine, first: Outgoing) -> Result<Outcome, Fail> {
        Ok(self.drive_flow(engine, first)??)
    }

    /// As `drive`, with the reason a flow failed for kept apart from a failure of this client.
    fn drive_flow(&self, engine: &mut Engine, first: Outgoing) -> Result<Result<Outcome, Reason>, Fail> {
        let (mut out, mut again) = (first, 0u32);
        // The engine counts every request it marks as a repeat, and gives up at `--tries`
        // (7.7). This second bound is for a fault in that count, and is not reached without
        // one: the longest flow is a pairing, with a ticket from each of at most four centres,
        // a first contact, an open and an advance, and each repeat is one more request.
        for _ in 0..300 + 4 * u64::from(self.tries) {
            self.save(engine)?;
            if out.resend {
                again += 1;
                std::thread::sleep(Duration::from_millis(250 << again.min(4)));
            }
            let reply = self.post(&out);
            let step = engine.handle(reply, now(), &random()?[..]);
            if self.verbose {
                if let Some(why) = engine.last_refusal() {
                    eprintln!("   not used: {why:?}");
                }
            }
            match step {
                Step::Send(next) => out = next,
                Step::Done(outcome) => {
                    self.save(engine)?;
                    return Ok(Ok(outcome));
                }
                Step::Failed(reason) => {
                    self.save(engine)?;
                    return Ok(Err(reason));
                }
            }
        }
        Err(Fail(1, "the flow did not end. It is stored: `mc resume` continues it, `mc cancel` gives it up".into()))
    }
}

/// The arguments after the command: positionals, and options with their values.
struct Args {
    positional: Vec<String>,
    options: Vec<(String, Option<String>)>,
}

impl Args {
    fn parse(words: &[String], flags: &[&str], valued: &[&str]) -> Result<Args, Fail> {
        let (mut positional, mut options, mut i) = (Vec::new(), Vec::new(), 0);
        while let Some(w) = words.get(i) {
            i += 1;
            if flags.contains(&w.as_str()) {
                options.push((w.clone(), None));
            } else if valued.contains(&w.as_str()) {
                let v = words.get(i).ok_or_else(|| usage(format!("{w} needs a value")))?;
                i += 1;
                options.push((w.clone(), Some(v.clone())));
            } else if w.starts_with("--") {
                return Err(usage(format!("unknown option {w}")));
            } else {
                positional.push(w.clone());
            }
        }
        Ok(Args { positional, options })
    }
    fn flag(&self, name: &str) -> bool {
        self.options.iter().any(|(n, _)| n == name)
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.options.iter().filter(|(n, _)| n == name).filter_map(|(_, v)| v.as_deref()).collect()
    }
    fn one(&self, name: &str) -> Result<Option<&str>, Fail> {
        match self.all(name).as_slice() {
            [] => Ok(None),
            [v] => Ok(Some(v)),
            _ => Err(usage(format!("{name} is given twice"))),
        }
    }
    fn num<T: std::str::FromStr>(&self, name: &str) -> Result<Option<T>, Fail> {
        self.one(name)?.map(|v| v.parse().map_err(|_| usage(format!("{name}: not a number in range")))).transpose()
    }
    fn only(&self, n: usize, what: &str) -> Result<&[String], Fail> {
        if self.positional.len() == n {
            Ok(&self.positional)
        } else {
            Err(usage(format!("expected {what}")))
        }
    }
}

fn hex_arr<const N: usize>(text: &str, what: &str) -> Result<[u8; N], Fail> {
    from_hex(&text.to_ascii_lowercase()).and_then(|b| b.try_into().ok()).ok_or_else(|| usage(format!("{what}: expected {N} bytes in hex")))
}

/// A site named by URL, by service name, or by `site_id` in hex.
fn site_id(engine: &Engine, name: &str) -> Result<[u8; 16], Fail> {
    if name.contains("://") {
        return Ok(Endpoint::parse(name)?.site_id());
    }
    if let Some(id) = from_hex(&name.to_ascii_lowercase()).and_then(|b| <[u8; 16]>::try_from(b).ok()) {
        return Ok(id);
    }
    engine.sites().iter().find(|s| s.service_name == name).map(|s| s.site_id).ok_or_else(|| Reason::NoPairing.into())
}

fn enrol(c: &Client, words: &[String]) -> Result<(), Fail> {
    let a = Args::parse(words, &["--checked"], &["--centre-url", "--centre-id", "--observed"])?;
    let code = &a.only(1, "one enrolment code, or one link that names a centre")?[0];
    // The HTTP profile, 7.3: a link names a centre and carries no seed. "A code that carries
    // a seed is not a link."
    if code.starts_with("minicrypt:") {
        if !a.options.is_empty() {
            return Err(usage("a link that names a centre takes no option"));
        }
        let mut engine = c.load()?;
        // The HTTP profile, 7.3, the first two guards: the engine refuses a link to a centre
        // that is no active centre of the manifest held, and keeps the origin it has.
        let offer = if c.development { engine.link_offer_development(code)? } else { engine.link_offer(code)? };
        // The third: "before it enrols, the device shows its owner the origin and the
        // centre's number, and goes on only if the owner agrees."
        eprintln!("The link names centre {}. This device would reach it at {}", offer.centre_id(), offer.origin());
        if offer.kept() {
            eprintln!("That is the origin this device has for centre {}, which it keeps. The link names another.", offer.centre_id());
        }
        eprint!("Enrol at centre {} at {}? [y/N] ", offer.centre_id(), offer.origin());
        let mut answer = String::new();
        let _ = std::io::stdin().lock().read_line(&mut answer).map_err(|e| Fail(1, format!("the answer could not be read: {e}")))?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Err(Fail(1, "not enrolled: the owner did not agree. Nothing was asked of the centre".into()));
        }
        let link = offer.agree();
        let first = c.open_link(&mut engine, &link)?;
        let outcome = c.drive(&mut engine, first)?;
        return report(c, &mut engine, outcome);
    }
    let url = a.one("--centre-url")?.ok_or_else(|| usage("--centre-url is needed: a code does not say where its centre is"))?;
    let observed = match a.one("--observed")? {
        None => None,
        Some(o) => {
            let parts: Vec<u8> = o.split('.').map(|n| n.parse().map_err(|_| usage("--observed is channel.subtype.kex, in decimal"))).collect::<Result<_, _>>()?;
            let [channel, subtype, kex] = parts[..] else { return Err(usage("--observed is channel.subtype.kex, in decimal")) };
            Some(Observed { channel, subtype, kex })
        }
    };
    let options = EnrolOptions { centre_id: a.num("--centre-id")?, observed, introducer_checked: a.flag("--checked") };
    let mut engine = c.load()?;
    let first = engine.enrol_begin_with(url, code, options, now(), &random()?[..])?;
    let outcome = c.drive(&mut engine, first)?;
    report(c, &mut engine, outcome)
}

/// Prints how an enrolment or a pairing ended.
/// Data from the site, a line for each record. It is printed wherever it came: as the answer
/// to data, or with a state record (the HTTP profile, 6.1).
fn print_received(data: &[Vec<u8>]) {
    for d in data {
        println!("received {}", String::from_utf8_lossy(d).escape_default());
    }
}

fn report(c: &Client, engine: &mut Engine, outcome: Outcome) -> Result<(), Fail> {
    match outcome {
        Outcome::Enrolled { centre_id, account_id, level, revocation_secret, kex } => {
            // `kex`: the key-exchange identifier in the component's record (5.9). 255 for a
            // component that did not come over a network.
            println!("enrolled centre {centre_id} account {} level {level} kex {kex}", to_hex(&account_id));
            if let Some(r) = revocation_secret {
                // 6.5: shown once, with the account, and then erased from the device.
                println!("revocation_secret {}", to_hex(&r));
                println!("Keep the account and the secret apart from this device. They close the account if the device is lost. They are not shown again.");
                engine.revocation_secret_shown(centre_id)?;
                c.save(engine)?;
            }
            // 6.6: "the device then closes the old one with a revoke request".
            c.close_replaced(engine)
        }
        Outcome::Paired { site_id, pairing_id, profile, mode, level, below_floor, received } => {
            let (profile, mode) = (if profile == 1 { "F" } else { "T" }, if mode == 1 { "hybrid" } else { "symmetric-only" });
            println!("paired site {} pairing {} profile {profile} mode {mode} level {level}{}", to_hex(&site_id), to_hex(&pairing_id), if below_floor { " BELOW ITS FLOOR" } else { "" });
            print_received(&received);
            Ok(())
        }
        Outcome::Refreshed { site_id, generation, profile, level, below_floor, received } => {
            println!("refreshed site {} generation {generation} profile {} level {level}{}", to_hex(&site_id), if profile == 1 { "F" } else { "T" }, if below_floor { " BELOW ITS FLOOR" } else { "" });
            print_received(&received);
            Ok(())
        }
        other => Err(Fail(1, format!("unexpected end: {other:?}"))),
    }
}

/// `--profile f|t`.
fn profile_of(a: &Args) -> Result<Option<u8>, Fail> {
    match a.one("--profile")? {
        None => Ok(None),
        Some("f" | "F") => Ok(Some(1)),
        Some("t" | "T") => Ok(Some(2)),
        Some(_) => Err(usage("--profile is f or t")),
    }
}

/// `--centres N,N`.
fn centres_of(a: &Args) -> Result<Vec<u16>, Fail> {
    match a.one("--centres")? {
        None => Ok(Vec::new()),
        Some(list) => list.split(',').map(|n| n.parse().map_err(|_| usage("--centres is a list of centre numbers"))).collect(),
    }
}

/// Tells the owner what the reader of layer 5 found (10.3, 10.8). Each is told once.
fn tell(engine: &mut Engine) {
    for alarm in engine.take_alarms() {
        match alarm {
            Alarm::TwoHistories { centre_id } => eprintln!("WARNING: centre {centre_id} signed two histories. This device has stopped using it, and keeps both snapshots as proof (10.3)."),
            Alarm::TwoManifests { version } => eprintln!("WARNING: governance signed two manifests numbered {version}. This device keeps the one it holds (10.3)."),
            Alarm::TwoTables { version } => eprintln!("WARNING: governance signed two policy tables numbered {version}. This device keeps the one it holds (10.3)."),
            Alarm::TwoRecords { site_id, version } => eprintln!("WARNING: the identity key of site {} signed two records numbered {version}. This device took neither (10.8).", to_hex(&site_id)),
            Alarm::AnotherKey { site_id } => eprintln!("WARNING: the centres show another identity key for site {} than the one pinned. Nothing was changed (10.8).", to_hex(&site_id)),
        }
    }
}

/// The manifest a reader begins with, as the command line names it: `--manifest` is its hash,
/// and `--manifest-file` a file that holds that hash in hex, or the manifest itself.
enum Pinned {
    Hash([u8; 64]),
    Manifest(Vec<u8>),
}

fn pinned_manifest(a: &Args) -> Result<Option<Pinned>, Fail> {
    match (a.one("--manifest")?, a.one("--manifest-file")?) {
        (Some(_), Some(_)) => Err(usage("--manifest and --manifest-file are one thing said twice")),
        (Some(hash), None) => Ok(Some(Pinned::Hash(hex_arr(hash, "--manifest")?))),
        (None, Some(path)) => {
            let bytes = std::fs::read(path).map_err(|e| usage(format!("--manifest-file {path}: {e}")))?;
            let as_hash = std::str::from_utf8(&bytes).ok().map(str::trim).filter(|t| t.len() == 128).and_then(|t| from_hex(&t.to_ascii_lowercase())).and_then(|b| <[u8; 64]>::try_from(b).ok());
            Ok(Some(as_hash.map(Pinned::Hash).unwrap_or(Pinned::Manifest(bytes))))
        }
        (None, None) => Ok(None),
    }
}

/// Gives the engine's reader the manifest it begins with, if it has none: the one the command
/// line names, whose bytes a centre of `sources` has where only its hash was named. A reader
/// that has begun is held to the manifest it began with.
fn begin(c: &Client, engine: &mut Engine, sources: &[String], pinned: Option<Pinned>) -> Result<(), Fail> {
    match (engine.layer5().map(|r| r.began_with()), pinned) {
        (Some(_), None) => {}
        (Some(held), Some(Pinned::Hash(hash))) if held == hash => {}
        (Some(held), Some(Pinned::Manifest(bytes))) if held == h(&bytes) => {}
        (Some(_), Some(_)) => return Err(Fail(1, "this device began with another manifest than the one named. A reader begins once (10.3)".into())),
        (None, None) => return Err(usage("no manifest is held: name the one to begin with, by --manifest HASH or --manifest-file FILE")),
        (None, Some(Pinned::Manifest(bytes))) => engine.layer5_begin(&bytes, None)?,
        // The manifest is pinned by its hash, and a centre has its bytes: the first of the
        // chain it serves that hashes to the pin.
        (None, Some(Pinned::Hash(hash))) => {
            let found = sources.iter().find_map(|url| {
                // A chain longer than this is begun from the manifest itself (--manifest-file).
                (1u32..=4096).map_while(|version| c.get(&format!("{url}/manifest/{version}"))).find_map(|body| {
                    let manifest = l5::ManifestMessage::decode(&body).ok()?.manifest.to_bytes_unchecked();
                    (h(&manifest) == hash).then_some(manifest)
                })
            });
            let manifest = found.ok_or_else(|| Fail(1, "no centre asked serves the manifest with that hash".into()))?;
            engine.layer5_begin(&manifest, Some(&hash))?;
        }
    }
    Ok(())
}

/// Reads layer 5 from `sources`, each a centre's URL (the HTTP profile, 7.1): the chain of
/// manifests, the policy table, and each centre's snapshot. Returns, for each source that
/// gave a snapshot the reader accepted, the centre it is of.
///
/// 10.3: a snapshot that names a newer manifest or table than the reader holds is not taken
/// until the reader has it: "it fetches it first, and tries again". So the three are read
/// twice over where the first pass left a snapshot refused for that.
fn sync_from(c: &Client, engine: &mut Engine, sources: &[String], pinned: Option<Pinned>) -> Result<Vec<(u16, String)>, Fail> {
    begin(c, engine, sources, pinned)?;
    let mut of: Vec<(u16, String)> = Vec::new();
    for pass in 0..2 {
        // 10.3: only the next manifest is taken. Any centre may have it.
        loop {
            let next = engine.layer5().map(|r| r.manifest().version).unwrap_or(0).saturating_add(1);
            let mut taken = false;
            for url in sources {
                let Some(body) = c.get(&format!("{url}/manifest/{next}")) else { continue };
                match engine.take_manifest(&body) {
                    Ok(_) => {
                        taken = true;
                        break;
                    }
                    Err(why) if c.verbose => eprintln!("   manifest {next} from {url} not taken: {why:?}"),
                    Err(_) => {}
                }
            }
            if !taken {
                break;
            }
        }
        // Every centre serves the table governance signed, and one is asked. Where that
        // left a snapshot naming a later table than the one held, the second pass asks all.
        for url in sources {
            let Some(body) = c.get(&format!("{url}/policy")) else { continue };
            match engine.take_policy(&body) {
                Err(Reason::Refused(Refused::Layer5(Check::TableNumber))) | Ok(_) if pass == 0 => break,
                Err(Reason::Refused(Refused::Layer5(Check::TableNumber))) | Ok(_) => {}
                Err(why) if c.verbose => eprintln!("   policy table from {url} not taken: {why:?}"),
                Err(_) => {}
            }
        }
        let mut behind = false;
        for url in sources {
            if of.iter().any(|(_, known)| known == url) {
                continue;
            }
            let Some(body) = c.get(&format!("{url}/snapshot")) else { continue };
            match engine.take_snapshot(&body, now(), false) {
                Ok(s) => of.push((s.centre_id, url.clone())),
                Err(Reason::Refused(Refused::Layer5(Check::ManifestBehind | Check::TableBehind))) => behind = true,
                Err(why) => eprintln!("mc: the snapshot from {url} was not taken: {}", Fail::from(why).1),
            }
        }
        if !behind {
            break;
        }
    }
    tell(engine);
    c.save(engine)?;
    Ok(of)
}

/// The URLs of the centres the device is with: all of them, or those of `--centres`.
fn centre_urls(engine: &Engine, chosen: &[u16]) -> Result<Vec<(u16, String)>, Fail> {
    let all: Vec<(u16, String)> = engine.centres().into_iter().map(|i| (i.centre_id, i.url)).collect();
    if chosen.is_empty() {
        return Ok(all);
    }
    chosen.iter().map(|id| all.iter().find(|(c, _)| c == id).cloned().ok_or_else(|| Fail(1, format!("no association with centre {id}")))).collect()
}

fn sync(c: &Client, words: &[String]) -> Result<(), Fail> {
    let a = Args::parse(words, &["--sizes"], &["--manifest", "--manifest-file", "--from"])?;
    let _ = a.only(0, "no argument: the centres are named by --from")?;
    let mut engine = c.load()?;
    let sources: Vec<String> = match a.all("--from").as_slice() {
        [] => centre_urls(&engine, &[])?.into_iter().map(|(_, url)| url).collect(),
        urls => urls.iter().map(|u| Ok(Endpoint::parse(u)?.url)).collect::<Result<_, Fail>>()?,
    };
    if sources.is_empty() {
        return Err(usage("no centre to ask: --from URL names one"));
    }
    let of = sync_from(c, &mut engine, &sources, pinned_manifest(&a)?)?;
    layer5_status(&engine);
    if a.flag("--sizes") {
        c.print_sizes();
    }
    if of.is_empty() {
        return Err(Fail(1, "no centre gave a snapshot this device could take".into()));
    }
    Ok(())
}

/// What the reader holds, without the sites.
fn layer5_status(engine: &Engine) {
    let Some(reader) = engine.layer5() else { return };
    let (manifest, table) = (reader.manifest(), reader.table());
    let stopped = reader.stopped();
    println!(
        "manifest {} hash {} threshold {} gov_keys {} quorum {} witnesses {} policy_table {} trusted_kex {} break {} breaches {}",
        manifest.version,
        to_hex(&reader.manifest_hash()),
        manifest.threshold,
        manifest.gov_keys.len(),
        manifest.quorum,
        manifest.witnesses.len(),
        table.version,
        table.trusted(),
        table.declared_break,
        table.breaches.len()
    );
    for centre in &manifest.centres {
        // `stopped`: the centre signed two histories, and this device uses it no more (10.3).
        let state = if stopped.contains(&centre.centre_id) {
            "stopped".to_string()
        } else if centre.status != 1 {
            "not-active".to_string()
        } else {
            match reader.snapshot(centre.centre_id) {
                Some(s) => format!("in-use snapshot {} time {} witnessed {}", s.seq, s.time, s.witnessed),
                None => "in-use snapshot none".to_string(),
            }
        };
        println!("manifest-centre {} operator {} state {state}", centre.centre_id, centre.operator_id);
    }
}

/// The record of a pinned site, wherever a newer one is to be had (10.8: "taken from
/// anywhere, with no proof"), and the certificates it lists that the device does not hold.
fn fetch_record(c: &Client, engine: &mut Engine, site_url: &str, sources: &[(u16, String)]) -> Result<(), Fail> {
    let endpoint = Endpoint::parse(site_url)?;
    let site = endpoint.site_id();
    let mut records: Vec<Vec<u8>> = Vec::new();
    if endpoint.url.starts_with("https://") {
        records.extend(c.get(&endpoint.url));
    }
    for (_, url) in sources {
        let answer = c.get(&format!("{url}/site/{}", to_hex(&site))).and_then(|b| l5::SiteAnswer::decode(&b).ok());
        records.extend(answer.and_then(|a| a.signed).map(|s| s.to_bytes_unchecked()));
    }
    for signed in records {
        match engine.take_record(&signed) {
            Ok(version) => println!("record {version} of site {} taken", to_hex(&site)),
            Err(Reason::Refused(Refused::Layer5(Check::RecordNotNewer))) => {}
            Err(why) if c.verbose => eprintln!("   a record was not taken: {why:?}"),
            Err(_) => {}
        }
    }
    fetch_certificates(c, engine, &site, sources)?;
    tell(engine);
    c.save(engine)
}

/// 5.5: "Certificates are referenced by `cert_id` and fetched once". Each one the record
/// lists and the device does not hold is asked of the centres, and held to 10.8.
fn fetch_certificates(c: &Client, engine: &mut Engine, site: &[u8; 16], sources: &[(u16, String)]) -> Result<(), Fail> {
    let missing = engine.layer5().map(|r| r.certificates_missing(site)).unwrap_or_default();
    for cert_id in missing {
        for (_, url) in sources {
            let Some(body) = c.get(&format!("{url}/cert/{}", to_hex(&cert_id))) else { continue };
            match engine.take_certificate(site, &body) {
                Ok(_) => break,
                Err(why) if c.verbose => eprintln!("   a certificate from {url} was not taken: {why:?}"),
                Err(_) => {}
            }
        }
    }
    Ok(())
}

fn pin(c: &Client, words: &[String]) -> Result<(), Fail> {
    let a = Args::parse(words, &["--sizes", "--no-site"], &["--manifest", "--manifest-file", "--profile", "--centres"])?;
    let url = &a.only(1, "one site URL")?[0];
    let endpoint = Endpoint::parse(url)?;
    let site = endpoint.site_id();
    let mut engine = c.load()?;
    let chosen = centre_urls(&engine, &centres_of(&a)?)?;
    if chosen.is_empty() {
        return Err(Reason::NoCentre.into());
    }
    let sources: Vec<String> = chosen.iter().map(|(_, url)| url.clone()).collect();
    begin(c, &mut engine, &sources, pinned_manifest(&a)?)?;
    // What `mc sync` stored is used while the reader may act on it, by every condition of
    // 10.3 asked now: for each centre chosen, a snapshot accepted under the manifest held,
    // from a centre active there and not stopped, no more than 24 hours old by this clock,
    // and witnessed under that manifest (7.2). Otherwise everything is fetched again. The pin
    // itself asks the same of the reader once more, with the proofs. A centre that has
    // published since answers under a later snapshot, and then the snapshots are fetched
    // again, below.
    let stored = chosen.iter().all(|(id, _)| engine.layer5().is_some_and(|r| r.usable(*id, now()).is_ok_and(|s| s.witnessed)));
    if !stored {
        let _ = sync_from(c, &mut engine, &sources, None)?;
    }
    // A centre of which nothing usable is held now is not asked for the site's entry: a
    // proof is read under a snapshot (10.4).
    let unusable = chosen.iter().find_map(|(id, _)| engine.layer5().and_then(|r| r.usable(*id, now()).err()));
    if let Some(why) = unusable {
        tell(&mut engine);
        if a.flag("--sizes") {
            c.print_sizes();
        }
        return Err(Reason::Refused(why).into());
    }
    // 10.8: "The profile is fixed before any answer is read." 7.1 gives the default.
    let ids: Vec<u16> = chosen.iter().map(|(id, _)| *id).collect();
    let profile = profile_of(&a)?.unwrap_or(if engine.device().operators().contributions(ids) >= 2 { 1 } else { 2 });
    // Rule 5 of 10.8: "Where the device could ask the site itself over certificate-
    // authenticated TLS". A site at plain `http` cannot be asked so.
    let own = if a.flag("--no-site") || !endpoint.url.starts_with("https://") { None } else { c.get(&endpoint.url) };
    let mut report = Err(Reason::NoCentre);
    for attempt in 0..3 {
        let mut answers: Vec<(u16, Vec<u8>)> = Vec::new();
        for (centre_id, centre_url) in &chosen {
            let body = c.get(&format!("{centre_url}/site/{}", to_hex(&site))).ok_or_else(|| Fail(1, format!("centre {centre_id} gave no answer for the site")))?;
            answers.push((*centre_id, body));
        }
        let given: Vec<(u16, &[u8])> = answers.iter().map(|(id, body)| (*id, body.as_slice())).collect();
        report = engine.pin(url, profile, &given, own.as_deref(), now());
        match &report {
            // 12.11: "fetching the snapshot again if not". The HTTP profile, 7.1: "A reader
            // that holds another snapshot fetches `/snapshot` again."
            // A centre published between the snapshot held and its answer. Twice is enough.
            Err(Reason::Refused(Refused::Layer5(Check::AnswerSnapshot))) if attempt < 2 => {
                let _ = sync_from(c, &mut engine, &sources, None)?;
            }
            _ => break,
        }
    }
    tell(&mut engine);
    c.save(&engine)?;
    if a.flag("--sizes") {
        c.print_sizes();
    }
    let report = report?;
    // What the pin itself needed is fetched. A certificate that did not come with an answer
    // is fetched by its `cert_id` now.
    let before = c.fetched.borrow().len();
    fetch_certificates(c, &mut engine, &site, &chosen)?;
    c.save(&engine)?;
    if a.flag("--sizes") {
        for (url, bytes) in c.fetched.borrow().iter().skip(before) {
            println!("fetched {bytes} bytes {url} (after the pin)");
        }
    }
    let reader = engine.layer5().ok_or(Reason::NoManifest)?;
    let (record, keys) = (reader.record(&site).ok_or(Reason::NoPairing)?, reader.online_keys(&site, now()));
    println!(
        "pinned site {} name {} identity {} profile {} centres {} site_asked {} witnessed {} record {} online_keys {}",
        to_hex(&site),
        endpoint.service_name,
        to_hex(&record.identity_hash()),
        if report.profile == 1 { "F" } else { "T" },
        report.centres,
        report.site_asked,
        report.witnessed,
        record.version,
        keys.len()
    );
    // 7.2: "If step 3 is impossible and only one centre vouches for the identity, condition 3
    // of section 4.2 is not met. The app MUST say that the site's identity rests on that
    // centre's word."
    if !report.site_asked && report.centres == 1 {
        println!("The site itself was not asked, and one centre vouches for this identity: it rests on that centre's word (7.2).");
    }
    Ok(())
}

fn pair(c: &Client, words: &[String]) -> Result<(), Fail> {
    let valued = ["--identity", "--key", "--profile", "--centres", "--min-centres", "--tolerance-f", "--tolerance-t", "--min-assurance", "--max-age-days", "--record-version"];
    let a = Args::parse(words, &["--symmetric"], &valued)?;
    let url = &a.only(1, "one site URL")?[0];
    let Some(identity) = a.one("--identity")? else { return pair_pinned(c, &a, url) };
    let identity: [u8; 32] = hex_arr(identity, "--identity")?;
    let mut terms = PairTerms { hybrid: !a.flag("--symmetric"), ..PairTerms::default() };
    for key in a.all("--key") {
        let bad = || usage("--key is CERT_ID:SIG_ALG:PUBLIC_KEY, the first and last in hex");
        let mut parts = key.split(':');
        let (Some(cert), Some(alg), Some(pk), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(bad()) };
        terms.online_keys.push(OnlineKey { cert_id: hex_arr(cert, "--key")?, sig_alg: alg.parse().map_err(|_| bad())?, public_key: from_hex(&pk.to_ascii_lowercase()).ok_or_else(bad)? });
    }
    terms.profile = profile_of(&a)?;
    terms.centres = centres_of(&a)?;
    let p = &mut terms.site;
    (p.min_centres, p.tolerance_f) = (a.num("--min-centres")?.unwrap_or(p.min_centres), a.num("--tolerance-f")?.unwrap_or(p.tolerance_f));
    (p.tolerance_t, p.min_assurance) = (a.num("--tolerance-t")?.unwrap_or(p.tolerance_t), a.num("--min-assurance")?.unwrap_or(p.min_assurance));
    p.max_age_days = a.num("--max-age-days")?.unwrap_or(p.max_age_days);
    terms.record_version = a.num("--record-version")?.unwrap_or(0);
    let mut engine = c.load()?;
    let first = engine.pair_begin(url, identity, terms, now(), &random()?[..])?;
    let outcome = c.drive(&mut engine, first)?;
    report(c, &mut engine, outcome)
}

/// Pairs with a site the device has pinned: nothing of the site is taken from the command
/// line.
fn pair_pinned(c: &Client, a: &Args, url: &str) -> Result<(), Fail> {
    if let Some((name, _)) = a.options.iter().find(|(n, _)| !matches!(n.as_str(), "--symmetric" | "--profile" | "--centres")) {
        return Err(usage(format!("{name} goes with --identity. Without --identity the site is one that `mc pin` pinned, and its record says")));
    }
    let site = Endpoint::parse(url)?.site_id();
    let mut engine = c.load()?;
    if engine.layer5().and_then(|r| r.pin_report(&site)).is_none() {
        return Err(usage("that site is not pinned: `mc pin` it first, or name its identity key with --identity"));
    }
    let terms = PinnedTerms { hybrid: !a.flag("--symmetric"), profile: profile_of(a)?, centres: centres_of(a)? };
    let sources = centre_urls(&engine, &terms.centres)?;
    // 10.8: an online key is used while its certificate is in date. With none in date, the
    // site may have published a record that lists new ones.
    if engine.layer5().is_some_and(|r| r.online_keys(&site, now()).is_empty()) {
        fetch_record(c, &mut engine, url, &sources)?;
    }
    let run = |engine: &mut Engine, terms: PinnedTerms| -> Result<Result<Outcome, Reason>, Fail> {
        match engine.pair_pinned_begin(url, terms, now(), &random()?[..]) {
            Ok(first) => c.drive_flow(engine, first),
            Err(reason) => Ok(Err(reason)),
        }
    };
    let mut outcome = run(&mut engine, terms.clone())?;
    // 7.3: a ticket names a later version of the site's record than the device holds. It
    // fetches the record, and pairs again. Once.
    if matches!(outcome, Err(Reason::Refused(Refused::RecordVersion))) {
        fetch_record(c, &mut engine, url, &sources)?;
        outcome = run(&mut engine, terms)?;
    }
    report(c, &mut engine, outcome?)
}

fn refresh(c: &Client, words: &[String]) -> Result<(), Fail> {
    let a = Args::parse(words, &[], &["--profile", "--centres"])?;
    let mut engine = c.load()?;
    let id = site_id(&engine, &a.only(1, "one site")?[0])?;
    let terms = RefreshTerms { profile: profile_of(&a)?, centres: centres_of(&a)? };
    let first = engine.refresh_begin(id, terms, now(), &random()?[..])?;
    let outcome = c.drive(&mut engine, first);
    // The session the refresh went in is ended, however the refresh ended.
    if let Some(close) = engine.close() {
        let _ = c.post(&close);
    }
    c.save(&engine)?;
    report(c, &mut engine, outcome?)
}

/// Base64 with padding (RFC 4648), which is how `wg` reads a key.
fn base64(bytes: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4 + 1));
    for chunk in bytes.chunks(3) {
        let b = [chunk.first().copied().unwrap_or(0), chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// 8.6: the pre-shared key of a WireGuard peer, to a file that only its owner can read. The
/// key goes nowhere else: not to the output, and not to the log.
fn wg_psk(c: &Client, words: &[String]) -> Result<(), Fail> {
    let a = Args::parse(words, &[], &["--out"])?;
    let engine = c.load()?;
    let id = site_id(&engine, &a.only(1, "one site")?[0])?;
    let out = PathBuf::from(a.one("--out")?.ok_or_else(|| usage("--out FILE is needed: the key is written to a file, and never printed"))?);
    let key = engine.wg_psk(&id).map_err(|why| match why {
        Reason::Refused(Refused::State(_)) => Fail(1, "the pairing is not active yet: sign in first. A key is given for an active pairing only (8.6)".into()),
        why => why.into(),
    })?;
    let mut text = base64(&key[..]);
    text.push('\n');
    let err = |e: std::io::Error| Fail(1, format!("{}: {e}", out.display()));
    let dir = match out.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let mut tmp_name = out.file_name().ok_or_else(|| usage("--out names no file"))?.to_os_string();
    tmp_name.push(format!(".new-{}", std::process::id()));
    let tmp = dir.join(tmp_name);
    // The file is made new, with mode 0600 from its first byte, and renamed over `--out`.
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = (|| {
        let mut f = options.open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &out)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(err)?;
    let generation = engine.sites().iter().find(|s| s.site_id == id).map(|s| s.generation).unwrap_or(0);
    println!("wg-psk site {} generation {generation} written to {}", to_hex(&id), out.display());
    Ok(())
}

fn sign_in(c: &Client, words: &[String]) -> Result<(), Fail> {
    let a = Args::parse(words, &["--advance"], &["--send"])?;
    let mut engine = c.load()?;
    let id = site_id(&engine, &a.only(1, "one site")?[0])?;
    let first = engine.sign_in_begin(id, now(), &random()?[..])?;
    // A sign-in stores no flow. One that gets no answer is given up, not left in the file.
    let outcome = c.drive(&mut engine, first).inspect_err(|_| engine.cancel())?;
    let Outcome::SignedIn { generation, channel_binding, level, below_floor, received, .. } = outcome else { return Err(Fail(1, format!("unexpected end: {outcome:?}"))) };
    println!("signed-in site {} generation {generation} level {level}{}", to_hex(&id), if below_floor { " BELOW ITS FLOOR" } else { "" });
    // 8.7: for the site's own sign-in to sign or MAC. It is not a secret of the pairing.
    println!("channel_binding {}", to_hex(&channel_binding));
    print_received(&received);
    for text in a.all("--send") {
        let out = engine.send_begin(text.as_bytes(), now())?;
        let Outcome::Received(data) = c.drive(&mut engine, out)? else { return Err(Fail(1, "unexpected end".into())) };
        print_received(&data);
    }
    if a.flag("--advance") {
        let out = engine.advance_begin(now())?;
        let Outcome::Advanced { generation, received } = c.drive(&mut engine, out)? else { return Err(Fail(1, "unexpected end".into())) };
        println!("advanced generation {generation}");
        // The HTTP profile, 6.1: data the site had waiting comes with the state record.
        print_received(&received);
    }
    if let Some(close) = engine.close() {
        let _ = c.post(&close);
    }
    c.save(&engine)
}

fn status(c: &Client) -> Result<(), Fail> {
    let engine = c.load()?;
    for i in engine.centres() {
        println!(
            "centre {} url {} account {} exchanges {} level {} components {} checked {} secret_in_doubt {} account_in_doubt {}",
            i.centre_id,
            i.url,
            to_hex(&i.account_id),
            i.exchanges,
            i.level,
            i.components,
            i.components_checked,
            i.revocation_in_doubt,
            i.account_in_doubt
        );
    }
    for s in engine.sites() {
        let (level, below) = engine.assurance(&s.site_id, now())?;
        println!(
            "site {} name {} pairing {} generation {} active {} profile {} mode {} records {} refresh_pending {} level {level} below_floor {below}",
            to_hex(&s.site_id),
            s.service_name,
            to_hex(&s.pairing_id),
            s.generation,
            s.active,
            s.profile,
            s.mode,
            s.records,
            s.refresh_pending
        );
    }
    // A centre the manifest held does not have as active is shown with status 2.
    let held = engine.device().operators();
    let operators: Vec<String> = held.pairs().iter().map(|(c, o)| if held.active(*c) { format!("{c}:{o}") } else { format!("{c}:{o}:2") }).collect();
    let table = engine.device().policy_table();
    println!("layer5 held policy_version {} trusted_kex {} break {} breaches {} operators {}", table.version, table.trusted_kex, table.declared_break, table.breaches.len(), if operators.is_empty() { "none".to_string() } else { operators.join(",") });
    layer5_status(&engine);
    if let Some(reader) = engine.layer5() {
        for site in reader.pinned() {
            let (Some(report), Some(record)) = (reader.pin_report(&site), reader.record(&site)) else { continue };
            println!(
                "pin {} name {} identity {} profile {} centres {} site_asked {} witnessed {} record {} online_keys {}",
                to_hex(&site),
                String::from_utf8_lossy(&record.name.0),
                to_hex(&record.identity_hash()),
                if report.profile == 1 { "F" } else { "T" },
                report.centres,
                report.site_asked,
                report.witnessed,
                record.version,
                reader.online_keys(&site, now()).len()
            );
        }
    }
    // 6.6: a revoke request that is still to be sent. Its secret is not printed.
    for out in engine.revokes() {
        println!("revoke {} to_send {}", to_hex(out.body.get(8..24).unwrap_or(&[])), out.url);
    }
    println!("flow {}", if engine.busy() { "in progress" } else { "none" });
    Ok(())
}

/// Once the reader holds a manifest, the manifest and the policy table it verified say who
/// runs each centre and what is trusted. Nothing typed by hand replaces them.
fn by_hand(engine: &Engine) -> Result<(), Fail> {
    match engine.layer5() {
        Some(_) => Err(Fail(1, "this device reads layer 5 itself (`mc sync`): the manifest and the policy table it holds say, and nothing given by hand replaces them".into())),
        None => Ok(()),
    }
}

/// Layer 5's inputs, as whoever runs this client read them from a manifest and a policy table.
fn operators(c: &Client, words: &[String]) -> Result<(), Fail> {
    let bad = || usage("operators: each is CENTRE:OPERATOR or CENTRE:OPERATOR:STATUS, in decimal");
    let mut entries = Vec::new();
    for w in words {
        let (centre, rest) = w.split_once(':').ok_or_else(bad)?;
        let (operator, status) = rest.split_once(':').unwrap_or((rest, "1"));
        entries.push((centre.parse().map_err(|_| bad())?, operator.parse().map_err(|_| bad())?, status.parse().map_err(|_| bad())?));
    }
    let mut engine = c.load()?;
    by_hand(&engine)?;
    let _ = engine.device_mut().set_operators(Operators::with_status(&entries)).map_err(Reason::from)?;
    c.save(&engine)
}

fn policy_table(c: &Client, words: &[String]) -> Result<(), Fail> {
    let bad = || usage("policy-table <version> <trusted-kex> [CENTRE:START:END]..., where END is a time or `open`");
    let [version, trusted, breaches @ ..] = words else { return Err(bad()) };
    let mut table = PolicyTable { version: version.parse().map_err(|_| bad())?, trusted_kex: trusted.parse().map_err(|_| bad())?, declared_break: false, breaches: Vec::new() };
    for b in breaches {
        let mut parts = b.split(':');
        let (Some(centre), Some(start), Some(end), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(bad()) };
        let end = if end == "open" { u64::MAX } else { end.parse().map_err(|_| bad())? };
        table.breaches.push((centre.parse().map_err(|_| bad())?, start.parse().map_err(|_| bad())?, end));
    }
    let mut engine = c.load()?;
    by_hand(&engine)?;
    let _ = engine.device_mut().set_policy_table(table).map_err(Reason::from)?;
    c.save(&engine)
}

fn resume(c: &Client) -> Result<(), Fail> {
    let mut engine = c.load()?;
    match engine.resume(now(), &random()?[..]) {
        Step::Send(first) => {
            let outcome = c.drive(&mut engine, first)?;
            report(c, &mut engine, outcome)
        }
        Step::Done(outcome) => report(c, &mut engine, outcome),
        // No flow, and a revoke request that got no answer: it is sent again.
        Step::Failed(Reason::NothingToDo) if !engine.revokes().is_empty() => c.close_replaced(&mut engine),
        Step::Failed(reason) => Err(reason.into()),
    }
}

fn run() -> Result<(), Fail> {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let (mut state, mut tries, mut timeout, mut verbose, mut i) = (std::env::var_os("MC_STATE").map(PathBuf::from), 6u32, 10u64, false, 0);
    let (mut ca, mut development): (Option<PathBuf>, bool) = (None, false);
    while let Some(w) = words.get(i) {
        let value = || words.get(i + 1).ok_or_else(|| usage(format!("{w} needs a value")));
        match w.as_str() {
            "--state" => state = Some(PathBuf::from(value()?)),
            "--tries" => tries = value()?.parse().map_err(|_| usage("--tries: not a number"))?,
            "--timeout" => timeout = value()?.parse().map_err(|_| usage("--timeout: not a number"))?,
            "--ca" => ca = Some(PathBuf::from(value()?)),
            "--verbose" => {
                verbose = true;
                i += 1;
                continue;
            }
            "--development" => {
                development = true;
                i += 1;
                continue;
            }
            // For tests only: this run's clock is so many seconds ahead of the system's.
            #[cfg(feature = "inspect")]
            "--inspect-clock" => CLOCK_AHEAD.store(value()?.parse().map_err(|_| usage("--inspect-clock: not a number"))?, std::sync::atomic::Ordering::Relaxed),
            _ => break,
        }
        i += 2;
    }
    // The HTTP profile, 3.1: no redirect is followed, no cookie is kept (this client has no
    // cookie store), and no header is particular to the device.
    let (timeout, tls) = (Duration::from_secs(timeout.max(1)), tls_config(ca.as_deref())?);
    let agent = ureq::AgentBuilder::new().redirects(0).timeout(timeout).user_agent("minicrypt").tls_config(tls.clone()).build();
    let c = Client { state: state.unwrap_or_else(|| PathBuf::from("mc.state")), tries, timeout, verbose, fetched: std::cell::RefCell::new(Vec::new()), agent, tls, development };
    let rest = words.get(i + 1..).unwrap_or(&[]);
    match words.get(i).map(String::as_str) {
        Some("enrol") => enrol(&c, rest),
        Some("pair") => pair(&c, rest),
        Some("sync") => sync(&c, rest),
        Some("pin") => pin(&c, rest),
        Some("refresh") => refresh(&c, rest),
        Some("wg-psk") => wg_psk(&c, rest),
        Some("sign-in") => sign_in(&c, rest),
        Some("status") => status(&c),
        Some("resume") => resume(&c),
        Some("operators") => operators(&c, rest),
        Some("policy-table") => policy_table(&c, rest),
        Some("cancel") => {
            let mut engine = c.load()?;
            engine.cancel();
            c.save(&engine)
        }
        Some("remove-site") => {
            let mut engine = c.load()?;
            let id = site_id(&engine, rest.first().ok_or_else(|| usage("expected one site"))?)?;
            engine.remove_site(&id)?;
            c.save(&engine)
        }
        Some("checked") => {
            let [centre, enrol] = rest else { return Err(usage("expected a centre number and an enrol_id")) };
            let mut engine = c.load()?;
            engine.set_introducer_checked(centre.parse().map_err(|_| usage("the centre is a number"))?, &hex_arr(enrol, "enrol_id")?, true)?;
            c.save(&engine)
        }
        // For tests only, behind the feature `inspect`: puts an account in the doubt of 6.6.
        // This client has no command that adds a component, which is how one comes about.
        #[cfg(feature = "inspect")]
        Some("inspect-doubt") => {
            let [centre] = rest else { return Err(usage("expected a centre number")) };
            let mut engine = c.load()?;
            if !minicrypt_device::inspect::put_account_in_doubt(engine.device_mut(), centre.parse().map_err(|_| usage("the centre is a number"))?) {
                return Err(Fail(1, "no association with that centre".into()));
            }
            c.save(&engine)
        }
        Some("help" | "--help" | "-h") | None => {
            print!("{USAGE}");
            Ok(())
        }
        Some(other) => Err(usage(format!("unknown command {other}\n\n{USAGE}"))),
    }
}

fn main() {
    if let Err(Fail(status, text)) = run() {
        eprintln!("mc: {text}");
        std::process::exit(status);
    }
}
