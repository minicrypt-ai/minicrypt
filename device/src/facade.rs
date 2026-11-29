//! The engine the apps and the command-line client use: the device's state machine, with the
//! addresses it talks to and the order of the messages of each flow.
//!
//! It does no input or output. A flow is started with a `*_begin` call, which returns the
//! first request. The caller makes one HTTP POST for each `Outgoing` (the HTTP profile,
//! section 3), and hands what came back to `handle`, which returns the next step.
//!
//! **Store before send.** After every call that returns an `Outgoing` or a `Step`, the caller
//! stores `state()` durably, replacing the old bytes atomically, and only then sends (5.10).
//!
//! **Silence.** Anything that is not the message the engine is waiting for is silence (the HTTP
//! profile, section 2). The caller passes `Incoming::Nothing` for what it can tell on its own: a
//! status other than 200, another media type, a redirect, a timeout. It passes the body of
//! every other response as it came, an empty one too, and the engine treats as silence a body
//! that does not decode or fails a check, `Refused` among them. What the engine does with
//! silence is the table of section 7 of that profile: the same bytes again for a centre or a
//! first contact, the next candidate key for a `SessionOpen`, a new session for records.
//!
//! An empty body is an answer in one place: to records of data and close only, where it says
//! that the site has nothing waiting (the HTTP profile, 6.3 and section 8). To an advance it is
//! silence, because a state record is owed (8.3).
//!
//! **Every repeat is bounded** (7.7). The engine counts each `Outgoing` it marks as a repeat.
//! Past `repeat_limit` it answers `Reason::GaveUp` and the caller tells the owner. The flow
//! stays stored, and `resume` takes it up again with a new count.
//!
//! **Layer 5.** The engine fetches nothing of it. The caller fetches what the centres and the
//! site publish (the HTTP profile, 7.1) and hands the bytes to `layer5_begin`, `take_manifest`,
//! `take_policy`, `take_snapshot`, `pin`, `take_record` and `take_certificate`. The reader of
//! `layer5` verifies them, and the engine gives the state machine what it holds: who runs each
//! centre and which are in use, the policy table, and for a pinned site its identity key, its
//! policy and its online keys. A caller that reads layer 5 itself may still hand those in
//! (`pair_begin`, `device_mut`), for as long as it begins no reader here.
//!
//! **Random bytes.** Every call that may build a message takes `random`: `RANDOM_LEN` bytes
//! from the system's generator, fresh for each call. The engine never uses a byte twice.

use minicrypt_core::kdf;
use minicrypt_core::structs::{channel, ComponentReply, ComponentRequest, QrEntries, QrPayload, Wire};
use minicrypt_core::wire::{Reader, Writer};

use crate::layer1::{Observed, TicketGrant};
use crate::layer2::{HybridSecrets, OnlineKey, SiteInput};
use crate::layer3::{OpenAttempt, Received, Session, Which};
use crate::layer5::{self, Accepted, Alarm, Check, PinReport};
use crate::policy::{SitePolicy, FEDERATED, TRUSTED};
use crate::state::Device;
use crate::Refused;

/// How many random bytes each call takes. The most one call uses is 128: a nonce and the two
/// secrets of the hybrid exchange.
pub const RANDOM_LEN: usize = 160;

/// The path of the one URL each party serves (the HTTP profile, section 3).
pub const PATH: &str = "/.well-known/minicrypt";

/// The media type of every request and response body (the HTTP profile, section 3).
pub const MEDIA_TYPE: &str = "application/vnd.minicrypt";

const MAGIC: &[u8; 4] = b"MCEN";
const VERSION: u8 = 4;

/// The centres a device is with: an account at each, and no retirement stored. 6.8: a device
/// "treats the account as closed from then on".
fn associations(dev: &Device) -> Vec<u16> {
    dev.centre_ids().into_iter().filter(|c| !dev.retiring(*c)).collect()
}

/// How many repeats a flow makes before the engine gives up, unless the caller sets another
/// number (7.7: "Every repeat is bounded").
pub const REPEAT_LIMIT: u32 = 16;

/// One POST, as the HTTP profile has it: `body` to `url`, with the media type `MEDIA_TYPE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub url: String,
    pub body: Vec<u8>,
    /// These bytes, or a request to the same end, went out before and got no usable answer.
    /// The caller waits before it sends. The engine counts these, and gives up at its limit.
    pub resend: bool,
}

/// What came back from a POST.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Incoming {
    /// The body of a response with status 200 and the media type `MEDIA_TYPE`, as it came.
    /// It may be empty.
    Reply(Vec<u8>),
    /// Anything else: see "Silence" at the top of this file.
    Nothing,
}

/// What a flow ended with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// 6.4: the association exists, and one exchange has completed.
    Enrolled {
        centre_id: u16,
        account_id: [u8; 16],
        /// The centre's claim for this leg.
        level: u8,
        /// 6.5: `r`, to show the owner once with `account_id`. The engine keeps it until
        /// `revocation_secret_shown` is called.
        revocation_secret: Option<[u8; 32]>,
        /// The key-exchange identifier (5.9) in the record of the component this enrolment
        /// used, as the centre recorded it and the device checked it against what it saw
        /// itself (6.4). 255: the component did not come over a network.
        kex: u8,
    },
    /// 7.5: the pairing exists, and the first advance has been tried. 8.3: if the site answered
    /// it with generation 0, "the pairing is made all the same", and each later sign-in tries
    /// the advance once more.
    ///
    /// `received`, here and in the three outcomes below: the data that came with the site's
    /// state records. The HTTP profile, 6.1: a response "holds what those records are answered
    /// with, a state record for each advance or refresh among them, and any data the site has
    /// waiting for that session". It is in the order it came. Empty records are left out (6.3).
    Paired { site_id: [u8; 16], pairing_id: [u8; 16], profile: u8, mode: u8, level: u8, below_floor: bool, received: Vec<Vec<u8>> },
    /// 8.2: a session is open. `send_begin`, `advance_begin` and `close` use it.
    SignedIn {
        site_id: [u8; 16],
        generation: u64,
        /// 8.7: for the site's sign-in to sign or MAC.
        channel_binding: [u8; 32],
        level: u8,
        /// 9.5: the pairing is below its floor, and the app MUST warn before anything
        /// sensitive is sent.
        below_floor: bool,
        /// What came with the answer to the one advance of a session at generation 0 (8.3).
        received: Vec<Vec<u8>>,
    },
    /// The data the site answered with. Empty records are left out (the HTTP profile, 6.3).
    Received(Vec<Vec<u8>>),
    /// 8.3: the site has advanced, and the device has adopted the next key.
    Advanced { generation: u64, received: Vec<Vec<u8>> },
    /// 8.4: the site committed the refresh, and the device has adopted its key, appended `AR'`
    /// to the history and stored the refresh's policy.
    Refreshed { site_id: [u8; 16], generation: u64, profile: u8, level: u8, below_floor: bool, received: Vec<Vec<u8>> },
}

/// Why a call or a flow failed. Nothing here is sent to a peer (5.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Another flow is in progress. `handle` it to its end, or `cancel` it.
    Busy,
    /// `handle` or `resume` was called with no flow in progress.
    NothingToDo,
    /// Something the caller passed is not usable. The text says what.
    Input(&'static str),
    /// The stored state does not read back.
    Stored(&'static str),
    /// The device has no association with a centre it would need.
    NoCentre,
    /// No centre gave a ticket for the site. Each centre asked, with the status it gave (12.6).
    NoTickets(Vec<(u16, u8)>),
    /// A centre answered a request with a refusal status (12.6), which is final.
    Status { centre_id: u16, status: u8 },
    /// The device has no pairing with the site.
    NoPairing,
    /// No session is open.
    NoSession,
    /// The reply to a record was lost or unusable, and the session is abandoned (the HTTP
    /// profile, 6.4). Sign in again: the new session shows what the site holds.
    SessionLost,
    /// 7.7: the flow has repeated as often as its limit allows, with no usable answer. The
    /// caller tells the owner. A stored flow stays, for `resume` or `cancel`.
    GaveUp,
    /// 8.3: the site answered this session's advance with generation 0. The device tries once
    /// in each session, "and no more than once". The session stands.
    AdvanceTried,
    /// 8.4: the site did not commit the refresh. Where the engine could, it gave the refresh
    /// up with an advance, and nothing is pending. In a session at generation 0 it could not
    /// (8.3: one advance in a session), and the refresh stays pending until the next sign-in,
    /// whose advance gives it up.
    RefreshNotMade,
    /// The engine holds no reader of layer 5: `layer5_begin` gives it one.
    NoManifest,
    /// The device's own state machine refused.
    Refused(Refused),
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Reason {}

impl From<Refused> for Reason {
    fn from(e: Refused) -> Self {
        match e {
            Refused::Stored(what) => Reason::Stored(what),
            e => Reason::Refused(e),
        }
    }
}

/// What to do next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    Send(Outgoing),
    Done(Outcome),
    Failed(Reason),
}

/// How an enrolment code is to be used, where the default does not fit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnrolOptions {
    /// Which centre of the code this enrolment is for. Needed when the code holds seeds for
    /// more than one centre: each is a separate enrolment, at that centre's own URL.
    pub centre_id: Option<u16>,
    /// What the device observed of how the code reached it (6.4). The default is an optical
    /// code shown just in time, or a transfer if the payload is flagged as one.
    /// The centre refuses an activation whose values differ from its own. A code is never a
    /// network component (6.2): see `enrol_network_begin`.
    pub observed: Option<Observed>,
    /// 6.3: the caller has checked the introducer of this component. Until that check is
    /// made the component counts for nothing, and the device refuses a ticket whose claim
    /// rests on it (7.3). The check needs a certificate chain, which is layer 5's.
    pub introducer_checked: bool,
}

/// What a device needs to know of a site to pair with it, beside the pinned identity. All of
/// it comes from layer 5: the caller fetches the site's record and its online key
/// certificates, and checks them under the pin (10.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairTerms {
    /// The site's published policy (7.1), from its record.
    pub site: SitePolicy,
    /// The version of the site's record that `site` was taken from. 7.3: a ticket response
    /// that names a later one stops the pairing, with `Refused::RecordVersion`. The caller
    /// then fetches the record and pairs again.
    pub record_version: u32,
    /// The site's online keys, whose certificates the caller has verified against the pinned
    /// identity key (7.2). A response is refused unless one of them signed it.
    pub online_keys: Vec<OnlineKey>,
    /// Hybrid mode (4.4), the default. False asks for symmetric-only.
    pub hybrid: bool,
    /// The profile to pair under. `None` is the default of 7.1, worked out when the pairing
    /// starts: F if the device's associations are with two or more operators, as the manifest
    /// held names them, and T otherwise. Under T one ticket is used, the first that is left.
    pub profile: Option<u8>,
    /// The centres to ask for tickets, at most four. Empty: every centre the device is with.
    pub centres: Vec<u16>,
}

impl Default for PairTerms {
    fn default() -> Self {
        PairTerms { site: SitePolicy::default(), record_version: 0, online_keys: Vec::new(), hybrid: true, profile: None, centres: Vec::new() }
    }
}

/// How to pair with a site the device has pinned (`Engine::pin`). The identity key, the
/// site's policy, the version of its record and its online keys are the reader's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedTerms {
    /// Hybrid mode (4.4), the default. False asks for symmetric-only.
    pub hybrid: bool,
    /// As `PairTerms::profile`. 10.8: "A first contact under profile F (section 7.5) needs a
    /// pin made on those terms."
    pub profile: Option<u8>,
    /// The centres to ask for tickets, at most four. Empty: every centre the device is with.
    pub centres: Vec<u16>,
}

impl Default for PinnedTerms {
    fn default() -> Self {
        PinnedTerms { hybrid: true, profile: None, centres: Vec::new() }
    }
}

/// How to refresh a pairing (8.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RefreshTerms {
    /// The profile of the refresh. `None` is the profile the pairing holds. 8.4: a site
    /// refuses a request that lowers it, and "moving from profile T to F" is what a refresh
    /// is for.
    pub profile: Option<u8>,
    /// The centres to ask for tickets, at most four. Empty: every centre the device is with.
    pub centres: Vec<u16>,
}

/// One centre the device is with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentreInfo {
    pub centre_id: u16,
    pub url: String,
    pub account_id: [u8; 16],
    /// How many exchanges have completed.
    pub exchanges: u64,
    /// The centre's claim for this leg, from its latest response.
    pub level: u8,
    pub components: usize,
    /// How many components have had their introducer checked (6.3).
    pub components_checked: usize,
    /// 6.5: the revocation secret has not been shown to the owner yet.
    pub revocation_secret_to_show: bool,
    /// 6.5: a rotate was answered by a response not as listed, and "this account may not
    /// close on its secret, until a later rotate is answered as listed". The app tells the
    /// owner.
    pub revocation_in_doubt: bool,
    /// 6.6: an add was answered by a response not as listed, and no response has opened
    /// since. The app tells the owner, "and a new enrolment replaces the account":
    /// `enrol_begin` and `enrol_network_begin` take one for this centre.
    pub account_in_doubt: bool,
}

/// One site the device is paired with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteInfo {
    pub site_id: [u8; 16],
    pub service_name: String,
    pub url: String,
    pub pairing_id: [u8; 16],
    pub identity_hash: [u8; 32],
    pub generation: u64,
    /// 7.5: false until the device has verified a session record from the site.
    pub active: bool,
    pub profile: u8,
    pub mode: u8,
    pub min_assurance: u8,
    /// How many assurance records the history holds.
    pub records: usize,
    pub refresh_pending: bool,
}

/// 6.9: a URL as a service name and the one URL to post to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    /// `host [ ":" port ]`, lower case, the port left out when it is 443.
    pub service_name: String,
    pub url: String,
}

impl Endpoint {
    /// Reads `https://host[:port]` or `http://host[:port]`, with no path or with `PATH`.
    ///
    /// 6.9: the host is lower-case ASCII, and a trailing dot is removed. An internationalised
    /// name must arrive as A-labels: the conversion is not done here, and a host that is not
    /// ASCII is refused rather than hashed as it stands.
    pub fn parse(url: &str) -> Result<Endpoint, Reason> {
        let (scheme, rest) = url.trim().split_once("://").ok_or(Reason::Input("a URL begins with https:// or http://"))?;
        let scheme = scheme.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(Reason::Input("a URL begins with https:// or http://"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => rest.split_at(i),
            None => (rest, ""),
        };
        if !(path.is_empty() || path == "/" || path == PATH) {
            return Err(Reason::Input("a party serves one URL, /.well-known/minicrypt"));
        }
        if authority.is_empty() || !authority.is_ascii() {
            return Err(Reason::Input("the host must be ASCII: convert an internationalised name to A-labels"));
        }
        // A name in the DNS is at most 253 bytes. The stored state gives a URL a length of two
        // bytes, and a longer one must never reach it.
        if authority.len() > 255 {
            return Err(Reason::Input("the host is too long"));
        }
        if authority.contains(['@', '?', '#', ' ']) {
            return Err(Reason::Input("the host"));
        }
        // An IPv6 literal keeps its brackets, and its colons are not the port's.
        let split = if authority.starts_with('[') { authority.find("]:").map(|i| i + 1) } else { authority.rfind(':') };
        let (host, port) = match split {
            Some(i) => (authority.get(..i).unwrap_or(""), authority.get(i + 1..)),
            None => (authority, None),
        };
        let host = host.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        if host.is_empty() || host.ends_with('.') {
            return Err(Reason::Input("the host"));
        }
        let port: u16 = match port {
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().map_err(|_| Reason::Input("the port"))?,
            Some(_) => return Err(Reason::Input("the port")),
            None if scheme == "https" => 443,
            None => 80,
        };
        let service_name = if port == 443 { host.to_string() } else { format!("{host}:{port}") };
        // The URL names the port unless it is the scheme's own.
        let default = if scheme == "https" { 443 } else { 80 };
        let at = if port == default { host.to_string() } else { format!("{host}:{port}") };
        Ok(Endpoint { service_name, url: format!("{scheme}://{at}{PATH}") })
    }

    /// `site_id = H("MC1 site" || service_name)[0..16]` (6.9).
    pub fn site_id(&self) -> [u8; 16] {
        kdf::site_id(&self.service_name)
    }
}

/// Reads an enrolment code: the `QrPayload` as text, as 12.4 has it, "and nothing around it"
/// (the HTTP profile, section 7.3). That is base64url without padding and no other character,
/// white space included. It says nothing of where its centres are, which is configuration,
/// so the caller says.
pub fn read_code(code: &str) -> Result<QrPayload, Reason> {
    // 12.4: "A reader refuses any other character, and any text that does not decode to a
    // whole payload", and "MUST verify" the check. The core's reader does all three.
    QrPayload::from_text(code).map_err(|_| Reason::Input("the enrolment code is damaged or is not one"))
}

/// A link that names a centre, read (the HTTP profile, section 7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CentreLink {
    pub centre_id: u16,
    /// The one URL to post to: the link's origin, and `PATH`.
    pub url: String,
}

/// Reads a link that names a centre (the HTTP profile, section 7.3):
///
/// ```text
/// minicrypt:centre?v=1&u=<origin>&c=<centre_id>
/// ```
///
/// It carries no secret, and nothing signs it. This is the reader alone, and a device does
/// more before it opens a link: the three guards of 7.3 are `Engine::link_offer`, and an app
/// opens a link through that.
pub fn read_centre_link(link: &str) -> Result<CentreLink, Reason> {
    read_link(link, false)
}

/// As `read_centre_link`, for a reader that runs under the development setting of section 4.1
/// of the HTTP profile: "Under the development setting of section 4.1, a reader MAY take an
/// `http` origin at the loopback address." The address is written as one: `127.0.0.1` or
/// another of 127.0.0.0/8, or `[::1]`. A name is not an address, `localhost` included.
///
/// "A party that runs with the setting on does not conform to this profile." It is off unless
/// the caller calls this, and nothing stores it.
pub fn read_centre_link_development(link: &str) -> Result<CentreLink, Reason> {
    read_link(link, true)
}

/// Whether a URL of `Endpoint::parse` is `http` at the loopback address, written as an address.
fn plain_loopback(url: &str) -> bool {
    let Some(authority) = url.strip_prefix("http://").and_then(|rest| rest.strip_suffix(PATH)) else { return false };
    if let Some(v6) = authority.strip_prefix('[') {
        // After the bracket comes the port, or nothing.
        return v6.split_once(']').is_some_and(|(host, port)| (port.is_empty() || port.starts_with(':')) && host.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a.is_loopback()));
    }
    let host = authority.split_once(':').map_or(authority, |(host, _)| host);
    host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_loopback())
}

/// The HTTP profile, 7.3: "The host is a name of letters, digits, hyphens and dots, or an
/// address in brackets. The port is 1 to 65535." What stands in brackets is an IPv6 address.
fn host_and_port(authority: &str) -> bool {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((address, after)) if address.parse::<std::net::Ipv6Addr>().is_ok() => match after.strip_prefix(':') {
                Some(port) => (None, Some(port)),
                None if after.is_empty() => (None, None),
                None => return false,
            },
            _ => return false,
        },
        None => match authority.split_once(':') {
            Some((host, port)) => (Some(host), Some(port)),
            None => (Some(authority), None),
        },
    };
    if host.is_some_and(|h| h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')) {
        return false;
    }
    port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p != 0))
}

fn read_link(link: &str, development: bool) -> Result<CentreLink, Reason> {
    const NOT_ONE: Reason = Reason::Input("not a link that names a centre");
    // "A reader refuses a link with anything before or after it, white space included". No
    // link holds white space, so none is taken anywhere.
    if link.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(NOT_ONE);
    }
    let query = link.strip_prefix("minicrypt:centre?").ok_or(NOT_ONE)?;
    let (mut v, mut u, mut c) = (None, None, None);
    let mut others: Vec<&str> = Vec::new();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        // "So is one with no name, as two `&` together or one at the end would make."
        if key.is_empty() {
            return Err(NOT_ONE);
        }
        let slot = match key {
            "v" => &mut v,
            "u" => &mut u,
            "c" => &mut c,
            // "A parameter given twice is refused, one the reader does not know included."
            // "One it does not know, given once, is ignored." A name is taken as written.
            _ if others.contains(&key) => return Err(NOT_ONE),
            _ => {
                others.push(key);
                continue;
            }
        };
        if slot.replace(value).is_some() {
            return Err(NOT_ONE);
        }
    }
    // "`v`: 1. A reader refuses any other value."
    if v != Some("1") {
        return Err(Reason::Input("a link of a version this device does not read"));
    }
    // "`u`: the centre's origin, percent-encoded (RFC 3986)". "The origin is `https://`, a
    // host and an optional port. It has no path and no slash at its end." "In `u` a `+` is a
    // plus sign."
    let origin = percent_decode(u.ok_or(NOT_ONE)?).ok_or(NOT_ONE)?;
    let (scheme, rest) = origin.split_once("://").ok_or(NOT_ONE)?;
    // A path, a slash at the end and white space are no part of a host or a port.
    if !host_and_port(rest) {
        return Err(NOT_ONE);
    }
    let url = Endpoint::parse(&origin).map_err(|_| NOT_ONE)?.url;
    // "A reader refuses ... one whose origin is not as the table has it." The scheme is as
    // written, in lower case. The one other origin is the development setting's.
    if scheme != "https" && !(development && scheme == "http" && plain_loopback(&url)) {
        return Err(NOT_ONE);
    }
    // "`c`: the `centre_id`, 0 to 65535, in decimal with no leading zero". "`v` and `c` are
    // digits and are not percent-encoded."
    let c = c.ok_or(NOT_ONE)?;
    if c.is_empty() || !c.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NOT_ONE);
    }
    if c.len() > 1 && c.starts_with('0') {
        return Err(NOT_ONE);
    }
    let centre_id = c.parse::<u16>().map_err(|_| NOT_ONE)?;
    Ok(CentreLink { centre_id, url })
}

/// What a link that names a centre asks of this device, for its owner to see. The HTTP
/// profile, 7.3: "before it enrols, the device shows its owner the origin and the centre's
/// number, and goes on only if the owner agrees." `Engine::link_offer` makes one, and the
/// other two guards have passed when it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkOffer {
    centre_id: u16,
    url: String,
    kept: bool,
}

impl LinkOffer {
    /// The centre's number.
    pub fn centre_id(&self) -> u16 {
        self.centre_id
    }

    /// The origin the device would reach that centre at: the scheme, the host, and the port
    /// unless it is the scheme's own.
    pub fn origin(&self) -> &str {
        self.url.strip_suffix(PATH).unwrap_or(&self.url)
    }

    /// The device has an account at this centre, and the link names another origin than the
    /// one it has. "The device keeps the origin it has": `origin` is that one, and the link's
    /// is not used.
    pub fn kept(&self) -> bool {
        self.kept
    }

    /// The owner has seen the origin and the number, and agrees. Nothing else makes an
    /// `AgreedLink`, and the engine enrols from nothing else that came from a link.
    pub fn agree(self) -> AgreedLink {
        AgreedLink { centre_id: self.centre_id, url: self.url }
    }
}

/// A link that names a centre, which the owner agreed to (`LinkOffer::agree`).
#[derive(Debug, PartialEq, Eq)]
pub struct AgreedLink {
    centre_id: u16,
    url: String,
}

impl AgreedLink {
    pub fn centre_id(&self) -> u16 {
        self.centre_id
    }

    /// The one URL to send the `ComponentRequest` to, over a connection of the caller's own.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The `ComponentRequest` to send there (6.2).
    pub fn request(&self) -> Result<Vec<u8>, Reason> {
        Engine::component_request(self.centre_id)
    }
}

/// The key-exchange identifier (5.9) of a TLS connection, by the table of section 4.1 of the
/// HTTP profile. `tls13` says whether the connection is TLS 1.3. `group` is the group of the
/// handshake that made the connection's keys, by its number in the IANA registry of TLS
/// supported groups, as the caller's own TLS library reports it.
///
/// `None`: the caller cannot learn the exchange. "A party that cannot learn the group neither
/// asks for a component on that connection nor issues one."
pub fn tls_kex(tls13: bool, group: Option<u16>) -> Option<u8> {
    // "Any version of TLS before 1.3": 0, whatever the group.
    if !tls13 {
        return Some(0);
    }
    // "The table is by code point, so that both ends of a connection place a group alike. The
    // code points are those of the registry as it stood on 29 November 2026."
    Some(match group? {
        // "23 to 33, 41, and 256 to 260: a classical group alone, such as `secp256r1` (23)
        // and `x25519` (29)."
        23..=33 | 41 | 256..=260 => 0,
        // "4587 `SecP256r1MLKEM768`, 4588 `X25519MLKEM768`, 4589 `SecP384r1MLKEM1024`, 4590
        // `curveSM2MLKEM768`, 4591 `MLKEM1024X448`".
        4587..=4591 => 1,
        // "513 `MLKEM768`, 514 `MLKEM1024`". "ML-KEM-512, alone or in a hybrid, is 15": 512,
        // 4585 and 4586.
        513 | 514 => 2,
        // "Any other code point". "A group registered later is 15 until a later draft places
        // it."
        _ => 15,
    })
}

/// The value of a parameter: `%XX` is a byte, and every other character is itself.
fn percent_decode(text: &str) -> Option<String> {
    let nib = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let (b, mut out, mut i) = (text.as_bytes(), Vec::new(), 0);
    while let Some(&c) = b.get(i) {
        match c {
            b'%' => {
                out.push(nib(*b.get(i + 1)?)? << 4 | nib(*b.get(i + 2)?)?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// What the engine keeps of a site beside the pairing: where it is, and what the caller read
/// of it from layer 5.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SiteEntry {
    site_id: [u8; 16],
    service_name: String,
    url: String,
    identity_hash: [u8; 32],
    policy: SitePolicy,
    record_version: u32,
    online_keys: Vec<OnlineKey>,
    /// The site is pinned by the reader of layer 5, and the four fields above are read from
    /// it whenever they are used.
    pinned: bool,
}

/// A flow that survives a restart: its requests are stored, and are sent again.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Enrol { centre_id: u16, enrol_id: [u8; 16], checked: bool },
    Pair {
        site_id: [u8; 16],
        hybrid: bool,
        /// The profile asked for: the owner's, or the default of 7.1, worked out at the start.
        profile: u8,
        bind: [u8; 32],
        centres: Vec<u16>,
        /// The index of the centre being asked. Equal to the length once all have answered.
        asked: usize,
        /// The request outstanding at that centre is an earlier one, left by a flow that was
        /// cancelled. 6.8: it is completed first, and its answer is not used.
        draining: bool,
        grants: Vec<TicketGrant>,
        statuses: Vec<(u16, u8)>,
        /// The flow is a refresh of the pairing (8.4), and not a first contact. The number is
        /// how many assurance records the history held when it began: one more says that the
        /// refresh was adopted.
        refresh: Option<u32>,
    },
}

/// What a session in memory is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Goal {
    /// Step 7 of 7.5: advance as the first act of the first session.
    FirstAdvance,
    SignIn,
    Data,
    Advance,
    /// 8.4: send the pending refresh, and see what the site holds.
    Refresh,
    /// 8.4, "Giving up a refresh": the site did not commit it, and the device advances.
    GiveUp,
}

/// A session, or the attempt to open one. In memory only.
struct Live {
    site_id: [u8; 16],
    goal: Goal,
    /// How many candidates have been tried since the last session.
    tried: usize,
    /// How many sessions of this flow ended without what they were opened for.
    rounds: u32,
    /// 8.3: the advance that a session at generation 0 tries once is out.
    first_advance: bool,
    attempt: Option<OpenAttempt>,
    session: Option<Session>,
    /// A record is out, and its answer has not come.
    waiting: bool,
    /// Data the site sent that no outcome has carried yet: it came with a state record, in a
    /// step of a flow that went on (the HTTP profile, 6.1). The next outcome of the flow
    /// carries it, before what comes then.
    held: Vec<Vec<u8>>,
}

/// The device, the addresses it knows, and the flow in progress.
pub struct Engine {
    dev: Device,
    centres: Vec<(u16, String)>,
    sites: Vec<SiteEntry>,
    /// The reader of layer 5, once `layer5_begin` has given it the pinned manifest.
    reader: Option<layer5::Reader>,
    op: Option<Op>,
    live: Option<Live>,
    last_refusal: Option<Refused>,
    /// 7.7: how many repeats the flow in progress has made, and how many it may make.
    repeats: u32,
    repeat_limit: u32,
}

fn take<const N: usize>(random: &mut &[u8]) -> Result<[u8; N], Reason> {
    let (head, rest) = random.split_at_checked(N).ok_or(Reason::Input("too few random bytes"))?;
    *random = rest;
    head.try_into().map_err(|_| Reason::Input("too few random bytes"))
}

fn text(r: &mut Reader) -> Result<String, Refused> {
    String::from_utf8(r.bytes16(2048)?.0).map_err(|_| Refused::Stored("text"))
}

/// Splits a response body into the records it holds (the HTTP profile, 6.1). A record gives
/// its own length (12.8): a 30-byte head, then a u16 and that many sealed bytes.
fn records(body: &[u8]) -> Option<Vec<&[u8]>> {
    let (mut out, mut rest) = (Vec::new(), body);
    while !rest.is_empty() {
        let n = usize::from(u16::from_be_bytes([*rest.get(30)?, *rest.get(31)?]));
        let (one, more) = rest.split_at_checked(32 + n)?;
        out.push(one);
        rest = more;
    }
    Some(out)
}

impl Engine {
    /// Opens the engine from its stored state, or new on first run.
    pub fn open(state: Option<&[u8]>) -> Result<Engine, Reason> {
        let Some(bytes) = state else {
            return Ok(Engine { dev: Device::new(), centres: Vec::new(), sites: Vec::new(), reader: None, op: None, live: None, last_refusal: None, repeats: 0, repeat_limit: REPEAT_LIMIT });
        };
        Self::read(bytes).map_err(|e| match e {
            Refused::Stored(what) | Refused::Malformed(what) => Reason::Stored(what),
            _ => Reason::Stored("state"),
        })
    }

    /// The whole persistent state, to store atomically. It holds every secret of the device:
    /// keep it where the platform keeps secrets, and out of backups (6.7).
    pub fn state(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.put(MAGIC);
        w.u8(VERSION);
        w.bytes32(&self.dev.to_bytes());
        w.u32(self.centres.len() as u32);
        for (id, url) in &self.centres {
            w.u16(*id);
            w.bytes16(url.as_bytes());
        }
        w.u32(self.sites.len() as u32);
        for s in &self.sites {
            w.put(s.site_id);
            w.bytes16(s.service_name.as_bytes());
            w.bytes16(s.url.as_bytes());
            w.put(s.identity_hash);
            write_site_policy(&mut w, &s.policy);
            w.u32(s.record_version);
            w.u8(s.online_keys.len() as u8);
            for k in &s.online_keys {
                w.put(k.cert_id);
                w.u8(k.sig_alg);
                w.bytes16(&k.public_key);
            }
            w.u8(u8::from(s.pinned));
        }
        w.u8(u8::from(self.reader.is_some()));
        if let Some(reader) = &self.reader {
            w.bytes32(&reader.to_bytes());
        }
        match &self.op {
            None => w.u8(0),
            Some(Op::Enrol { centre_id, enrol_id, checked }) => {
                w.u8(1);
                w.u16(*centre_id);
                w.put(*enrol_id);
                w.u8(u8::from(*checked));
            }
            Some(Op::Pair { site_id, hybrid, profile, bind, centres, asked, draining, grants, statuses, refresh }) => {
                w.u8(2);
                w.put(*site_id);
                w.u8(u8::from(*hybrid));
                w.u8(*profile);
                w.put(*bind);
                w.u8(centres.len() as u8);
                for c in centres {
                    w.u16(*c);
                }
                w.u8(*asked as u8);
                w.u8(u8::from(*draining));
                w.u8(grants.len() as u8);
                for g in grants {
                    w.bytes32(&g.to_bytes());
                }
                w.u8(statuses.len() as u8);
                for (c, s) in statuses {
                    w.u16(*c);
                    w.u8(*s);
                }
                w.u8(u8::from(refresh.is_some()));
                if let Some(records) = refresh {
                    w.u32(*records);
                }
            }
        }
        w.0
    }

    fn read(b: &[u8]) -> Result<Engine, Refused> {
        let flag = |x: u8| match x {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Refused::Stored("flag")),
        };
        let mut r = Reader::new(b);
        if r.take(4)? != MAGIC {
            return Err(Refused::Stored("not an engine state"));
        }
        if r.u8()? != VERSION {
            return Err(Refused::Stored("version"));
        }
        let dev = Device::from_bytes(&r.bytes32((1 << 26) + 64)?.0)?;
        let mut centres = Vec::new();
        for _ in 0..r.u32()? {
            centres.push((r.u16()?, text(&mut r)?));
        }
        let mut sites = Vec::new();
        for _ in 0..r.u32()? {
            let (site_id, service_name, url, identity_hash) = (r.arr::<16>()?.0, text(&mut r)?, text(&mut r)?, r.arr::<32>()?.0);
            let policy = read_site_policy(&mut r)?;
            let record_version = r.u32()?;
            let mut online_keys = Vec::new();
            for _ in 0..r.u8()? {
                online_keys.push(OnlineKey { cert_id: r.arr::<16>()?.0, sig_alg: r.u8()?, public_key: r.bytes16(64)?.0 });
            }
            sites.push(SiteEntry { site_id, service_name, url, identity_hash, policy, record_version, online_keys, pinned: flag(r.u8()?)? });
        }
        let reader = if flag(r.u8()?)? { Some(layer5::Reader::from_bytes(&r.bytes32(1 << 26)?.0)?) } else { None };
        let op = match r.u8()? {
            0 => None,
            1 => Some(Op::Enrol { centre_id: r.u16()?, enrol_id: r.arr::<16>()?.0, checked: flag(r.u8()?)? }),
            2 => {
                let (site_id, hybrid) = (r.arr::<16>()?.0, flag(r.u8()?)?);
                let profile = match r.u8()? {
                    p @ (FEDERATED | TRUSTED) => p,
                    _ => return Err(Refused::Stored("profile")),
                };
                let bind = r.arr::<32>()?.0;
                let mut centres = Vec::new();
                for _ in 0..r.u8()? {
                    centres.push(r.u16()?);
                }
                let (asked, draining) = (usize::from(r.u8()?), flag(r.u8()?)?);
                let mut grants = Vec::new();
                for _ in 0..r.u8()? {
                    grants.push(TicketGrant::from_bytes(&r.bytes32(1 << 21)?.0)?);
                }
                let mut statuses = Vec::new();
                for _ in 0..r.u8()? {
                    statuses.push((r.u16()?, r.u8()?));
                }
                let refresh = if flag(r.u8()?)? { Some(r.u32()?) } else { None };
                if asked > centres.len() || (refresh.is_some() && hybrid) {
                    return Err(Refused::Stored("flow"));
                }
                Some(Op::Pair { site_id, hybrid, profile, bind, centres, asked, draining, grants, statuses, refresh })
            }
            _ => return Err(Refused::Stored("flow")),
        };
        r.end()?;
        Ok(Engine { dev, centres, sites, reader, op, live: None, last_refusal: None, repeats: 0, repeat_limit: REPEAT_LIMIT })
    }

    // ---------------------------------------------------------------- views

    /// The state machine itself, for what this facade does not wrap: the device's own policy,
    /// the policy table and the operators of layer 5, a refresh, a rotated revocation secret,
    /// a transfer, a retirement.
    pub fn device(&self) -> &Device {
        &self.dev
    }

    /// As `device`, to change it. Store `state()` afterwards.
    pub fn device_mut(&mut self) -> &mut Device {
        &mut self.dev
    }

    /// Why the last reply was not used, if it was not. For logs on this machine: nothing of
    /// it may reach a peer (5.10).
    pub fn last_refusal(&self) -> Option<Refused> {
        self.last_refusal
    }

    /// 7.7: how many repeats a flow may make before the engine gives up. Not stored: a caller
    /// that wants another number than `REPEAT_LIMIT` sets it after `open`.
    pub fn set_repeat_limit(&mut self, limit: u32) {
        self.repeat_limit = limit;
    }

    /// Whether a flow is in progress.
    pub fn busy(&self) -> bool {
        self.op.is_some() || self.live.as_ref().is_some_and(|l| l.attempt.is_some() || l.waiting)
    }

    pub fn centres(&self) -> Vec<CentreInfo> {
        let mut out = Vec::new();
        for centre_id in self.dev.centre_ids() {
            let (Ok((account_id, exchanges)), Ok(claim), Ok(comps)) = (self.dev.account(centre_id), self.dev.claim(centre_id), self.dev.components(centre_id)) else { continue };
            out.push(CentreInfo {
                centre_id,
                url: self.centre_url(centre_id).unwrap_or_default(),
                account_id,
                exchanges,
                level: claim.level,
                components: comps.len(),
                components_checked: comps.iter().filter(|c| c.verified).count(),
                revocation_secret_to_show: matches!(self.dev.revocation_secret(centre_id), Ok(Some(_))),
                revocation_in_doubt: self.dev.revocation_in_doubt(centre_id).unwrap_or(false),
                account_in_doubt: self.dev.account_in_doubt(centre_id).unwrap_or(false),
            });
        }
        out
    }

    pub fn sites(&self) -> Vec<SiteInfo> {
        let mut out = Vec::new();
        for site_id in self.dev.site_ids() {
            let Some(v) = self.dev.pairing_view(&site_id) else { continue };
            let entry = self.sites.iter().find(|s| s.site_id == site_id);
            out.push(SiteInfo {
                site_id,
                service_name: entry.map(|e| e.service_name.clone()).unwrap_or_default(),
                url: entry.map(|e| e.url.clone()).unwrap_or_default(),
                pairing_id: v.pairing_id,
                identity_hash: v.identity_hash,
                generation: v.generation,
                active: v.active,
                profile: v.policy.profile,
                mode: v.mode,
                min_assurance: v.policy.min_assurance,
                records: v.records,
                refresh_pending: v.refresh_pending,
            });
        }
        out
    }

    /// `A(pairing)` of 9.5 at `now`, and whether it is below the pairing's floor.
    pub fn assurance(&self, site_id: &[u8; 16], now: u64) -> Result<(u8, bool), Reason> {
        Ok(self.dev.assurance(site_id, now)?)
    }

    /// 6.5: the owner has the revocation secret, and the engine gives it out no more. The
    /// device keeps it with the account, for the revoke request of 6.6 (`revokes`).
    pub fn revocation_secret_shown(&mut self, centre_id: u16) -> Result<(), Reason> {
        let _ = self.dev.revocation_secret_shown(centre_id)?;
        Ok(())
    }

    /// 6.6: "Where a new enrolment does replace the account, the device then closes the old
    /// one with a revoke request (section 6.5), which needs no channel." Each revoke request
    /// that is still to be sent, to post to its centre. Empty unless an enrolment has
    /// replaced an account in doubt.
    ///
    /// The caller posts each one and gives the answer to `revoke_answered`. This is no flow:
    /// it can be done while one is in progress, and after a restart.
    pub fn revokes(&self) -> Vec<Outgoing> {
        self.dev.revoke_requests().into_iter().filter_map(|(centre_id, body)| Some(Outgoing { url: self.centre_url(centre_id)?, body, resend: false })).collect()
    }

    /// What came back from one of `revokes`. The HTTP profile, section 3: the response to a
    /// `RevokeRequest` is "Empty, always", and "The request may be sent again". An empty reply
    /// says the centre took the request in, and the engine drops it with the old account's
    /// secret. Returns whether it did. After anything else the request stays, to send again.
    ///
    /// "A centre answers every revoke request alike, with nothing" (6.5): no answer shows
    /// that the account closed.
    pub fn revoke_answered(&mut self, sent: &Outgoing, reply: &Incoming) -> bool {
        matches!(reply, Incoming::Reply(body) if body.is_empty()) && self.dev.revoke_sent(&sent.body).is_ok()
    }

    /// 6.3: the caller has checked, or no longer vouches for, the introducer of a component.
    pub fn set_introducer_checked(&mut self, centre_id: u16, enrol_id: &[u8; 16], checked: bool) -> Result<(), Reason> {
        let _ = self.dev.set_verified(centre_id, enrol_id, checked)?;
        Ok(())
    }

    /// 8.8: the owner removes a site. Also how an owner accepts a new identity key (7.2).
    pub fn remove_site(&mut self, site_id: &[u8; 16]) -> Result<(), Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let _ = self.dev.remove_pairing(site_id)?;
        self.sites.retain(|s| &s.site_id != site_id);
        self.live = None;
        Ok(())
    }

    /// What was kept of a site for a pairing that did not come about is dropped. An earlier
    /// pairing with the site keeps its entry.
    fn forget_unpaired(&mut self, site_id: &[u8; 16]) {
        if self.dev.pairing_view(site_id).is_none() {
            self.sites.retain(|s| &s.site_id != site_id);
        }
    }

    fn centre_url(&self, centre_id: u16) -> Option<String> {
        self.centres.iter().find(|(id, _)| *id == centre_id).map(|(_, url)| url.clone())
    }

    fn site_entry(&self, site_id: &[u8; 16]) -> Result<&SiteEntry, Reason> {
        self.sites.iter().find(|s| &s.site_id == site_id).ok_or(Reason::NoPairing)
    }

    fn to_centre(&self, centre_id: u16, body: &[u8], resend: bool) -> Result<Outgoing, Reason> {
        Ok(Outgoing { url: self.centre_url(centre_id).ok_or(Reason::NoCentre)?, body: body.to_vec(), resend })
    }

    fn to_site(&self, site_id: &[u8; 16], body: &[u8], resend: bool) -> Result<Outgoing, Reason> {
        Ok(Outgoing { url: self.site_entry(site_id)?.url.clone(), body: body.to_vec(), resend })
    }

    // ---------------------------------------------------------------- section 10: layer 5

    /// Gives the engine its reader of layer 5, beginning with `manifest`: the bytes of the
    /// `Manifest` that the software pins (10.3). With `hash`, the manifest must be the one
    /// pinned by that hash (12.10: `H` over all of its bytes).
    ///
    /// From then on the operators and the policy table of the state machine are the
    /// reader's. Calling it again with the manifest the reader began with changes nothing,
    /// and with any other is refused: a reader begins once.
    pub fn layer5_begin(&mut self, manifest: &[u8], hash: Option<&[u8; 64]>) -> Result<(), Reason> {
        let new = match hash {
            Some(hash) => layer5::Reader::with_hash(manifest, hash)?,
            None => layer5::Reader::new(manifest)?,
        };
        match &self.reader {
            Some(held) if held.began_with() == new.began_with() => Ok(()),
            Some(_) => Err(Reason::Refused(Refused::Layer5(Check::ManifestPinned))),
            None => {
                self.reader = Some(new);
                self.apply()
            }
        }
    }

    /// The reader of layer 5, if `layer5_begin` has been called: what it holds of the
    /// manifest, the policy table, each centre's snapshot and each pinned site.
    pub fn layer5(&self) -> Option<&layer5::Reader> {
        self.reader.as_ref()
    }

    /// What the reader holds goes to the state machine: who runs each centre and which
    /// centres are in use (7.5, check 6), and the policy table (9.5).
    fn apply(&mut self) -> Result<(), Reason> {
        let reader = self.reader.as_ref().ok_or(Reason::NoManifest)?;
        let (operators, table) = (reader.operators(), reader.table());
        if *self.dev.operators() != operators {
            let _ = self.dev.set_operators(operators)?;
        }
        if *self.dev.policy_table() != table {
            let _ = self.dev.set_policy_table(table)?;
        }
        Ok(())
    }

    /// Runs one call of the reader, and gives the state machine what the reader then holds.
    /// A call that refuses may still have changed the reader: it stops using a centre that
    /// showed two histories (10.3).
    fn read_layer5<T>(&mut self, f: impl FnOnce(&mut layer5::Reader) -> Result<T, Refused>) -> Result<T, Reason> {
        let result = f(self.reader.as_mut().ok_or(Reason::NoManifest)?);
        self.apply()?;
        Ok(result?)
    }

    /// 10.3: takes the next manifest, from the bytes of a `ManifestMessage`. Returns its
    /// version. Every snapshot held is dropped, and is fetched again.
    pub fn take_manifest(&mut self, message: &[u8]) -> Result<u32, Reason> {
        self.read_layer5(|r| r.accept_manifest(message))
    }

    /// 10.3: takes a newer policy table, from the bytes of a `PolicyMessage`. Returns its
    /// version.
    pub fn take_policy(&mut self, message: &[u8]) -> Result<u32, Reason> {
        self.read_layer5(|r| r.accept_policy(message))
    }

    /// 10.3: takes a centre's snapshot, from the bytes of a `SnapshotMessage`. With
    /// `need_witnesses`, only one that a quorum of witnesses signed.
    pub fn take_snapshot(&mut self, message: &[u8], now: u64, need_witnesses: bool) -> Result<Accepted, Reason> {
        self.read_layer5(|r| r.accept_snapshot(message, now, need_witnesses))
    }

    /// 7.2 and 10.8: pins the identity key of the site at `site_url`, under `profile`.
    /// `answers` holds each centre's `SiteAnswer` for the site, and `own` the `SignedRecord`
    /// the site itself served over certificate-authenticated TLS, if the caller could ask.
    /// See `layer5::Reader::pin`. The app shows the owner what the report says.
    pub fn pin(&mut self, site_url: &str, profile: u8, answers: &[(u16, &[u8])], own: Option<&[u8]>, now: u64) -> Result<PinReport, Reason> {
        let site_id = Endpoint::parse(site_url)?.site_id();
        self.read_layer5(|r| r.pin(&site_id, profile, answers, own, now))
    }

    /// 10.8: takes a newer record of a pinned site, from the bytes of a `SignedRecord`,
    /// wherever it came from. Returns its version.
    pub fn take_record(&mut self, signed: &[u8]) -> Result<u32, Reason> {
        self.read_layer5(|r| r.update(signed))
    }

    /// 5.5 and 10.8: keeps a certificate that the record of a pinned site lists, from the
    /// bytes of an `OnlineKeyCert`. Returns its `cert_id`.
    pub fn take_certificate(&mut self, site_id: &[u8; 16], certificate: &[u8]) -> Result<[u8; 16], Reason> {
        self.read_layer5(|r| r.certificate(site_id, certificate))
    }

    /// 10.3 and 10.8: what the owner must be told, and has not been. Each is given once.
    pub fn take_alarms(&mut self) -> Vec<Alarm> {
        self.reader.as_mut().map(layer5::Reader::take_alarms).unwrap_or_default()
    }

    /// 8.6: `Derive(PK_i, "MC1 wg psk", 32)`, the pre-shared key of a WireGuard peer, from the
    /// pair key of the generation the device is at. It changes with every advance and every
    /// refresh. Given for an active pairing only.
    pub fn wg_psk(&self, site_id: &[u8; 16]) -> Result<minicrypt_core::prim::Key, Reason> {
        if self.dev.pairing_view(site_id).is_none() {
            return Err(Reason::NoPairing);
        }
        Ok(self.dev.wg_psk(site_id)?)
    }

    /// What the state machine is told of a site: from the reader if the site is pinned there,
    /// and otherwise what the caller handed to `pair_begin`.
    fn site_input(&self, site_id: &[u8; 16]) -> Result<SiteInput, Reason> {
        let entry = self.site_entry(site_id)?;
        if entry.pinned {
            return Ok(self.reader.as_ref().ok_or(Reason::NoManifest)?.site_input(site_id)?);
        }
        Ok(SiteInput { site_id: *site_id, identity_hash: entry.identity_hash, policy: entry.policy, record_version: entry.record_version })
    }

    /// The online keys a response of the site may be signed by, at `now` (7.5, 10.8).
    fn site_keys(&self, site_id: &[u8; 16], now: u64) -> Result<Vec<OnlineKey>, Reason> {
        let entry = self.site_entry(site_id)?;
        if entry.pinned {
            return Ok(self.reader.as_ref().ok_or(Reason::NoManifest)?.online_keys(site_id, now));
        }
        Ok(entry.online_keys.clone())
    }

    // ---------------------------------------------------------------- 6.4: enrolment

    /// Starts an association with a centre from an enrolment code (`read_code`). Returns the
    /// `ActivateRequest` to post to the centre.
    ///
    /// `centre_url` says where the centre is. A code does not: "Where its centres are is
    /// configuration" (the HTTP profile, section 7.3).
    ///
    /// The code must hold a seed for one centre. For a code with more, use `enrol_begin_with`.
    pub fn enrol_begin(&mut self, centre_url: &str, code: &str, now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        self.enrol_begin_with(centre_url, code, EnrolOptions::default(), now, random)
    }

    pub fn enrol_begin_with(&mut self, centre_url: &str, code: &str, options: EnrolOptions, _now: u64, mut random: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let qr = read_code(code)?;
        let url = Endpoint::parse(centre_url)?.url;
        const SEVERAL: Reason = Reason::Input("the code is for several centres: name one");
        const NONE: Reason = Reason::Input("the code has no seed for that centre");
        // 6.7, step 4: a transfer payload says what its source supported at each centre, and
        // the new device keeps that beside the component's record.
        let (centre_id, seed, source) = match (&qr.entries, options.centre_id) {
            (QrEntries::Seeds(seeds), None) => match seeds.as_slice() {
                [one] => (one.centre_id, one.s.0, None),
                _ => return Err(SEVERAL),
            },
            (QrEntries::Seeds(seeds), Some(id)) => seeds.iter().find(|s| s.centre_id == id).map(|s| (s.centre_id, s.s.0, None)).ok_or(NONE)?,
            (QrEntries::Transfer(entries), None) => match entries.as_slice() {
                [one] => (one.centre_id, one.t.0, Some((one.level, one.kex_alts))),
                _ => return Err(SEVERAL),
            },
            (QrEntries::Transfer(entries), Some(id)) => entries.iter().find(|e| e.centre_id == id).map(|e| (e.centre_id, e.t.0, Some((e.level, e.kex_alts)))).ok_or(NONE)?,
        };
        let observed = options.observed.unwrap_or(if source.is_some() { Observed::TRANSFER } else { Observed::OPTICAL });
        // 6.2: "A seed that reached the device through another program's connection, a
        // browser's for one, is not a network component, and this draft defines no component
        // of that kind." A code is such a seed, whatever it or the caller says it is.
        if observed.channel == channel::NETWORK {
            return Err(Reason::Input("a seed from a code is not a network component"));
        }
        // A transfer payload is a transfer component. `activate_begin_from` refuses what the
        // old device said beside any other, so a caller that observed another channel is told.
        let (nonce, r) = (take(&mut random)?, take(&mut random)?);
        let request = self.dev.activate_begin_from(centre_id, qr.enrol_id.0, seed, observed, source, nonce, r)?.out;
        self.centres.retain(|(id, _)| *id != centre_id);
        self.centres.push((centre_id, url));
        self.repeats = 0;
        self.op = Some(Op::Enrol { centre_id, enrol_id: qr.enrol_id.0, checked: options.introducer_checked });
        self.to_centre(centre_id, &request, false)
    }

    /// Reads a link that names a centre and makes the first two of the three guards of
    /// section 7.3 of the HTTP profile. What it returns is for the owner to see, which is the
    /// third: "before it enrols, the device shows its owner the origin and the centre's
    /// number, and goes on only if the owner agrees." The caller shows both, and on a yes
    /// calls `LinkOffer::agree`, sends `AgreedLink::request` to `AgreedLink::url` over a TLS
    /// connection of its own, and hands the reply to `enrol_link_begin`.
    ///
    /// Nothing is stored and nothing is sent by this call.
    pub fn link_offer(&self, link: &str) -> Result<LinkOffer, Reason> {
        self.offer(read_link(link, false)?, false)
    }

    /// As `link_offer`, under the development setting of section 4.1 of the HTTP profile
    /// (`read_centre_link_development`). The three guards are the same.
    pub fn link_offer_development(&self, link: &str) -> Result<LinkOffer, Reason> {
        self.offer(read_link(link, true)?, true)
    }

    fn offer(&self, link: CentreLink, development: bool) -> Result<LinkOffer, Reason> {
        // The owner is not asked about an enrolment that could not begin.
        if self.busy() {
            return Err(Reason::Busy);
        }
        let (url, kept) = self.guard(link.centre_id, &link.url, development)?;
        Ok(LinkOffer { centre_id: link.centre_id, url, kept })
    }

    /// The first two guards of 7.3, for a link to `centre_id` at `url`. Returns where the
    /// device reaches that centre, and whether that is another place than the link's.
    fn guard(&self, centre_id: u16, url: &str, development: bool) -> Result<(String, bool), Reason> {
        // "A device refuses a link whose `c` is not an active centre of the manifest it
        // holds." A device that holds no manifest opens no link.
        if !self.dev.operators().active(centre_id) {
            return Err(Reason::Input("the link names no active centre of the manifest held"));
        }
        // "A link never changes where the device reaches a centre it already has an account
        // at: the device keeps the origin it has."
        let Ok(in_doubt) = self.dev.account_in_doubt(centre_id) else { return Ok((url.to_string(), false)) };
        // 3.2: a device holds one association per centre. 6.6: a new enrolment replaces an
        // account in doubt, and no other.
        if !in_doubt {
            return Err(Reason::Refused(Refused::State("an association with that centre exists")));
        }
        let held = self.centre_url(centre_id).ok_or(Reason::NoCentre)?;
        // The HTTP profile, section 4: a `ComponentRequest` goes over TLS, wherever the device
        // has reached the centre until now.
        if !(held.starts_with("https://") || (development && plain_loopback(&held))) {
            return Err(Reason::Input("a network component comes over TLS"));
        }
        let kept = held != url;
        Ok((held, kept))
    }

    /// Starts an association from a link the owner agreed to, with the `ComponentReply` the
    /// caller fetched from `agreed.url()` over its own connection. `kex` is the key-exchange
    /// identifier of that connection (`tls_kex`). Under the development setting the
    /// connection is plain, and the identifier is 15. Returns the `ActivateRequest`.
    ///
    /// The first two guards are made again here: the manifest held and the device's accounts
    /// may have changed since the owner was asked.
    pub fn enrol_link_begin(&mut self, agreed: &AgreedLink, reply: &[u8], kex: u8, _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        // Only the development reader gives a plain origin.
        let plain = !agreed.url.starts_with("https://");
        let (url, _) = self.guard(agreed.centre_id, &agreed.url, plain)?;
        if url != agreed.url {
            return Err(Reason::Input("the owner agreed to another origin for that centre"));
        }
        // 5.9: an identifier is 0 to 15. The HTTP profile, 4.1: a plain connection under the
        // development setting is recorded as 15.
        if kex > 15 || (plain && kex != 15) {
            return Err(Reason::Input("the key exchange of the connection"));
        }
        self.enrol_network(Endpoint::parse(&url)?, agreed.centre_id, reply, kex, random)
    }

    /// 6.2: the `ComponentRequest` for a network component, which the caller sends to the
    /// centre over its own TLS connection, and over no other (the HTTP profile, section 4).
    /// A link that names a centre says where (`link_offer`), and so does configuration.
    /// "A party that cannot learn the key exchange of a connection neither asks for a network
    /// component on it nor issues one": a caller whose TLS library does not report the group
    /// of the handshake does not call this.
    pub fn component_request(centre_id: u16) -> Result<Vec<u8>, Reason> {
        Ok(ComponentRequest { centre_id }.encode().map_err(Refused::from)?)
    }

    /// Starts an association from a network component (6.2): the `ComponentReply` the caller
    /// fetched itself, over its own TLS connection to the centre at `centre_url`. `kex` is the
    /// key-exchange identifier of that connection (5.9, and section 4.1 of the HTTP profile),
    /// which the caller took from its own TLS library. Returns the `ActivateRequest`.
    ///
    /// `centre_url` is configuration here. Where it came from a link, the call is
    /// `enrol_link_begin`, which makes the guards of a link.
    pub fn enrol_network_begin(&mut self, centre_url: &str, centre_id: u16, reply: &[u8], kex: u8, _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        let endpoint = Endpoint::parse(centre_url)?;
        // The HTTP profile, section 4: a `ComponentReply` is "TLS only".
        if !endpoint.url.starts_with("https://") {
            return Err(Reason::Input("a network component comes over TLS"));
        }
        // 5.9: an identifier is 0 to 15. 255 is "no exchange", which a network component
        // never has.
        if kex > 15 {
            return Err(Reason::Input("the key exchange of the connection"));
        }
        self.enrol_network(endpoint, centre_id, reply, kex, random)
    }

    /// As `enrol_network_begin`, under the development setting of section 4.1 of the HTTP
    /// profile: "An implementation MAY offer a setting, off by default, that takes a plain
    /// connection from the loopback address as if it were TLS and records identifier 15 for
    /// it." The `ComponentReply` came over a plain connection to `centre_url`, which is `http`
    /// at the loopback address, written as an address. The device reports identifier 15,
    /// which "earns no credit under any policy".
    ///
    /// "A party that runs with the setting on does not conform to this profile." The setting
    /// is this call and `read_centre_link_development`: nothing stores it.
    pub fn enrol_network_begin_development(&mut self, centre_url: &str, centre_id: u16, reply: &[u8], _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        let endpoint = Endpoint::parse(centre_url)?;
        if !plain_loopback(&endpoint.url) {
            return Err(Reason::Input("the development setting takes a plain connection to the loopback address only"));
        }
        self.enrol_network(endpoint, centre_id, reply, 15, random)
    }

    fn enrol_network(&mut self, endpoint: Endpoint, centre_id: u16, reply: &[u8], kex: u8, mut random: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let reply = ComponentReply::decode(reply).map_err(|_| Reason::Input("a component reply"))?;
        let observed = Observed { channel: channel::NETWORK, subtype: 0, kex };
        let (nonce, r) = (take(&mut random)?, take(&mut random)?);
        let request = self.dev.activate_begin(centre_id, reply.enrol_id.0, reply.s.0, observed, nonce, r)?.out;
        self.centres.retain(|(id, _)| *id != centre_id);
        self.centres.push((centre_id, endpoint.url));
        self.repeats = 0;
        // 9.3: a network component has no introducer to check.
        self.op = Some(Op::Enrol { centre_id, enrol_id: reply.enrol_id.0, checked: false });
        self.to_centre(centre_id, &request, false)
    }

    fn enrol_step(&mut self, centre_id: u16, enrol_id: [u8; 16], checked: bool, reply: Incoming) -> Result<Step, Reason> {
        if let Some(request) = self.dev.activation_request(centre_id).map(<[u8]>::to_vec) {
            // Section 7 of the HTTP profile: anything but an `ActivateResponse` whose `tag2`
            // verifies: keep the request, and send it again later.
            let Incoming::Reply(body) = reply else { return Ok(Step::Send(self.to_centre(centre_id, &request, true)?)) };
            if let Err(e) = self.dev.activate_finish(centre_id, &body) {
                self.last_refusal = Some(e);
                return Ok(Step::Send(self.to_centre(centre_id, &request, true)?));
            }
            if checked {
                let _ = self.dev.set_verified(centre_id, &enrol_id, true)?;
            }
            // 6.4: the account is pending until the device completes one exchange.
            let ping = self.dev.ping_begin(centre_id)?.out;
            return Ok(Step::Send(self.to_centre(centre_id, &ping, false)?));
        }
        let request = self.dev.outstanding(centre_id).map(<[u8]>::to_vec).ok_or(Reason::NothingToDo)?;
        let Incoming::Reply(body) = reply else { return Ok(Step::Send(self.to_centre(centre_id, &request, true)?)) };
        let done = match self.dev.exchange_finish(centre_id, &body) {
            Ok(w) => w.out,
            Err(e) => {
                self.last_refusal = Some(e);
                return Ok(Step::Send(self.to_centre(centre_id, &request, true)?));
            }
        };
        self.op = None;
        // 6.8: a refusal status is a final answer, and so is a response that was not as listed
        // (`NOT_AS_LISTED`): the exchange is complete, and has failed.
        if done.status != 0 {
            return Ok(Step::Failed(Reason::Status { centre_id, status: done.status }));
        }
        let (account_id, _) = self.dev.account(centre_id)?;
        let kex = self.dev.components(centre_id)?.iter().find(|c| c.record.enrol_id.0 == enrol_id).map(|c| c.record.kex_bit).ok_or(Reason::NothingToDo)?;
        Ok(Step::Done(Outcome::Enrolled { centre_id, account_id, level: done.claim.level, revocation_secret: self.dev.revocation_secret(centre_id)?, kex }))
    }

    // ---------------------------------------------------------------- 7.5: pairing

    /// Starts a pairing with a site. Returns the first ticket request, to post to a centre.
    ///
    /// `site_identity_hash` is the hash of the site's identity key (12.9), which the device
    /// pins (7.2). `terms` is what else the device must know of the site, from its record.
    /// This is for a caller that reads layer 5 itself. `pair_pinned_begin` is for a site the
    /// engine's own reader has pinned.
    pub fn pair_begin(&mut self, site_url: &str, site_identity_hash: [u8; 32], terms: PairTerms, _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let endpoint = Endpoint::parse(site_url)?;
        let site_id = endpoint.site_id();
        if terms.online_keys.len() > 255 || terms.online_keys.iter().any(|k| k.public_key.len() > 64) {
            return Err(Reason::Input("online keys"));
        }
        let entry = SiteEntry { site_id, service_name: endpoint.service_name, url: endpoint.url, identity_hash: site_identity_hash, policy: terms.site, record_version: terms.record_version, online_keys: terms.online_keys, pinned: false };
        self.pair_start(entry, terms.hybrid, terms.profile, terms.centres, random)
    }

    /// Starts a pairing with a site whose identity key the device has pinned (`pin`). Returns
    /// the first ticket request, to post to a centre.
    ///
    /// 7.2: "Every first contact and refresh for that service is verified against the pin."
    /// The identity key, the site's policy and the version of its record are those of the
    /// record the reader holds. The response is checked against the online keys whose
    /// certificates the reader holds and that are in date when the response comes (10.8).
    pub fn pair_pinned_begin(&mut self, site_url: &str, terms: PinnedTerms, now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let endpoint = Endpoint::parse(site_url)?;
        let site_id = endpoint.site_id();
        let reader = self.reader.as_ref().ok_or(Reason::NoManifest)?;
        let input = reader.site_input(&site_id)?;
        let entry = SiteEntry { site_id, service_name: endpoint.service_name, url: endpoint.url, identity_hash: input.identity_hash, policy: input.policy, record_version: input.record_version, online_keys: reader.online_keys(&site_id, now), pinned: true };
        self.pair_start(entry, terms.hybrid, terms.profile, terms.centres, random)
    }

    /// 7.1: "The default profile is worked out when a pairing starts, from the associations
    /// the device then holds, where the owner has named none. It is what the device asks
    /// for, and it changes nothing the owner set." The default: "F for a device with
    /// associations at two or more centres under different operators. T otherwise."
    fn default_profile(&self) -> u8 {
        if self.dev.operators().contributions(associations(&self.dev)) >= 2 {
            FEDERATED
        } else {
            TRUSTED
        }
    }

    fn pair_start(&mut self, entry: SiteEntry, hybrid: bool, profile: Option<u8>, centres: Vec<u16>, mut random: &[u8]) -> Result<Outgoing, Reason> {
        let site_id = entry.site_id;
        if !matches!(profile, None | Some(FEDERATED | TRUSTED)) {
            return Err(Reason::Input("profile"));
        }
        let centres = if centres.is_empty() { associations(&self.dev) } else { centres };
        if centres.is_empty() || centres.iter().any(|c| self.dev.account(*c).is_err()) {
            return Err(Reason::NoCentre);
        }
        if centres.len() > 4 {
            return Err(Reason::Input("at most four centres"));
        }
        // 7.2: a different identity key blocks the pairing until the owner decides
        // (`remove_site`).
        if self.dev.pairing_view(&site_id).is_some_and(|v| v.identity_hash != entry.identity_hash) {
            return Err(Reason::Refused(Refused::Pin));
        }
        let profile = profile.unwrap_or(self.default_profile());
        // 10.8: "A first contact under profile F (section 7.5) needs a pin made on those
        // terms."
        if entry.pinned {
            self.reader.as_ref().ok_or(Reason::NoManifest)?.pin_allows(&site_id, profile)?;
        }
        let bind = take(&mut random)?;
        let kept = self.sites.iter().find(|s| s.site_id == site_id).cloned();
        self.sites.retain(|s| s.site_id != site_id);
        self.sites.push(entry);
        self.live = None;
        self.repeats = 0;
        self.op = Some(Op::Pair { site_id, hybrid, profile, bind, centres, asked: 0, draining: false, grants: Vec::new(), statuses: Vec::new(), refresh: None });
        let first = match self.pair_ask(random) {
            Ok(Step::Send(out)) => return Ok(out),
            // No centre could be asked: each has said it serves no tickets (6.8), or is not in
            // use (7.5, check 6).
            Ok(Step::Failed(reason)) => reason,
            Ok(Step::Done(_)) => Reason::NoCentre,
            Err(reason) => reason,
        };
        // Nothing was sent, and nothing is in progress. What was held of the site stays.
        self.op = None;
        self.sites.retain(|s| s.site_id != site_id);
        self.sites.extend(kept);
        Err(first)
    }

    /// Sends the request for the centre whose turn it is. When every centre has had its turn,
    /// builds the request to the site from the tickets that came.
    fn pair_ask(&mut self, random: &[u8]) -> Result<Step, Reason> {
        loop {
            let Some(Op::Pair { site_id, bind, centres, asked, draining, statuses, .. }) = &mut self.op else { return Err(Reason::NothingToDo) };
            // No centre is left. Each has answered, or was not asked: it serves no tickets
            // (6.8), or it is not in use (7.5, check 6).
            let Some(&centre_id) = centres.get(*asked) else { return self.pair_build(random) };
            let (site_id, bind) = (*site_id, *bind);
            // 6.8: one request at a time. One left by a cancelled flow is completed first.
            let request = match self.dev.outstanding(centre_id) {
                Some(old) => {
                    *draining = true;
                    old.to_vec()
                }
                None => {
                    *draining = false;
                    match self.dev.ticket_begin(centre_id, site_id, bind) {
                        Ok(w) => w.out,
                        // 6.8: "The device sends that centre no further request of that type."
                        // The pairing goes on without this centre.
                        Err(Refused::NotServed) => {
                            statuses.push((centre_id, crate::NOT_SERVED));
                            *asked += 1;
                            continue;
                        }
                        // 7.5, check 6: "It asks no other centre for a ticket." The flow goes
                        // on without a centre that is not in use.
                        Err(Refused::CentreNotInUse) => {
                            statuses.push((centre_id, crate::NOT_IN_USE));
                            *asked += 1;
                            continue;
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
            };
            return Ok(Step::Send(self.to_centre(centre_id, &request, false)?));
        }
    }

    /// Every centre has had its turn: the request to the site, from the tickets that came.
    fn pair_build(&mut self, mut random: &[u8]) -> Result<Step, Reason> {
        let Some(Op::Pair { site_id, hybrid, profile, bind, grants, statuses, refresh, .. }) = &mut self.op else { return Err(Reason::NothingToDo) };
        let (site_id, hybrid, profile, bind, refresh) = (*site_id, *hybrid, *profile, *bind, refresh.is_some());
        if grants.is_empty() {
            let statuses = std::mem::take(statuses);
            self.op = None;
            self.forget_unpaired(&site_id);
            return Ok(Step::Failed(Reason::NoTickets(statuses)));
        }
        let mut grants = std::mem::take(grants);
        // 7.7: "A breach touches a centre's leg: The device leaves that centre out." If every
        // centre is left out, the device's own check says why.
        let clean = self.dev.untouched(&grants);
        if !clean.is_empty() {
            grants = clean;
        }
        // 7.1: "A device that asks under F and is given too few tickets fails (section 7.7).
        // It does not go on under T. Under T it uses one ticket. It may ask more than one of
        // its centres, and which ticket it uses is its own choice." The engine asks each
        // centre it was to ask, and under T uses the first ticket that is left.
        if profile == TRUSTED {
            grants.truncate(1);
        }
        let input = self.site_input(&site_id)?;
        if refresh {
            // 8.4: "The device builds `AR'` from its ticket responses and that policy,
            // computes the key above, and stores it as pending with the request and the
            // policy, before sending."
            return match self.dev.refresh_begin(&input, profile, bind, take(&mut random)?, &grants) {
                Ok(_) => self.refresh_send(random),
                // The device's own checks of the tickets and of policy. Final.
                Err(e) => {
                    self.op = None;
                    Ok(Step::Failed(Reason::Refused(e)))
                }
            };
        }
        let secrets = if hybrid { Some(HybridSecrets { x_secret: take(&mut random)?, kem_seed: take(&mut random)? }) } else { None };
        match self.dev.first_contact_begin(&input, profile, secrets, bind, take(&mut random)?, &grants) {
            Ok(w) => Ok(Step::Send(self.to_site(&site_id, &w.out, false)?)),
            // The device's own checks of the tickets and of policy (7.1, 7.3). Final.
            Err(e) => {
                self.op = None;
                self.forget_unpaired(&site_id);
                Ok(Step::Failed(Reason::Refused(e)))
            }
        }
    }

    fn pair_step(&mut self, reply: Incoming, now: u64, mut random: &[u8]) -> Result<Step, Reason> {
        let Some(Op::Pair { site_id, centres, asked, draining, grants, statuses, .. }) = &mut self.op else { return Err(Reason::NothingToDo) };
        let site_id = *site_id;

        // ---- tickets, one centre at a time (7.3)
        if let Some(&centre_id) = centres.get(*asked) {
            let request = self.dev.outstanding(centre_id).map(<[u8]>::to_vec).ok_or(Reason::NothingToDo)?;
            let Incoming::Reply(body) = reply else { return Ok(Step::Send(self.to_centre(centre_id, &request, true)?)) };
            let done = match self.dev.exchange_finish(centre_id, &body) {
                Ok(w) => w.out,
                Err(e) => {
                    self.last_refusal = Some(e);
                    return Ok(Step::Send(self.to_centre(centre_id, &request, true)?));
                }
            };
            if *draining {
                return self.pair_ask(random);
            }
            match done.ticket {
                Some(g) => grants.push(g),
                // 6.8: a refusal status is a final answer. The pairing goes on without
                // this centre, if policy allows it with the rest.
                None => statuses.push((centre_id, done.status)),
            }
            *asked += 1;
            return self.pair_ask(random);
        }

        // ---- the first contact (7.5)
        if let Some(request) = self.dev.contact_request(&site_id).map(<[u8]>::to_vec) {
            if let Incoming::Reply(body) = &reply {
                let keys = self.site_keys(&site_id, now)?;
                match self.dev.first_contact_finish(&site_id, body, &keys) {
                    Ok(_) => {
                        self.live = Some(Live { site_id, goal: Goal::FirstAdvance, tried: 0, rounds: 0, first_advance: false, attempt: None, session: None, waiting: false, held: Vec::new() });
                        return self.open_next(random);
                    }
                    Err(e) => self.last_refusal = Some(e),
                }
            }
            // 7.7: "A device resends a waiting request until the latest `expires_at` among its
            // tickets, by its own clock", and then starts again with new ones.
            if self.dev.contact_expiry(&site_id).is_some_and(|t| now >= t) {
                let _ = self.dev.first_contact_abandon(&site_id)?;
                if let Some(Op::Pair { bind, asked, grants, statuses, .. }) = &mut self.op {
                    (*bind, *asked) = (take(&mut random)?, 0);
                    grants.clear();
                    statuses.clear();
                }
                // Starting again is a repeat, and is counted as one (7.7). A centre whose
                // tickets are expired when they arrive would otherwise keep the device asking
                // for ever: it has no clock to check them by.
                return Ok(match self.pair_ask(random)? {
                    Step::Send(out) => Step::Send(Outgoing { resend: true, ..out }),
                    step => step,
                });
            }
            return Ok(Step::Send(self.to_site(&site_id, &request, true)?));
        }

        // ---- step 7: the first session, and the advance in it
        self.session_step(reply, now, random)
    }

    // ---------------------------------------------------------------- 8.4: refresh

    /// Starts a refresh of the pairing with a site: "A refresh mixes a new root from the
    /// centres into an existing pairing" (8.4). Returns the first ticket request, to post to
    /// a centre, or the record that carries the refresh if one is pending already.
    ///
    /// The flow: a ticket from each centre, as for a pairing. Then the request is built and
    /// its key stored as pending, before anything is sent. The request goes as a record in a
    /// session with the site: the one that is open, or one the engine opens. The site's state
    /// record says what became of it, and the flow ends in `Outcome::Refreshed`.
    ///
    /// Where the site does not commit, the device gives the refresh up as 8.4 has it, with an
    /// advance, and the flow ends in `Reason::RefreshNotMade` at the next generation. Where
    /// the answer is lost, a new session shows which key the site holds (8.5).
    ///
    /// 7.2: "Every first contact and refresh for that service is verified against the pin."
    /// For a site the reader has pinned, a refresh under profile F needs a pin made under F,
    /// as a first contact does.
    pub fn refresh_begin(&mut self, site_id: [u8; 16], terms: RefreshTerms, _now: u64, mut random: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let view = self.dev.pairing_view(&site_id).ok_or(Reason::NoPairing)?;
        if !matches!(terms.profile, None | Some(FEDERATED | TRUSTED)) {
            return Err(Reason::Input("profile"));
        }
        let profile = terms.profile.unwrap_or(view.policy.profile);
        if self.site_entry(&site_id)?.pinned {
            self.reader.as_ref().ok_or(Reason::NoManifest)?.pin_allows(&site_id, profile)?;
        }
        let records = view.records as u32;
        // A session that is open with this site carries the refresh. Any other is dropped.
        if self.live.as_ref().is_some_and(|l| l.site_id != site_id || l.session.is_none()) {
            self.live = None;
        }
        self.repeats = 0;
        // 8.4: "It MUST NOT start a refresh while another is pending." One that an earlier
        // flow left pending is taken up as it is, under its own profile, and no ticket is
        // asked for. Its record count is one less than a refresh would leave.
        if view.refresh_pending {
            self.op = Some(Op::Pair { site_id, hybrid: false, profile, bind: [0; 32], centres: Vec::new(), asked: 0, draining: false, grants: Vec::new(), statuses: Vec::new(), refresh: Some(records) });
            let step = self.refresh_send(random);
            return self.started(step);
        }
        let centres = if terms.centres.is_empty() { associations(&self.dev) } else { terms.centres };
        if centres.is_empty() || centres.iter().any(|c| self.dev.account(*c).is_err()) {
            return Err(Reason::NoCentre);
        }
        if centres.len() > 4 {
            return Err(Reason::Input("at most four centres"));
        }
        let bind = take(&mut random)?;
        self.op = Some(Op::Pair { site_id, hybrid: false, profile, bind, centres, asked: 0, draining: false, grants: Vec::new(), statuses: Vec::new(), refresh: Some(records) });
        let step = self.pair_ask(random);
        self.started(step)
    }

    /// The first step of a flow that a `*_begin` call started, as its result. A flow that
    /// could send nothing is not in progress.
    fn started(&mut self, step: Result<Step, Reason>) -> Result<Outgoing, Reason> {
        let reason = match step {
            Ok(Step::Send(out)) => return Ok(out),
            Ok(Step::Failed(reason)) | Err(reason) => reason,
            Ok(Step::Done(_)) => Reason::NothingToDo,
        };
        self.op = None;
        Err(reason)
    }

    /// Sends the pending refresh as a record of the session that is open with the site, or
    /// opens a session for it.
    fn refresh_send(&mut self, random: &[u8]) -> Result<Step, Reason> {
        let Some(Op::Pair { site_id, refresh: Some(_), .. }) = &self.op else { return Err(Reason::NothingToDo) };
        let site_id = *site_id;
        if let Some(live) = self.live.as_mut().filter(|l| l.site_id == site_id) {
            if let Some(session) = live.session.as_mut() {
                let record = self.dev.refresh_record(session)?;
                (live.goal, live.waiting, live.first_advance) = (Goal::Refresh, true, false);
                return Ok(Step::Send(self.to_site(&site_id, &record, false)?));
            }
        }
        self.live = Some(Live { site_id, goal: Goal::Refresh, tried: 0, rounds: 0, first_advance: false, attempt: None, session: None, waiting: false, held: Vec::new() });
        self.open_next(random)
    }

    /// A session is open, and the flow is a refresh: what became of it, or the next record.
    ///
    /// 8.5: "A pending refresh ends in one way: the site moves to generation i+1. If the site
    /// names the advance key, the pending refresh is dropped. If it names the refresh key, the
    /// new root is adopted."
    fn refresh_next(&mut self, site_id: [u8; 16], now: u64) -> Result<Step, Reason> {
        let Some(Op::Pair { refresh: Some(records), .. }) = &self.op else { return Err(Reason::NothingToDo) };
        let records = *records as usize;
        let view = self.dev.pairing_view(&site_id).ok_or(Reason::NoPairing)?;
        if !view.refresh_pending {
            self.op = None;
            // "Append `AR'` to the history and store the refresh's policy" (8.5): one record
            // more says that the refresh key was adopted, and not the advance key.
            if view.records <= records {
                return Ok(Step::Failed(Reason::RefreshNotMade));
            }
            let (level, below_floor) = self.dev.assurance(&site_id, now)?;
            let received = self.held();
            return Ok(Step::Done(Outcome::Refreshed { site_id, generation: view.generation, profile: view.policy.profile, level, below_floor, received }));
        }
        let live = self.live.as_mut().ok_or(Reason::NoSession)?;
        let session = live.session.as_mut().ok_or(Reason::NoSession)?;
        let record = match live.goal {
            // 8.4: "A device that no longer wants a pending refresh, or cannot tell what
            // became of it, advances (section 8.3). There is no other way".
            Goal::GiveUp => self.dev.advance_record(session)?,
            _ => self.dev.refresh_record(session)?,
        };
        live.waiting = true;
        Ok(Step::Send(self.to_site(&site_id, &record, false)?))
    }

    // ---------------------------------------------------------------- 8.2: sessions

    /// Opens a session with a site the device is paired with. Returns a `SessionOpen`.
    pub fn sign_in_begin(&mut self, site_id: [u8; 16], _now: u64, random: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        if self.dev.pairing_view(&site_id).is_none() {
            return Err(Reason::NoPairing);
        }
        self.repeats = 0;
        self.live = Some(Live { site_id, goal: Goal::SignIn, tried: 0, rounds: 0, first_advance: false, attempt: None, session: None, waiting: false, held: Vec::new() });
        match self.open_next(random)? {
            Step::Send(out) => Ok(out),
            _ => Err(Reason::NoPairing),
        }
    }

    /// Sends application data in the open session. An empty `data` asks the site for what is
    /// waiting (the HTTP profile, 6.3). The answer is `Outcome::Received`.
    pub fn send_begin(&mut self, data: &[u8], _now: u64) -> Result<Outgoing, Reason> {
        self.record_begin(Goal::Data, data)
    }

    /// 8.3: advances the pair key in the open session. A device SHOULD advance at least once
    /// per hour of use. The answer is `Outcome::Advanced`. Refused with `AdvanceTried` in a
    /// session whose one advance the site answered with generation 0.
    pub fn advance_begin(&mut self, _now: u64) -> Result<Outgoing, Reason> {
        self.record_begin(Goal::Advance, &[])
    }

    fn record_begin(&mut self, goal: Goal, data: &[u8]) -> Result<Outgoing, Reason> {
        if self.busy() {
            return Err(Reason::Busy);
        }
        let live = self.live.as_mut().ok_or(Reason::NoSession)?;
        // 8.3: "If the state record names generation 0, the device tries once more in each
        // later session, and no more than once." The engine makes that try as the first act
        // of a session. So a session that is open at generation 0 has had its one advance.
        // "A try whose answer is lost was that session's try, and while the state names
        // generation 0 the device sends no other advance in that session, whoever asks."
        if goal == Goal::Advance && live.session.is_some() && self.dev.pairing_view(&live.site_id).is_some_and(|v| v.generation == 0) {
            return Err(Reason::AdvanceTried);
        }
        let session = live.session.as_mut().ok_or(Reason::NoSession)?;
        let record = match goal {
            Goal::Data => session.data_record(data)?,
            _ => self.dev.advance_record(session)?,
        };
        (live.goal, live.waiting, live.first_advance) = (goal, true, false);
        // A record is never sent again (the HTTP profile, 6.4), so this flow makes no repeat.
        let site_id = live.site_id;
        self.to_site(&site_id, &record, false)
    }

    /// Ends the open session. Returns a close record to post, whose answer does not matter.
    pub fn close(&mut self) -> Option<Outgoing> {
        let mut live = self.live.take()?;
        let record = live.session.as_mut()?.close_record().ok()?;
        self.to_site(&live.site_id, &record, false).ok()
    }

    /// Builds a `SessionOpen` under the next candidate key, in the order of 8.5.
    fn open_next(&mut self, mut random: &[u8]) -> Result<Step, Reason> {
        let live = self.live.as_mut().ok_or(Reason::NoSession)?;
        let candidates = self.dev.candidates(&live.site_id)?;
        // 8.5: a candidate the site does not answer is wrong for that attempt only. After
        // the last the device starts again from the first.
        let which = candidates.get(live.tried % candidates.len().max(1)).map(|c| c.which).unwrap_or(Which::Current);
        let again = live.rounds > 0 || live.tried >= candidates.len();
        live.tried += 1;
        let (open, attempt) = self.dev.session_open(&live.site_id, which, take(&mut random)?)?;
        (live.attempt, live.session, live.waiting) = (Some(attempt), None, false);
        let site_id = live.site_id;
        Ok(Step::Send(self.to_site(&site_id, &open, again)?))
    }

    fn session_step(&mut self, reply: Incoming, now: u64, random: &[u8]) -> Result<Step, Reason> {
        let live = self.live.as_mut().ok_or(Reason::NothingToDo)?;
        let site_id = live.site_id;

        // ---- a `SessionOpen` is out
        if let Some(attempt) = live.attempt.take() {
            let accepted = match &reply {
                Incoming::Reply(body) => match self.dev.session_accept(&attempt, body) {
                    Ok(w) => Some(w.out),
                    Err(e) => {
                        self.last_refusal = Some(e);
                        None
                    }
                },
                Incoming::Nothing => None,
            };
            // Section 7 of the HTTP profile: anything else, try the next candidate key.
            let Some(mut session) = accepted else { return self.open_next(random) };
            live.tried = 0;
            let generation = self.dev.pairing_view(&site_id).map(|v| v.generation).unwrap_or(0);
            // 8.3: "A device MUST advance as the first act of the first session after pairing.
            // If the state record names generation 0, the device tries once more in each later
            // session, and no more than once." A session accepted under the next key shows
            // that an advance whose reply was lost has happened (8.5), and then none is owed.
            if generation == 0 {
                let record = self.dev.advance_record(&mut session)?;
                (live.session, live.waiting, live.first_advance) = (Some(session), true, true);
                return Ok(Step::Send(self.to_site(&site_id, &record, false)?));
            }
            return match live.goal {
                Goal::FirstAdvance => {
                    live.session = Some(session);
                    self.paired(site_id, now)
                }
                // 8.5: the session shows which key the site holds. If that settled the
                // refresh, the flow is done. If not, the record goes out in this session.
                Goal::Refresh | Goal::GiveUp => {
                    live.session = Some(session);
                    self.refresh_next(site_id, now)
                }
                _ => {
                    let channel_binding = session.channel_binding();
                    live.session = Some(session);
                    // 9.5: the level now, which falls as the records age.
                    let (level, below_floor) = self.dev.assurance(&site_id, now)?;
                    Ok(Step::Done(Outcome::SignedIn { site_id, generation, channel_binding, level, below_floor, received: Vec::new() }))
                }
            };
        }

        // ---- a record is out
        if !live.waiting {
            return Err(Reason::NothingToDo);
        }
        live.waiting = false;
        let (goal, first_advance) = (live.goal, std::mem::take(&mut live.first_advance));
        let (mut data, mut stated) = (Vec::new(), false);
        let read = (|| {
            let Incoming::Reply(body) = &reply else { return None };
            let session = live.session.as_mut()?;
            for record in records(body)? {
                match self.dev.record_open(session, record) {
                    Ok(w) => match w.out {
                        // The HTTP profile, 6.3: an empty data record is not for the application.
                        Received::Data(d) if !d.is_empty() => data.push(d),
                        Received::Data(_) => {}
                        Received::State { .. } => stated = true,
                        Received::Close => return None,
                    },
                    Err(e) => {
                        self.last_refusal = Some(e);
                        return None;
                    }
                }
            }
            Some(())
        })();
        // What was read is kept with the session until an outcome carries it: this step may
        // not be the flow's last (a first advance before a refresh, a refresh before the
        // advance that gives it up).
        live.held.append(&mut data);
        let generation = self.dev.pairing_view(&site_id).map(|v| v.generation).unwrap_or(0);
        // 8.3: "Either way the site replies with a state record." A reply without one says
        // nothing of whether the site advanced, and the HTTP profile's section 8 has an empty
        // body answer "records of data and close only".
        let answered = read.is_some() && stated;
        match goal {
            // 8.3: the state record names generation 1 and the device has adopted the key, or
            // it names generation 0 and "the pairing is made all the same: it is active from
            // the first session record verified".
            Goal::FirstAdvance if answered => self.paired(site_id, now),
            // The HTTP profile, 6.4: a lost response ends the session, and a new one shows
            // whether the site advanced. The new session is a repeat, and is counted (7.7).
            Goal::FirstAdvance => {
                live.session = None;
                live.tried = 0;
                live.rounds = live.rounds.saturating_add(1);
                self.open_next(random)
            }
            // The one try of a later session (8.3). Whatever the state record names, the
            // session stands and the sign-in is done.
            Goal::SignIn if first_advance && answered => {
                let channel_binding = live.session.as_ref().map(Session::channel_binding).ok_or(Reason::NoSession)?;
                let (level, below_floor) = self.dev.assurance(&site_id, now)?;
                Ok(Step::Done(Outcome::SignedIn { site_id, generation, channel_binding, level, below_floor, received: self.held() }))
            }
            Goal::Data if read.is_some() => Ok(Step::Done(Outcome::Received(self.held()))),
            Goal::Advance if answered => Ok(Step::Done(Outcome::Advanced { generation, received: self.held() })),
            Goal::Refresh | Goal::GiveUp if answered => {
                let pending = self.dev.pairing_view(&site_id).is_some_and(|v| v.refresh_pending);
                // 8.4: the site "replies with a state record in every case". One that left the
                // refresh pending names the generation the device is at: the site did not
                // commit.
                let stuck = match (pending, goal, first_advance) {
                    // The state record settled it, one way or the other.
                    (false, _, _) => false,
                    // The advance that gives the refresh up was answered, and the site has
                    // not moved. No second advance goes out in this session.
                    (true, Goal::GiveUp, _) => true,
                    // The one advance of a session at generation 0 (8.3) was answered with
                    // generation 0. The refresh goes out now.
                    (true, _, true) => false,
                    // The refresh was answered, and not committed: the device gives it up
                    // with an advance. 8.3: at generation 0 this session has had its one
                    // advance, "and while the state names generation 0 the device sends no
                    // other advance in that session, whoever asks."
                    (true, _, false) => {
                        live.goal = Goal::GiveUp;
                        generation == 0
                    }
                };
                if stuck {
                    self.op = None;
                    return Ok(Step::Failed(Reason::RefreshNotMade));
                }
                self.refresh_next(site_id, now)
            }
            // The answer was lost. 8.4: a device that "cannot tell what became of it" opens a
            // new session, which shows which key the site holds (8.5). It is a repeat (7.7).
            Goal::Refresh | Goal::GiveUp => {
                live.session = None;
                live.tried = 0;
                live.rounds = live.rounds.saturating_add(1);
                self.open_next(random)
            }
            _ => {
                self.live = None;
                Ok(Step::Failed(Reason::SessionLost))
            }
        }
    }

    fn paired(&mut self, site_id: [u8; 16], now: u64) -> Result<Step, Reason> {
        self.op = None;
        let v = self.dev.pairing_view(&site_id).ok_or(Reason::NoPairing)?;
        let (level, below_floor) = self.dev.assurance(&site_id, now)?;
        Ok(Step::Done(Outcome::Paired { site_id, pairing_id: v.pairing_id, profile: v.policy.profile, mode: v.mode, level, below_floor, received: self.held() }))
    }

    /// The data that came in the session and that no outcome has carried yet.
    fn held(&mut self) -> Vec<Vec<u8>> {
        self.live.as_mut().map(|l| std::mem::take(&mut l.held)).unwrap_or_default()
    }

    // ---------------------------------------------------------------- the one entry for replies

    /// Takes what came back from the last `Outgoing`, and says what to do next.
    pub fn handle(&mut self, reply: Incoming, now: u64, random: &[u8]) -> Step {
        self.last_refusal = None;
        let step = match self.op.clone() {
            Some(Op::Enrol { centre_id, enrol_id, checked }) => self.enrol_step(centre_id, enrol_id, checked, reply),
            Some(Op::Pair { .. }) => self.pair_step(reply, now, random),
            None => self.session_step(reply, now, random),
        };
        self.bounded(step.unwrap_or_else(Step::Failed))
    }

    /// 7.7: "Every repeat is bounded. A device that resends, or starts again, does so a
    /// bounded number of times, and then tells its owner."
    ///
    /// "The number is the device's own." The engine counts every request it marks as a repeat,
    /// from the start of a flow or its last `resume`, and gives up past `repeat_limit`.
    fn bounded(&mut self, step: Step) -> Step {
        match step {
            Step::Send(out) if out.resend => {
                if self.repeats >= self.repeat_limit {
                    // A session lives in memory and is dropped. Whatever is stored stays.
                    self.live = None;
                    return Step::Failed(Reason::GaveUp);
                }
                self.repeats += 1;
                Step::Send(out)
            }
            step => step,
        }
    }

    /// After a restart: what the stored flow sends now. The requests of an enrolment and of
    /// a pairing are stored, and are sent again as they were. A session is not stored: the
    /// first session of a pairing is opened anew, and a sign-in is simply begun again.
    ///
    /// The owner has asked again, so the count of repeats starts again (7.7).
    pub fn resume(&mut self, _now: u64, random: &[u8]) -> Step {
        self.repeats = 0;
        let step = (|| match self.op.clone() {
            None => Err(Reason::NothingToDo),
            Some(Op::Enrol { centre_id, .. }) => {
                let request = self.dev.activation_request(centre_id).or(self.dev.outstanding(centre_id)).map(<[u8]>::to_vec).ok_or(Reason::NothingToDo)?;
                Ok(Step::Send(self.to_centre(centre_id, &request, true)?))
            }
            Some(Op::Pair { site_id, centres, asked, refresh, .. }) => {
                if let Some(&centre_id) = centres.get(asked) {
                    let request = self.dev.outstanding(centre_id).map(<[u8]>::to_vec).ok_or(Reason::NothingToDo)?;
                    return Ok(Step::Send(self.to_centre(centre_id, &request, true)?));
                }
                if let Some(request) = self.dev.contact_request(&site_id).map(<[u8]>::to_vec) {
                    return Ok(Step::Send(self.to_site(&site_id, &request, true)?));
                }
                // A refresh that was stored as pending: a session shows what became of it.
                let goal = if refresh.is_some() { Goal::Refresh } else { Goal::FirstAdvance };
                self.live = Some(Live { site_id, goal, tried: 0, rounds: 0, first_advance: false, attempt: None, session: None, waiting: false, held: Vec::new() });
                self.open_next(random)
            }
        })();
        step.unwrap_or_else(Step::Failed)
    }

    /// Gives up the flow in progress.
    ///
    /// - An activation that was sent is forgotten with its seed. If the centre used the code,
    ///   the account it made is pending and expires there (6.4).
    /// - A first contact is forgotten with its keys (7.7).
    /// - A request to a centre stays outstanding, because 6.8 allows no second request
    ///   beside it. The next flow that needs that centre completes it first.
    /// - A pairing whose first advance is not known to have happened stays, pending. The
    ///   next sign-in shows which key the site holds (8.5), and tries the advance once (8.3).
    /// - A refresh that was stored as pending stays pending (8.4): the device keeps every
    ///   candidate until the site proves which key it holds. An advance gives it up, and
    ///   `refresh_begin` takes it up again.
    pub fn cancel(&mut self) {
        match self.op.take() {
            Some(Op::Enrol { centre_id, .. }) => {
                // 6.6: an enrolment that was to replace an account leaves that account, and
                // where its centre is.
                if self.dev.activate_abandon(centre_id).is_ok() && !self.dev.centre_ids().contains(&centre_id) {
                    self.centres.retain(|(id, _)| *id != centre_id);
                }
            }
            Some(Op::Pair { site_id, .. }) => {
                let _ = self.dev.first_contact_abandon(&site_id);
                self.forget_unpaired(&site_id);
            }
            None => {}
        }
        self.live = None;
    }
}

fn write_site_policy(w: &mut Writer, p: &SitePolicy) {
    w.u8(p.min_centres);
    w.u8(p.tolerance_f);
    w.u8(p.tolerance_t);
    w.u8(p.min_assurance);
    w.u16(p.max_age_days);
}

fn read_site_policy(r: &mut Reader) -> Result<SitePolicy, Refused> {
    Ok(SitePolicy { min_centres: r.u8()?, tolerance_f: r.u8()?, tolerance_t: r.u8()?, min_assurance: r.u8()?, max_age_days: r.u16()? })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("https%3A%2F%2Fcentre.example%3a8443").as_deref(), Some("https://centre.example:8443"));
        assert_eq!(percent_decode("a+b%20c").as_deref(), Some("a+b c"));
        assert_eq!(percent_decode("").as_deref(), Some(""));
        for bad in ["%", "%2", "%zz", "%2g", "abc%", "%ff", "%+1"] {
            assert_eq!(percent_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_response_body_is_split_into_its_records() {
        let record = |n: usize| {
            let mut r = vec![7u8; 32 + n];
            r[30..32].copy_from_slice(&(n as u16).to_be_bytes());
            r
        };
        let (a, b) = (record(0), record(300));
        assert_eq!(records(&[]), Some(vec![]));
        assert_eq!(records(&a), Some(vec![&a[..]]));
        assert_eq!(records(&[&b[..], &a[..], &b[..]].concat()), Some(vec![&b[..], &a[..], &b[..]]));
        // A body that ends inside a record is not a run of records.
        assert_eq!(records(&b[..331]), None);
        assert_eq!(records(&a[..31]), None);
        assert_eq!(records(&[&a[..], &[0][..]].concat()), None);
    }
}
