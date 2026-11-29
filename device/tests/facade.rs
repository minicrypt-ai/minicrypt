//! The facade, over the fixture centre and site: each flow to its end, with every single
//! loss, with a restart at every step, and each thing the facade itself refuses.

mod common;

use common::layer5::{message, Layer5, Published};
use common::*;
use minicrypt_core::kdf;
use minicrypt_core::layer5 as l5;
use minicrypt_core::structs::{QrEntries, QrPayload, QrSeed, QrTransfer, Wire};
use minicrypt_core::wire::Bytes;
use minicrypt_device::facade::*;
use minicrypt_device::layer5::{Alarm, Check, PinReport};
use minicrypt_device::policy::{Operators, PolicyTable, SitePolicy};
use minicrypt_device::{inspect, Observed, Refused, NOT_IN_USE};

const SITE_URL: &str = "https://example.com";

fn centre_url(id: u16) -> String {
    format!("https://centre{id}.example/.well-known/minicrypt")
}

/// The network: who is at which URL, and which posts are lost.
struct Net {
    centres: Vec<Centre>,
    site: Site,
    rng: Rng,
    /// Posts so far.
    posts: usize,
    /// The post with this number never arrives.
    lose_request: Option<usize>,
    /// The post with this number arrives, and its answer is lost.
    lose_response: Option<usize>,
    /// Restart the engine from its stored state after every step.
    restart: bool,
    log: Vec<Outgoing>,
}

impl Net {
    fn new(n: u16) -> Net {
        let mut rng = Rng::new("facade");
        let mut site = Site::new("example.com");
        let mut centres = Vec::new();
        for id in 1..=n {
            let mut c = Centre::new(id);
            let sc: [u8; 32] = rng.bytes();
            let e = (NOW / 3600) as u32;
            c.sites.insert(site.site_id, SiteKey { sc, g: 1, e, e_eff: e, claim: claim(2) });
            site.centres.insert(id, SiteKey { sc, g: 1, e, e_eff: e, claim: claim(2) });
            site.operators.insert(id, operator(id));
            centres.push(c);
        }
        if n > 1 {
            site.policy.min_centres = n as u8;
        }
        Net { centres, site, rng, posts: 0, lose_request: None, lose_response: None, restart: false, log: Vec::new() }
    }

    fn random(&mut self) -> [u8; RANDOM_LEN] {
        self.rng.bytes()
    }

    /// An enrolment code for one centre, as that centre's introducer would show it.
    fn code(&mut self, id: u16) -> String {
        let (enrol_id, seed): ([u8; 16], [u8; 32]) = (self.rng.bytes(), self.rng.bytes());
        self.centres[usize::from(id) - 1].issue(enrol_id, seed, Observed::OPTICAL, 2);
        let qr = QrPayload { flags: 0, introducer_id: Bytes([0x11; 16]), enrol_id: Bytes(enrol_id), entries: QrEntries::Seeds(vec![QrSeed { centre_id: id, s: Bytes(seed) }]) };
        // 12.4: the payload as text.
        qr.to_text().unwrap()
    }

    /// One POST.
    fn post(&mut self, out: &Outgoing) -> Incoming {
        let k = self.posts;
        self.posts += 1;
        self.log.push(out.clone());
        if self.lose_request == Some(k) {
            return Incoming::Nothing;
        }
        let reply = if out.url == "https://example.com/.well-known/minicrypt" {
            self.site.handle(&out.body)
        } else {
            let c = self.centres.iter_mut().find(|c| centre_url(c.id) == out.url).expect("a URL somebody serves");
            c.handle(&out.body)
        };
        if self.lose_response == Some(k) {
            return Incoming::Nothing;
        }
        // The HTTP profile, 3.2: nothing is status 200 with an empty body.
        Incoming::Reply(reply.unwrap_or_default())
    }

    /// Runs a flow from its first request to its end. The state is stored before each send,
    /// which here means: read, to show that it can be.
    fn run(&mut self, e: &mut Engine, first: Outgoing) -> Result<Outcome, Reason> {
        let mut out = first;
        for _ in 0..200 {
            let stored = e.state();
            // A session lives in memory, so a restart inside one is another flow: `resume`,
            // which has its own test. Everything before the session is stored.
            if self.restart && !matches!(out.body[5], 0x30 | 0x32) {
                *e = Engine::open(Some(&stored)).expect("the stored state reads back");
                assert_eq!(e.state(), stored);
            }
            let reply = self.post(&out);
            let random = self.random();
            match e.handle(reply, NOW, &random) {
                Step::Send(next) => out = next,
                Step::Done(outcome) => return Ok(outcome),
                Step::Failed(reason) => return Err(reason),
            }
        }
        panic!("the flow does not end");
    }

    fn enrol(&mut self, e: &mut Engine, id: u16) -> Result<Outcome, Reason> {
        let (code, random) = (self.code(id), self.random());
        let options = EnrolOptions { introducer_checked: true, ..EnrolOptions::default() };
        let first = e.enrol_begin_with(&centre_url(id), &code, options, NOW, &random)?;
        self.run(e, first)
    }

    fn terms(&self, hybrid: bool) -> PairTerms {
        PairTerms { site: self.site.policy, record_version: self.site.record_version, online_keys: self.site.online_keys(), hybrid, ..PairTerms::default() }
    }

    fn pair(&mut self, e: &mut Engine, hybrid: bool) -> Result<Outcome, Reason> {
        let random = self.random();
        let first = e.pair_begin(SITE_URL, self.site.identity_hash, self.terms(hybrid), NOW, &random)?;
        self.run(e, first)
    }

    fn sign_in(&mut self, e: &mut Engine) -> Result<Outcome, Reason> {
        let random = self.random();
        let first = e.sign_in_begin(self.site.site_id, NOW, &random)?;
        self.run(e, first)
    }

    /// The device and the site hold the same key and generation.
    fn in_sync(&self, e: &Engine) -> bool {
        let info = &e.sites()[0];
        let p = &self.site.pairings[&info.pairing_id];
        inspect::pair_key(e.device(), &self.site.site_id) == Some(p.pk) && info.generation == p.gen
    }
}

/// Layer 5's input: the manifest held says who runs each centre. Each has its own operator.
fn operators(e: &mut Engine, n: u16) {
    let pairs: Vec<(u16, u16)> = (1..=n).map(|id| (id, operator(id))).collect();
    let _ = e.device_mut().set_operators(Operators::new(&pairs)).unwrap();
}

/// An engine enrolled at each of `n` centres, which knows who runs each.
fn enrolled(n: u16) -> (Net, Engine) {
    let mut net = Net::new(n);
    let mut e = Engine::open(None).unwrap();
    operators(&mut e, n);
    for id in 1..=n {
        assert!(matches!(net.enrol(&mut e, id), Ok(Outcome::Enrolled { .. })));
    }
    (net, e)
}

fn paired(n: u16, hybrid: bool) -> (Net, Engine) {
    let (mut net, mut e) = enrolled(n);
    assert!(matches!(net.pair(&mut e, hybrid), Ok(Outcome::Paired { .. })));
    (net, e)
}

// ------------------------------------------------------------------ enrolment

#[test]
fn an_enrolment_is_an_activation_and_one_exchange() {
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    let outcome = net.enrol(&mut e, 1).unwrap();
    let Outcome::Enrolled { centre_id: 1, account_id, level: 2, revocation_secret: Some(r), kex: 255 } = outcome else { panic!("{outcome:?}") };
    // 6.4: the first request is the activation, the second the exchange that confirms it.
    assert_eq!((net.posts, net.log[0].body[5], net.log[1].body[5]), (2, 0x03, 0x10));
    assert!(net.log.iter().all(|o| o.url == centre_url(1) && !o.resend));
    let info = &e.centres()[0];
    assert_eq!((info.centre_id, info.account_id, info.exchanges, info.level), (1, account_id, 1, 2));
    assert_eq!((info.components, info.components_checked, info.revocation_secret_to_show, info.revocation_in_doubt), (1, 1, true, false));
    assert_eq!(info.url, centre_url(1));
    assert_eq!(net.centres[0].accounts[&account_id].n, 1);
    assert!(!e.busy());
    // 6.5: the secret is shown once, and is given out no more.
    assert_eq!(e.device().revocation_secret(1), Ok(Some(r)));
    e.revocation_secret_shown(1).unwrap();
    assert!(!e.centres()[0].revocation_secret_to_show);
    assert_eq!(e.device().revocation_secret(1), Ok(None));
    // 6.6: nothing was replaced, and there is no account to close.
    assert!(e.revokes().is_empty());
}

#[test]
fn the_engine_says_when_a_revocation_secret_is_in_doubt() {
    // 6.5: a rotate answered by a response that opens and is not as listed. The device "tells
    // its owner that this account may not close on its secret, until a later rotate is
    // answered as listed."
    use minicrypt_core::structs::ResponseBody;
    use minicrypt_core::wire::Blob;
    let (net, mut e) = enrolled(1);
    let (account_id, n) = e.device().account(1).unwrap();
    let ck = inspect::chain_key(e.device(), 1).unwrap();
    let _ = e.device_mut().rotate_begin(1, [5; 32]).unwrap();
    let body = ResponseBody { status: 7, claim: claim(2), notices: vec![], payload: Blob(vec![]) }.to_bytes_unchecked();
    let done = e.device_mut().exchange_finish(1, &net.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
    assert!(!done.as_listed);
    assert!(e.centres()[0].revocation_in_doubt);
    let back = Engine::open(Some(&e.state())).unwrap();
    assert!(back.centres()[0].revocation_in_doubt);
}

#[test]
fn an_enrolment_survives_any_one_loss_and_a_restart_at_every_step() {
    for restart in [false, true] {
        for k in 0..2 {
            for request in [false, true] {
                let mut net = Net::new(1);
                net.restart = restart;
                if request {
                    net.lose_request = Some(k);
                } else {
                    net.lose_response = Some(k);
                }
                let mut e = Engine::open(None).unwrap();
                assert!(matches!(net.enrol(&mut e, 1), Ok(Outcome::Enrolled { .. })), "loss at {k}");
                // The HTTP profile, rule 3: a retry is the same bytes, and says it is one.
                assert_eq!(net.posts, 3);
                assert_eq!(net.log[k].body, net.log[k + 1].body);
                assert!(!net.log[k].resend && net.log[k + 1].resend);
                assert_eq!(e.centres()[0].exchanges, 1);
            }
        }
    }
}

#[test]
fn a_reply_that_is_not_the_answer_is_silence_to_an_enrolment() {
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    let (code, random) = (net.code(1), net.random());
    let first = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    for junk in [vec![], b"MC".to_vec(), vec![0x4D, 0x43, 0, 7, 1, 0x0F], first.body.clone(), vec![0xFF; 300]] {
        let before = e.state();
        assert_eq!(e.handle(Incoming::Reply(junk), NOW, &random), Step::Send(Outgoing { resend: true, ..first.clone() }));
        assert!(e.last_refusal().is_some());
        assert_eq!(e.state(), before);
    }
    // The same for the exchange that follows.
    let reply = net.post(&first);
    let Step::Send(ping) = e.handle(reply, NOW, &random) else { panic!() };
    assert_eq!(e.last_refusal(), None);
    let before = e.state();
    assert_eq!(e.handle(Incoming::Reply(vec![0x4D, 0x43, 0, 7, 1, 0x11, 9, 9]), NOW, &random), Step::Send(Outgoing { resend: true, ..ping.clone() }));
    assert!(e.last_refusal().is_some());
    assert_eq!(e.state(), before);
    let reply = net.post(&ping);
    assert!(matches!(e.handle(reply, NOW, &random), Step::Done(Outcome::Enrolled { .. })));
}

#[test]
fn an_enrolment_code_is_checked_before_anything_is_stored() {
    let mut net = Net::new(2);
    let mut e = Engine::open(None).unwrap();
    let (code, random) = (net.code(1), net.random());
    let fresh = e.state();
    let refuse = |e: &mut Engine, url: &str, code: &str, options: EnrolOptions, random: &[u8]| {
        let got = e.enrol_begin_with(url, code, options, NOW, random).unwrap_err();
        assert_eq!(e.state(), fresh, "a refusal stores nothing");
        assert!(!e.busy());
        got
    };
    let none = EnrolOptions::default();
    // 12.4: not base64url.
    assert!(matches!(refuse(&mut e, &centre_url(1), "not a code", none, &random), Reason::Input(_)));
    // 12.4: "A reader MUST verify" the check. One character of the seed is changed.
    let mut damaged = code.clone().into_bytes();
    damaged[60] = if damaged[60] == b'A' { b'B' } else { b'A' };
    assert!(matches!(refuse(&mut e, &centre_url(1), std::str::from_utf8(&damaged).unwrap(), none, &random), Reason::Input(_)));
    // A code cut short.
    assert!(matches!(refuse(&mut e, &centre_url(1), &code[..code.len() - 2], none, &random), Reason::Input(_)));
    // 12.4: "A reader refuses any other character". White space is one, and so is padding.
    for other in [format!(" {code}"), format!("{code}\n"), format!("{}\n{}", &code[..40], &code[40..]), format!("{code}=")] {
        assert!(matches!(refuse(&mut e, &centre_url(1), &other, none, &random), Reason::Input(_)), "{other:?}");
    }
    // The payload in hex, which Draft 0.7 left open and 12.4 now excludes: one payload has one text.
    let hex = minicrypt_core::wire::to_hex(&read_code(&code).unwrap().encode().unwrap());
    assert!(matches!(refuse(&mut e, &centre_url(1), &hex, none, &random), Reason::Input(_)));
    // The HTTP profile, 7.3: "A code that carries a seed is not a link. It is the text of a
    // `QrPayload` (section 12.4) and nothing around it." The link of the Draft 0.7 crate is
    // not read, and a link that names a centre is no code.
    for around in [format!("minicrypt:enrol?v=1&q={code}"), format!("minicrypt:enrol?v=1&u=https%3A%2F%2Fcentre1.example&q={code}&o=2.1.255"), "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1".to_string()] {
        assert!(matches!(refuse(&mut e, &centre_url(1), &around, none, &random), Reason::Input(_)), "{around}");
    }
    // A centre's URL that is not one.
    assert!(matches!(refuse(&mut e, "centre1.example", &code, none, &random), Reason::Input(_)));
    // Too few random bytes.
    assert!(matches!(refuse(&mut e, &centre_url(1), &code, none, &random[..63]), Reason::Input(_)));
    // A centre the code has no seed for.
    assert!(matches!(refuse(&mut e, &centre_url(1), &code, EnrolOptions { centre_id: Some(2), ..none }, &random), Reason::Input(_)));
    // 6.2: a seed from a code is not a network component, whatever the caller says it saw.
    let network = EnrolOptions { observed: Some(Observed { channel: 3, subtype: 0, kex: 1 }), ..none };
    assert_eq!(refuse(&mut e, &centre_url(1), &code, network, &random), Reason::Input("a seed from a code is not a network component"));
    // A code for two centres, and no centre named.
    let two = QrPayload {
        flags: 0,
        introducer_id: Bytes([0x11; 16]),
        enrol_id: Bytes([5; 16]),
        entries: QrEntries::Seeds(vec![QrSeed { centre_id: 1, s: Bytes([6; 32]) }, QrSeed { centre_id: 2, s: Bytes([7; 32]) }]),
    };
    let two = two.to_text().unwrap();
    assert!(matches!(refuse(&mut e, &centre_url(1), &two, none, &random), Reason::Input(_)));

    assert_eq!(e.state(), fresh);
    // With a centre named, the code for two is used.
    net.centres[1].issue([5; 16], [7; 32], Observed::OPTICAL, 2);
    let first = e.enrol_begin_with(&centre_url(2), &two, EnrolOptions { centre_id: Some(2), ..none }, NOW, &random).unwrap();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Enrolled { centre_id: 2, .. })));
    // Not marked as checked: the component is held, and counts for nothing (6.3).
    assert_eq!((e.centres()[0].components, e.centres()[0].components_checked), (1, 0));
    e.set_introducer_checked(2, &[5; 16], true).unwrap();
    assert_eq!(e.centres()[0].components_checked, 1);
}

/// Base64url without padding, written apart from the reader under test.
fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for k in 0..=chunk.len() {
            out.push(A[(n >> (18 - 6 * k) & 63) as usize] as char);
        }
    }
    out
}

#[test]
fn the_text_of_a_code_is_the_one_12_4_gives() {
    // 12.4: "As text, a `QrPayload` is the base64url encoding of its bytes (RFC 4648, section
    // 5) with no padding." The encoder here is written apart from the one the engine reads with.
    let qr = QrPayload { flags: 0, introducer_id: Bytes([0x11; 16]), enrol_id: Bytes([0xFB; 16]), entries: QrEntries::Seeds(vec![QrSeed { centre_id: 1, s: Bytes([0xFF; 32]) }]) };
    let bytes = qr.encode().unwrap();
    assert_eq!(bytes.len(), 78);
    let text = b64(&bytes);
    assert_eq!(text.len(), 104);
    assert!(text.contains('-') || text.contains('_'), "the test reaches the two characters base64url changes");
    assert_eq!(read_code(&text).unwrap(), qr);
    assert_eq!(qr.to_text().unwrap(), text);
    // The other base64 alphabet is not read.
    assert!(matches!(read_code(&text.replace('-', "+").replace('_', "/")), Err(Reason::Input(_))));
}

#[test]
fn a_link_names_a_centre() {
    // The HTTP profile, 7.3: `minicrypt:centre?v=1&u=<origin>&c=<centre_id>`.
    let link = "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1";
    let want = CentreLink { centre_id: 1, url: centre_url(1) };
    assert_eq!(read_centre_link(link), Ok(want.clone()));
    // The order of the parameters does not matter. "One it does not know, given once, is
    // ignored", with a value and without one.
    assert_eq!(read_centre_link("minicrypt:centre?c=1&x=y&u=https%3A%2F%2Fcentre1.example&z&v=1"), Ok(want.clone()));
    // "A reader takes any well-formed escape."
    assert_eq!(read_centre_link("minicrypt:centre?v=1&u=%68ttps%3A%2F%2Fcentre1%2Eexample&c=1"), Ok(want.clone()));
    assert_eq!(read_centre_link("minicrypt:centre?v=1&u=https://centre1.example&c=1"), Ok(want.clone()));
    // "The host is a name of letters, digits, hyphens and dots, or an address in brackets.
    // The port is 1 to 65535."
    for (origin, url) in [
        ("https%3A%2F%2Fmy-centre.example", "https://my-centre.example/.well-known/minicrypt"),
        ("https%3A%2F%2Fcentre1.example%3A1", "https://centre1.example:1/.well-known/minicrypt"),
        ("https%3A%2F%2Fcentre1.example%3A65535", "https://centre1.example:65535/.well-known/minicrypt"),
        // Only `c` is said to have no leading zero.
        ("https%3A%2F%2Fcentre1.example%3A08443", "https://centre1.example:8443/.well-known/minicrypt"),
        ("https%3A%2F%2F192.0.2.7%3A8443", "https://192.0.2.7:8443/.well-known/minicrypt"),
        ("https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D", "https://[2001:db8::1]/.well-known/minicrypt"),
        ("https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D%3A8443", "https://[2001:db8::1]:8443/.well-known/minicrypt"),
    ] {
        assert_eq!(read_centre_link(&format!("minicrypt:centre?v=1&u={origin}&c=1")), Ok(CentreLink { centre_id: 1, url: url.into() }), "{origin}");
    }
    // An origin is lower case in the URL, with its port unless it is the scheme's own.
    assert_eq!(read_centre_link("minicrypt:centre?v=1&u=https%3A%2F%2FCentre1.Example%3A443&c=1"), Ok(want));
    assert_eq!(read_centre_link("minicrypt:centre?v=1&u=https%3a%2f%2fcentre.example%3A8443&c=65535"), Ok(CentreLink { centre_id: 65535, url: "https://centre.example:8443/.well-known/minicrypt".into() }));
    assert_eq!(read_centre_link("minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=0").map(|l| l.centre_id), Ok(0));
    assert_eq!(read_centre_link("minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=10").map(|l| l.centre_id), Ok(10));

    // What the reader refuses.
    for (why, bad) in [
        ("`v`: a reader refuses any other value", "minicrypt:centre?v=2&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("no version", "minicrypt:centre?u=https%3A%2F%2Fcentre1.example&c=1"),
        ("a version that is 1 after decoding", "minicrypt:centre?v=%31&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("no origin", "minicrypt:centre?v=1&c=1"),
        ("no centre", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example"),
        ("a parameter given twice: the version", "minicrypt:centre?v=1&v=1&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("a parameter given twice: the origin", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("a parameter given twice: the centre", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1&c=1"),
        ("a parameter given twice: one the reader does not know", "minicrypt:centre?v=1&x=y&u=https%3A%2F%2Fcentre1.example&c=1&x=w"),
        ("a parameter given twice: one the reader does not know, with no value", "minicrypt:centre?v=1&z&u=https%3A%2F%2Fcentre1.example&c=1&z"),
        ("a parameter with no name: an `&` at the end", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1&"),
        ("a parameter with no name: two `&` together", "minicrypt:centre?v=1&&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("a parameter with no name: an `&` at the start", "minicrypt:centre?&v=1&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("a parameter with no name, and a value", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1&=x"),
        ("`u`: a host with an underscore", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre_1.example&c=1"),
        ("`u`: a host that ends in two dots", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example..&c=1"),
        ("`u`: a host that is one dot", "minicrypt:centre?v=1&u=https%3A%2F%2F.&c=1"),
        ("`u`: white space before the port", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3A%20443&c=1"),
        ("`u`: white space after the port", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3A443%20&c=1"),
        ("`u`: white space after the scheme", "minicrypt:centre?v=1&u=https%20%3A%2F%2Fcentre1.example&c=1"),
        ("`u`: a host with a percent sign", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre%251.example&c=1"),
        ("`u`: a host with a letter that is not ASCII", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentr%C3%A9.example&c=1"),
        ("`u`: port 0", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3A0&c=1"),
        ("`u`: port 65536", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3A65536&c=1"),
        ("`u`: a port with a sign", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3A%2B443&c=1"),
        ("`u`: a port and no host", "minicrypt:centre?v=1&u=https%3A%2F%2F%3A443&c=1"),
        ("`u`: a name in brackets", "minicrypt:centre?v=1&u=https%3A%2F%2F%5Bcentre1.example%5D&c=1"),
        ("`u`: an IPv4 address in brackets", "minicrypt:centre?v=1&u=https%3A%2F%2F%5B192.0.2.7%5D&c=1"),
        ("`u`: something after the brackets", "minicrypt:centre?v=1&u=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5Dx&c=1"),
        ("`u`: port 0 after the brackets", "minicrypt:centre?v=1&u=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D%3A0&c=1"),
        ("`u`: a bracket that does not close", "minicrypt:centre?v=1&u=https%3A%2F%2F%5B2001%3Adb8%3A%3A1&c=1"),
        ("`c`: a leading zero", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=01"),
        ("`c`: two zeros", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=00"),
        ("`c`: empty", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c="),
        ("`c`: a sign", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=+1"),
        ("`c`: not decimal", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=0x1"),
        ("`c`: a digit after decoding", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=%31"),
        ("`c`: more than a centre_id holds", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=65536"),
        ("`u`: a percent sign with nothing after", "minicrypt:centre?v=1&u=https%3A%2&c=1"),
        ("`u`: no scheme", "minicrypt:centre?v=1&u=centre1.example&c=1"),
        ("`u`: another scheme", "minicrypt:centre?v=1&u=ftp%3A%2F%2Fcentre1.example&c=1"),
        ("`u`: an origin has no path", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%2F.well-known%2Fminicrypt&c=1"),
        ("`u`: nor a slash at its end", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%2F&c=1"),
        ("`u`: white space around it", "minicrypt:centre?v=1&u=%20https%3A%2F%2Fcentre1.example&c=1"),
        ("`u`: white space after it", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%20&c=1"),
        ("`u`: a line end after it", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%0A&c=1"),
        ("`u`: a plus sign is itself, and no space", "minicrypt:centre?v=1&u=+https%3A%2F%2Fcentre1.example&c=1"),
        ("white space before the link", " minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("white space after the link", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1 "),
        ("a line end after the link", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1\n"),
        ("white space after a parameter the reader does not know", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1&x=y "),
        ("a line end after a parameter the reader does not know", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1&x=y\r\n"),
        ("white space inside the link", "minicrypt:centre?v=1&x=a b&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("a control character after the link", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example&c=1&x=\u{0}"),
        ("`u`: the scheme is `https`, in lower case", "minicrypt:centre?v=1&u=HTTPS%3A%2F%2Fcentre1.example&c=1"),
        ("`u`: an `http` origin", "minicrypt:centre?v=1&u=http%3A%2F%2Fcentre1.example&c=1"),
        ("`u`: an `http` origin at the loopback address, with the development setting off", "minicrypt:centre?v=1&u=http%3A%2F%2F127.0.0.1%3A4000&c=1"),
        ("`u`: a port that is no number", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3Aweb&c=1"),
        ("`u`: an empty port", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3A&c=1"),
        ("`u`: no host", "minicrypt:centre?v=1&u=https%3A%2F%2F&c=1"),
        ("`u`: a query", "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre1.example%3Fa&c=1"),
        ("`u`: a user", "minicrypt:centre?v=1&u=https%3A%2F%2Fa%40centre1.example&c=1"),
        ("another link", "minicrypt:enrol?v=1&u=https%3A%2F%2Fcentre1.example&c=1"),
        ("no link", "https://centre1.example"),
    ] {
        assert!(matches!(read_centre_link(bad), Err(Reason::Input(_))), "{why}");
    }
    assert_eq!(read_centre_link("minicrypt:centre?v=2&u=https%3A%2F%2Fcentre1.example&c=1"), Err(Reason::Input("a link of a version this device does not read")));
    // A name is at most 253 bytes, and the stored state gives a URL 255.
    let long = |n: usize| format!("minicrypt:centre?v=1&u=https%3A%2F%2F{}&c=1", "a".repeat(n));
    assert!(read_centre_link(&long(255)).is_ok() && read_centre_link(&long(256)).is_err());

    // The reader alone gives no leave to enrol: a network component at a place the caller
    // names itself is TLS only, as before.
    use minicrypt_core::structs::ComponentReply;
    let mut net = Net::new(1);
    let reply = ComponentReply { enrol_id: Bytes(net.rng.bytes()), s: Bytes(net.rng.bytes()) }.encode().unwrap();
    let random = net.random();
    let mut other = Engine::open(None).unwrap();
    assert_eq!(other.enrol_network_begin("http://centre2.example", 2, &reply, 0, NOW, &random), Err(Reason::Input("a network component comes over TLS")));
    assert_eq!(other.enrol_network_begin("http://127.0.0.1:4000", 2, &reply, 0, NOW, &random), Err(Reason::Input("a network component comes over TLS")));
    assert_eq!(other.state(), Engine::open(None).unwrap().state());
}

#[test]
fn a_link_is_opened_under_three_guards() {
    // The HTTP profile, 7.3: "Three guards. A device refuses a link whose `c` is not an active
    // centre of the manifest it holds. A link never changes where the device reaches a centre
    // it already has an account at: the device keeps the origin it has. And before it enrols,
    // the device shows its owner the origin and the centre's number, and goes on only if the
    // owner agrees."
    use minicrypt_core::structs::{ComponentReply, ComponentRequest};
    const NOT_ACTIVE: Reason = Reason::Input("the link names no active centre of the manifest held");
    const EXISTS: Reason = Reason::Refused(Refused::State("an association with that centre exists"));
    let link = |origin: &str, c: u16| format!("minicrypt:centre?v=1&u={}&c={c}", origin.replace(':', "%3A").replace('/', "%2F"));
    let mut net = Net::new(2);
    let random = net.random();
    let kex = tls_kex(true, Some(4588)).unwrap();
    // A component of the centre's, as a `ComponentReply` the caller fetched.
    let component = |net: &mut Net, id: u16, kex: u8| {
        let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
        net.centres[usize::from(id) - 1].issue(enrol_id, seed, Observed { channel: 3, subtype: 0, kex }, 1);
        ComponentReply { enrol_id: Bytes(enrol_id), s: Bytes(seed) }.encode().unwrap()
    };

    // The first guard. A device that holds no manifest opens no link.
    let mut e = Engine::open(None).unwrap();
    let empty = e.state();
    assert_eq!(e.link_offer(&link("https://centre1.example", 1)), Err(NOT_ACTIVE));
    // The manifest held has centre 1 as active and centre 2 as suspended. It does not name 3.
    let _ = e.device_mut().set_operators(Operators::with_status(&[(1, 7, 1), (2, 8, 2)])).unwrap();
    for c in [0u16, 2, 3, 65535] {
        assert_eq!(e.link_offer(&link("https://centre1.example", c)), Err(NOT_ACTIVE), "centre {c}");
    }
    // 12.1: "A reader treats every value but 1 as not active".
    for status in [0u8, 2, 3, 255] {
        let _ = e.device_mut().set_operators(Operators::with_status(&[(1, 7, status)])).unwrap();
        assert_eq!(e.link_offer(&link("https://centre1.example", 1)), Err(NOT_ACTIVE), "status {status}");
    }
    let _ = e.device_mut().set_operators(Operators::with_status(&[(1, 7, 1), (2, 8, 2)])).unwrap();
    // A link that does not read is refused as the reader refuses it.
    assert_eq!(e.link_offer("minicrypt:centre?v=2&u=https%3A%2F%2Fcentre1.example&c=1"), Err(Reason::Input("a link of a version this device does not read")));
    assert_eq!(e.link_offer(&link("http://centre1.example", 1)), Err(Reason::Input("not a link that names a centre")));
    assert_eq!(e.link_offer(&link("http://127.0.0.1:4000", 1)), Err(Reason::Input("not a link that names a centre")));

    // The third guard. What the engine hands over is for the owner to see: the origin and
    // the centre's number. Nothing is stored by it, and nothing is to send.
    let before = e.state();
    let offer = e.link_offer(&link("https://Centre1.Example:443", 1)).unwrap();
    assert_eq!((offer.centre_id(), offer.origin(), offer.kept()), (1, "https://centre1.example", false));
    assert_eq!(e.link_offer(&link("https://centre1.example:8443", 1)).unwrap().origin(), "https://centre1.example:8443");
    assert!(e.state() == before && !e.busy());
    // Only the owner's yes gives what an enrolment takes: where to ask, and what.
    let agreed = offer.agree();
    assert_eq!((agreed.centre_id(), agreed.url()), (1, centre_url(1).as_str()));
    assert_eq!(ComponentRequest::decode(&agreed.request().unwrap()).unwrap(), ComponentRequest { centre_id: 1 });
    let reply = component(&mut net, 1, kex);
    // The first guard is made again when the enrolment begins: the manifest held may have
    // changed since the owner was asked.
    let _ = e.device_mut().set_operators(Operators::with_status(&[(1, 7, 2), (2, 8, 1)])).unwrap();
    assert_eq!(e.enrol_link_begin(&agreed, &reply, kex, NOW, &random), Err(NOT_ACTIVE));
    assert!(!e.busy() && e.centres().is_empty());
    let _ = e.device_mut().set_operators(Operators::new(&[(1, 7), (2, 8)])).unwrap();
    // 5.9: an identifier is 0 to 15.
    assert_eq!(e.enrol_link_begin(&agreed, &reply, 16, NOW, &random), Err(Reason::Input("the key exchange of the connection")));
    let first = e.enrol_link_begin(&agreed, &reply, kex, NOW, &random).unwrap();
    assert_eq!((first.url.as_str(), &first.body[56..59]), (centre_url(1).as_str(), &[3, 0, 1][..]));
    // While that enrolment is in progress the owner is asked about no other.
    assert_eq!(e.link_offer(&link("https://centre2.example", 2)), Err(Reason::Busy));
    let Ok(Outcome::Enrolled { centre_id: 1, account_id: first_account, level: 1, kex: 1, .. }) = net.run(&mut e, first) else { panic!("no enrolment") };

    // The second guard. The device has an account at centre 1, and it is whole: a link to
    // that centre is refused, wherever it points (3.2).
    for origin in ["https://centre1.example", "https://elsewhere.example"] {
        assert_eq!(e.link_offer(&link(origin, 1)), Err(EXISTS), "{origin}");
    }
    // An agreement given before the account was made opens nothing now.
    let mut fresh = Engine::open(Some(&empty)).unwrap();
    let _ = fresh.device_mut().set_operators(Operators::new(&[(1, 7)])).unwrap();
    let elsewhere = fresh.link_offer(&link("https://elsewhere.example", 1)).unwrap();
    assert_eq!((elsewhere.origin(), elsewhere.kept()), ("https://elsewhere.example", false));
    let elsewhere = elsewhere.agree();
    let reply = component(&mut net, 1, kex);
    assert_eq!(e.enrol_link_begin(&elsewhere, &reply, kex, NOW, &random), Err(EXISTS));
    // 6.6: the account is in doubt, and a new enrolment may replace it. A link to the origin
    // the device has is offered as it is.
    assert!(inspect::put_account_in_doubt(e.device_mut(), 1));
    let same = e.link_offer(&link("https://centre1.example", 1)).unwrap();
    assert_eq!((same.origin(), same.kept()), ("https://centre1.example", false));
    // A link that names another origin for that centre moves nothing: "the device keeps the
    // origin it has". The owner is shown that one, and told.
    let other = e.link_offer(&link("https://elsewhere.example", 1)).unwrap();
    assert_eq!((other.centre_id(), other.origin(), other.kept()), (1, "https://centre1.example", true));
    // The agreement to the other origin, given to a device with no account there, is to
    // another place than this device keeps. It opens nothing here.
    assert_eq!(e.enrol_link_begin(&elsewhere, &reply, kex, NOW, &random), Err(Reason::Input("the owner agreed to another origin for that centre")));
    assert!(!e.busy());
    assert_eq!(e.centres().iter().map(|i| (i.account_id, i.url.clone())).collect::<Vec<_>>(), [(first_account, centre_url(1))]);
    // The enrolment that replaces the account asks the centre where the device has it.
    let agreed = other.agree();
    assert_eq!(agreed.url(), centre_url(1));
    let first = e.enrol_link_begin(&agreed, &reply, kex, NOW, &random).unwrap();
    assert_eq!(first.url, centre_url(1));
    let Ok(Outcome::Enrolled { centre_id: 1, account_id: second_account, .. }) = net.run(&mut e, first) else { panic!("no enrolment") };
    assert_ne!(second_account, first_account);
    assert_eq!(e.centres().iter().map(|i| (i.account_id, i.url.clone(), i.account_in_doubt)).collect::<Vec<_>>(), [(second_account, centre_url(1), false)]);
    // And the old account is closed there too (6.6).
    assert_eq!(e.revokes().iter().map(|o| o.url.clone()).collect::<Vec<_>>(), [centre_url(1)]);

    // A centre the device has no account at is reached where the link says.
    let offer = e.link_offer(&link("https://centre2.example", 2)).unwrap();
    assert_eq!((offer.centre_id(), offer.origin(), offer.kept()), (2, "https://centre2.example", false));
    let agreed = offer.agree();
    let reply = component(&mut net, 2, kex);
    let first = e.enrol_link_begin(&agreed, &reply, kex, NOW, &random).unwrap();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Enrolled { centre_id: 2, level: 1, .. })));

    // An account the device reaches over a plain connection, as one from a code may be. Its
    // origin is kept, and no `ComponentRequest` goes there: section 4 of the profile.
    let mut plain = Engine::open(None).unwrap();
    let _ = plain.device_mut().set_operators(Operators::new(&[(1, 7)])).unwrap();
    let mut far = Net::new(1);
    let code = far.code(1);
    let first = plain.enrol_begin("http://centre1.example", &code, NOW, &random).unwrap();
    let resp = far.centres[0].handle(&first.body).unwrap();
    let Step::Send(ping) = plain.handle(Incoming::Reply(resp), NOW, &random) else { panic!("no ping") };
    let resp = far.centres[0].handle(&ping.body).unwrap();
    assert!(matches!(plain.handle(Incoming::Reply(resp), NOW, &random), Step::Done(Outcome::Enrolled { centre_id: 1, .. })));
    assert!(inspect::put_account_in_doubt(plain.device_mut(), 1));
    for origin in ["https://centre1.example", "https://elsewhere.example"] {
        assert_eq!(plain.link_offer(&link(origin, 1)), Err(Reason::Input("a network component comes over TLS")), "{origin}");
        // Nor under the development setting: that origin is not the loopback address.
        assert_eq!(plain.link_offer_development(&link(origin, 1)), Err(Reason::Input("a network component comes over TLS")), "{origin}");
    }
}

#[test]
fn the_development_setting_takes_a_plain_origin_at_the_loopback_address() {
    // The HTTP profile, 7.3: "Under the development setting of section 4.1, a reader MAY take
    // an `http` origin at the loopback address." 4.1: "An implementation MAY offer a setting,
    // off by default, that takes a plain connection from the loopback address as if it were
    // TLS and records identifier 15 for it."
    use minicrypt_core::structs::ComponentReply;
    let link = |origin: &str| format!("minicrypt:centre?v=1&u={}&c=1", origin.replace(':', "%3A").replace('/', "%2F").replace('[', "%5B").replace(']', "%5D"));
    // The loopback address, written as an address: 127.0.0.0/8, and ::1.
    for (origin, url) in [
        ("http://127.0.0.1:4000", "http://127.0.0.1:4000/.well-known/minicrypt"),
        ("http://127.0.0.1", "http://127.0.0.1/.well-known/minicrypt"),
        ("http://127.255.0.9:80", "http://127.255.0.9/.well-known/minicrypt"),
        ("http://[::1]:4000", "http://[::1]:4000/.well-known/minicrypt"),
        ("http://[::1]", "http://[::1]/.well-known/minicrypt"),
    ] {
        assert_eq!(read_centre_link_development(&link(origin)), Ok(CentreLink { centre_id: 1, url: url.into() }), "{origin}");
        // The setting is off unless it is asked for.
        assert_eq!(read_centre_link(&link(origin)), Err(Reason::Input("not a link that names a centre")), "{origin}");
    }
    // With the setting on, a link to an `https` origin reads as it does without.
    assert_eq!(read_centre_link_development(&link("https://centre1.example")), Ok(CentreLink { centre_id: 1, url: centre_url(1) }));
    // A plain origin anywhere else is refused, and a name is not an address.
    for origin in [
        "http://centre1.example",
        "http://localhost:4000",
        "http://localhost",
        "http://128.0.0.1:4000",
        "http://126.255.255.255",
        "http://192.168.1.1",
        "http://0.0.0.0:4000",
        "http://127.0.0.1.example:4000",
        "http://127.1:4000",
        "http://[::2]:4000",
        "http://[::]:4000",
        "http://[::1].example:4000",
        "HTTP://127.0.0.1:4000",
        "http://127.0.0.1:4000/",
        "ftp://127.0.0.1",
    ] {
        assert_eq!(read_centre_link_development(&link(origin)), Err(Reason::Input("not a link that names a centre")), "{origin}");
    }
    // Everything else about a link is as it is without the setting.
    assert!(read_centre_link_development("minicrypt:centre?v=2&u=http%3A%2F%2F127.0.0.1&c=1").is_err());
    assert!(read_centre_link_development("minicrypt:centre?v=1&u=http%3A%2F%2F127.0.0.1&c=01").is_err());
    assert!(read_centre_link_development(" minicrypt:centre?v=1&u=http%3A%2F%2F127.0.0.1&c=1").is_err());

    // The component came over the plain connection, and the device reports identifier 15.
    let mut net = Net::new(1);
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
    net.centres[0].issue(enrol_id, seed, Observed { channel: 3, subtype: 0, kex: 15 }, 1);
    let reply = ComponentReply { enrol_id: Bytes(enrol_id), s: Bytes(seed) }.encode().unwrap();
    let random = net.random();
    let mut e = Engine::open(None).unwrap();
    // Not to an origin that is not the loopback address, nor over TLS: that is the other call.
    for url in ["http://centre1.example", "http://localhost:4000", "https://127.0.0.1:4000", "https://centre1.example", "http://128.0.0.1", "http://[::1].example:4000", "http://127.0.0.1.example:4000", "http://[::2]:4000"] {
        assert_eq!(e.enrol_network_begin_development(url, 1, &reply, NOW, &random), Err(Reason::Input("the development setting takes a plain connection to the loopback address only")), "{url}");
    }
    assert!(!e.busy());
    let first = e.enrol_network_begin_development("http://127.0.0.1:4000", 1, &reply, NOW, &random).unwrap();
    assert_eq!((first.url.as_str(), &first.body[56..59]), ("http://127.0.0.1:4000/.well-known/minicrypt", &[3, 0, 15][..]));
    assert!(e.busy());
    assert_eq!(e.enrol_network_begin_development("http://127.0.0.1:4000", 1, &reply, NOW, &random), Err(Reason::Busy));
    // The fixture's centre is found by its URL, so the activation is carried there by hand.
    let resp = net.centres[0].handle(&first.body).unwrap();
    let Step::Send(ping) = e.handle(Incoming::Reply(resp), NOW, &random) else { panic!("no ping") };
    let resp = net.centres[0].handle(&ping.body).unwrap();
    assert!(matches!(e.handle(Incoming::Reply(resp), NOW, &random), Step::Done(Outcome::Enrolled { centre_id: 1, level: 1, kex: 15, .. })));
    // "Identifier 15 earns no credit under any policy (section 5.9)": the record says 15.
    assert_eq!(e.device().components(1).unwrap()[0].record.kex_bit, 15);

    // A link is opened under the three guards of 7.3 with the setting on as with it off.
    const NOT_ACTIVE: Reason = Reason::Input("the link names no active centre of the manifest held");
    assert_eq!(Engine::open(None).unwrap().link_offer_development(&link("http://127.0.0.1:4000")), Err(NOT_ACTIVE));
    let _ = e.device_mut().set_operators(Operators::with_status(&[(1, 7, 2)])).unwrap();
    assert!(inspect::put_account_in_doubt(e.device_mut(), 1));
    assert_eq!(e.link_offer_development(&link("http://127.0.0.1:4000")), Err(NOT_ACTIVE));
    let _ = e.device_mut().set_operators(Operators::new(&[(1, 7)])).unwrap();
    // The device has its account at the loopback address, and keeps that origin. With the
    // setting off, that is no place to ask for a component.
    assert_eq!(e.link_offer(&link("https://centre1.example")), Err(Reason::Input("a network component comes over TLS")));
    let moved = e.link_offer_development(&link("https://centre1.example")).unwrap();
    assert_eq!((moved.centre_id(), moved.origin(), moved.kept()), (1, "http://127.0.0.1:4000", true));
    let offer = e.link_offer_development(&link("http://127.0.0.1:4000")).unwrap();
    assert_eq!((offer.origin(), offer.kept()), ("http://127.0.0.1:4000", false));
    let agreed = offer.agree();
    assert_eq!(agreed.url(), "http://127.0.0.1:4000/.well-known/minicrypt");
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
    net.centres[0].issue(enrol_id, seed, Observed { channel: 3, subtype: 0, kex: 15 }, 1);
    let reply = ComponentReply { enrol_id: Bytes(enrol_id), s: Bytes(seed) }.encode().unwrap();
    // The connection is plain, and its identifier is 15 and no other.
    for kex in [0u8, 1, 14, 16, 255] {
        assert_eq!(e.enrol_link_begin(&agreed, &reply, kex, NOW, &random), Err(Reason::Input("the key exchange of the connection")), "{kex}");
    }
    let first = e.enrol_link_begin(&agreed, &reply, 15, NOW, &random).unwrap();
    assert_eq!((first.url.as_str(), &first.body[56..59]), ("http://127.0.0.1:4000/.well-known/minicrypt", &[3, 0, 15][..]));
}

#[test]
fn the_key_exchange_of_a_tls_connection_by_the_table_of_the_profile() {
    // The HTTP profile, 4.1: "Group of the TLS 1.3 handshake, by its code point in the IANA
    // registry". Every code point is asked, and each row of the table is the whole of its
    // answer.
    let of = |kex: u8| (0..=u16::MAX).filter(|g| tls_kex(true, Some(*g)) == Some(kex)).collect::<Vec<u16>>();
    // "23 to 33, 41, and 256 to 260: a classical group alone".
    assert_eq!(of(0), [23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 41, 256, 257, 258, 259, 260]);
    // "4587 `SecP256r1MLKEM768`, 4588 `X25519MLKEM768`, 4589 `SecP384r1MLKEM1024`, 4590
    // `curveSM2MLKEM768`, 4591 `MLKEM1024X448`".
    assert_eq!(of(1), [4587, 4588, 4589, 4590, 4591]);
    // "513 `MLKEM768`, 514 `MLKEM1024`".
    assert_eq!(of(2), [513, 514]);
    // "Any other code point": 15, and no other identifier is given.
    assert_eq!(of(15).len(), 65536 - 17 - 5 - 2);
    // "ML-KEM-512, alone or in a hybrid, is 15."
    for group in [512, 4585, 4586] {
        assert_eq!(tls_kex(true, Some(group)), Some(15), "{group}");
    }
    // "Any version of TLS before 1.3, whatever the group": 0, and with none.
    for group in [None, Some(29), Some(4588), Some(513), Some(65535)] {
        assert_eq!(tls_kex(false, group), Some(0), "{group:?}");
    }
    // "A party that cannot learn the group neither asks for a component on that connection
    // nor issues one": there is no identifier for not knowing.
    assert_eq!(tls_kex(true, None), None);
}

#[test]
fn a_new_enrolment_replaces_an_account_in_doubt() {
    // 6.6: an add answered by a response that opens and is not as listed. "The device tells
    // its owner, and a new enrolment replaces the account."
    use minicrypt_core::structs::ResponseBody;
    use minicrypt_core::wire::Blob;
    let (mut net, mut e) = enrolled(1);
    let old = e.centres()[0].account_id;
    assert!(!e.centres()[0].account_in_doubt);
    // While the account is whole, a second enrolment at its centre is refused.
    let (code, random) = (net.code(1), net.random());
    assert_eq!(e.enrol_begin(&centre_url(1), &code, NOW, &random), Err(Reason::Refused(Refused::State("an association with that centre exists"))));
    let (account_id, n) = e.device().account(1).unwrap();
    let ck = inspect::chain_key(e.device(), 1).unwrap();
    let _ = e.device_mut().add_component_begin(1, [3; 16], [4; 32], Observed::OPTICAL, [5; 32]).unwrap();
    let body = ResponseBody { status: 0, claim: claim(3), notices: vec![], payload: Blob(vec![0; 105]) }.to_bytes_unchecked();
    let done = e.device_mut().exchange_finish(1, &net.centres[0].seal_response(&account_id, n, &ck, &body)).unwrap().out;
    assert!(!done.as_listed);
    assert!(e.centres()[0].account_in_doubt && !e.centres()[0].revocation_in_doubt);
    assert!(Engine::open(Some(&e.state())).unwrap().centres()[0].account_in_doubt);
    // An enrolment that is begun and given up leaves the old account, and where its centre is.
    let _ = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    e.cancel();
    assert_eq!(e.centres().iter().map(|i| (i.account_id, i.url.clone(), i.account_in_doubt)).collect::<Vec<_>>(), [(old, centre_url(1), true)]);
    // One that completes takes its place.
    let first = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    assert!(e.revokes().is_empty(), "nothing is closed before the new account is made");
    // 6.6: "It sends that request once the new account has completed its first exchange". The
    // activation is answered and the ping is out: the new account is made, and nothing is
    // handed over yet.
    let answer = net.post(&first);
    let Step::Send(ping) = e.handle(answer, NOW, &random) else { panic!("no ping") };
    assert_eq!(e.centres().iter().map(|i| (i.account_id != old, i.exchanges)).collect::<Vec<_>>(), [(true, 0)]);
    assert!(e.revokes().is_empty() && Engine::open(Some(&e.state())).unwrap().revokes().is_empty());
    let Ok(Outcome::Enrolled { centre_id: 1, account_id: new, .. }) = net.run(&mut e, ping) else { panic!("no enrolment") };
    assert_ne!(new, old);
    assert_eq!(e.centres().iter().map(|i| (i.account_id, i.url.clone(), i.account_in_doubt)).collect::<Vec<_>>(), [(new, centre_url(1), false)]);

    // "Where a new enrolment does replace the account, the device then closes the old one
    // with a revoke request (section 6.5), which needs no channel." The engine hands it over,
    // for the centre's URL. The owner had been shown the old secret long before.
    use minicrypt_core::structs::RevokeRequest;
    let revokes = e.revokes();
    let [revoke] = revokes.as_slice() else { panic!("{revokes:?}") };
    let asked = RevokeRequest::decode(&revoke.body).unwrap();
    assert_eq!((revoke.url.as_str(), revoke.resend, asked.centre_id, asked.account_id.0), (centre_url(1).as_str(), false, 1, old));
    assert_eq!(net.centres[0].accounts[&old].revoke_commit, Some(minicrypt_core::kdf::revoke_commit(&asked.r.0)));
    // It is no flow, and it is stored.
    assert!(!e.busy());
    assert_eq!(Engine::open(Some(&e.state())).unwrap().revokes(), revokes);
    // An answer that is lost, and one that is not empty, leave it to be sent again. The HTTP
    // profile, section 3: the response is "Empty, always", and "The request may be sent again".
    net.lose_request = Some(net.posts);
    let lost = net.post(revoke);
    assert!(!e.revoke_answered(revoke, &lost) && net.centres[0].closed.is_empty());
    assert!(!e.revoke_answered(revoke, &Incoming::Reply(vec![0])));
    assert!(!e.revoke_answered(revoke, &Incoming::Reply(minicrypt_core::structs::Refused {}.encode().unwrap())));
    assert_eq!(e.revokes(), revokes);
    // An empty answer to another request drops nothing.
    let other = Outgoing { url: centre_url(1), body: RevokeRequest { centre_id: 1, account_id: Bytes(new), r: asked.r }.encode().unwrap(), resend: false };
    assert!(!e.revoke_answered(&other, &Incoming::Reply(vec![])));
    assert_eq!(e.revokes(), revokes);
    // The centre takes it, answers with nothing, and has closed the old account and no other.
    let answer = net.post(revoke);
    assert_eq!(answer, Incoming::Reply(vec![]));
    assert_eq!(net.centres[0].closed, [old]);
    assert!(e.revoke_answered(revoke, &answer));
    assert!(e.revokes().is_empty() && Engine::open(Some(&e.state())).unwrap().revokes().is_empty());
    assert!(!e.revoke_answered(revoke, &answer), "it is dropped once");
    // The new account is the one the device holds, with its one exchange.
    assert_eq!(e.centres().iter().map(|i| (i.account_id, i.exchanges)).collect::<Vec<_>>(), [(new, 1)]);
    assert!(!net.centres[0].closed.contains(&new));
}

#[test]
fn a_network_component_is_one_the_device_fetched_itself() {
    // 6.2: "A device sends a `ComponentRequest` to a centre over TLS. The centre picks an
    // `enrol_id` and a seed, and returns them in a `ComponentReply`." The caller makes that
    // exchange on its own TLS connection, and says which key exchange the connection had.
    use minicrypt_core::structs::{ComponentReply, ComponentRequest};
    let mut net = Net::new(1);
    let request = Engine::component_request(1).unwrap();
    assert_eq!(ComponentRequest::decode(&request).unwrap(), ComponentRequest { centre_id: 1 });
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
    let observed = Observed { channel: 3, subtype: 0, kex: 1 };
    net.centres[0].issue(enrol_id, seed, observed, 1);
    let reply = ComponentReply { enrol_id: Bytes(enrol_id), s: Bytes(seed) }.encode().unwrap();
    let mut e = Engine::open(None).unwrap();
    operators(&mut e, 1);
    let fresh = e.state();
    let random = net.random();
    // The HTTP profile, section 4: a `ComponentReply` is "TLS only".
    let plain = "http://centre1.example/.well-known/minicrypt";
    assert_eq!(e.enrol_network_begin(plain, 1, &reply, 1, NOW, &random), Err(Reason::Input("a network component comes over TLS")));
    // 5.9: a key exchange is 0 to 15. 255 is "no exchange", which this connection had not.
    for kex in [16, 254, 255] {
        assert_eq!(e.enrol_network_begin(&centre_url(1), 1, &reply, kex, NOW, &random), Err(Reason::Input("the key exchange of the connection")));
    }
    assert_eq!(e.enrol_network_begin(&centre_url(1), 1, &reply[..reply.len() - 1], 1, NOW, &random), Err(Reason::Input("a component reply")));
    assert_eq!(e.state(), fresh);
    // 15 is the last identifier there is.
    let mut last = Engine::open(None).unwrap();
    assert_eq!(&last.enrol_network_begin(&centre_url(1), 1, &reply, 15, NOW, &random).unwrap().body[56..59], &[3, 0, 15][..]);
    let first = e.enrol_network_begin(&centre_url(1), 1, &reply, 1, NOW, &random).unwrap();
    // 12.5: the observed values are bytes 56 to 58 of the request.
    assert_eq!((first.url.as_str(), &first.body[56..59]), (centre_url(1).as_str(), &[3, 0, 1][..]));
    assert_eq!(e.enrol_network_begin(&centre_url(1), 1, &reply, 1, NOW, &random), Err(Reason::Busy));
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Enrolled { level: 1, .. })));
    // 9.3: a network component supports level 1 and the exchange it rode on, with no introducer
    // to check. So a ticket whose device claim is level 1 with that exchange passes 7.3.
    assert_eq!((e.centres()[0].components, e.centres()[0].components_checked), (1, 0));
    assert_eq!(e.device().supported(1), Ok((1, 0b10)));
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { level: 1, .. })));
}

#[test]
fn a_transfer_code_carries_what_its_source_supported() {
    // 6.7, 12.4: a transfer payload names, for each centre, the seed `T` and what the old
    // device's own records supported there. The new device keeps that beside the component.
    for (level, kex_alts) in [(2u8, 0u16), (1, 0b10)] {
        let mut net = Net::new(1);
        let mut e = Engine::open(None).unwrap();
        operators(&mut e, 1);
        let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
        net.centres[0].issue(enrol_id, seed, Observed::TRANSFER, level);
        net.centres[0].pending.get_mut(&enrol_id).unwrap().alts = kex_alts;
        let qr = QrPayload { flags: 1, introducer_id: Bytes([0; 16]), enrol_id: Bytes(enrol_id), entries: QrEntries::Transfer(vec![QrTransfer { centre_id: 1, t: Bytes(seed), level, kex_alts }]) };
        let random = net.random();
        let first = e.enrol_begin(&centre_url(1), &qr.to_text().unwrap(), NOW, &random).unwrap();
        // 12.5: the observed channel is byte 56 of the request. The fixture centre refuses an
        // activation whose observed values differ from its own, so the enrolment's end shows it too.
        assert_eq!(first.body[56], Observed::TRANSFER.channel);
        let outcome = net.run(&mut e, first);
        assert!(matches!(outcome, Ok(Outcome::Enrolled { level: l, .. }) if l == level), "{outcome:?}");
        // 9.3: "Transfer: What the old device said its records supported."
        assert_eq!(e.device().supported(1), Ok((level, kex_alts)));
        assert_eq!(e.device().components(1).unwrap()[0].source, Some((level, kex_alts)));
        // The claim the centre makes for the device is one its records now support (7.3).
        if level == 2 {
            assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { level: 2, .. })));
        }
    }
    // A transfer payload that the caller says came by another channel: refused, and nothing stored.
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    let qr = QrPayload { flags: 1, introducer_id: Bytes([0; 16]), enrol_id: Bytes([5; 16]), entries: QrEntries::Transfer(vec![QrTransfer { centre_id: 1, t: Bytes([6; 32]), level: 2, kex_alts: 0 }]) };
    let (fresh, random) = (e.state(), net.random());
    let optical = EnrolOptions { observed: Some(Observed::OPTICAL), ..EnrolOptions::default() };
    let got = e.enrol_begin_with(&centre_url(1), &qr.to_text().unwrap(), optical, NOW, &random);
    assert_eq!(got, Err(Reason::Refused(Refused::Input("a source for a component that is no transfer"))));
    assert_eq!(e.state(), fresh);
    // A source that said less than the centre now claims: the ticket is refused (7.3, check 4).
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    operators(&mut e, 1);
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
    net.centres[0].issue(enrol_id, seed, Observed::TRANSFER, 2);
    let qr = QrPayload { flags: 1, introducer_id: Bytes([0; 16]), enrol_id: Bytes(enrol_id), entries: QrEntries::Transfer(vec![QrTransfer { centre_id: 1, t: Bytes(seed), level: 1, kex_alts: 0 }]) };
    let random = net.random();
    let first = e.enrol_begin(&centre_url(1), &qr.to_text().unwrap(), NOW, &random).unwrap();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Enrolled { level: 2, .. })));
    assert_eq!(e.device().supported(1), Ok((1, 0)));
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::DeviceClaim)));
}

#[test]
fn a_response_that_is_not_as_listed_ends_an_enrolment() {
    // 6.8: a response that opens and is not as listed completes the exchange, and is a failure.
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    let (code, random) = (net.code(1), net.random());
    let first = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    let reply = net.post(&first);
    let Step::Send(_ping) = e.handle(reply, NOW, &random) else { panic!() };
    let (account_id, _) = e.device().account(1).unwrap();
    let ck = net.centres[0].accounts[&account_id].ck;
    // Status 7 is none of 12.6.
    let mut body = Centre::body(0, &claim(2), 0, None);
    body[0] = 7;
    let odd = net.centres[0].seal_response(&account_id, 0, &ck, &body);
    assert_eq!(e.handle(Incoming::Reply(odd), NOW, &random), Step::Failed(Reason::Status { centre_id: 1, status: minicrypt_device::NOT_AS_LISTED }));
    assert!(!e.busy());
    assert_eq!(e.centres()[0].exchanges, 1);
}

#[test]
fn a_refusal_status_ends_an_enrolment() {
    // 6.8: a response that opens with a refusal status completes the exchange. It is the
    // centre's final answer, and the enrolment says so.
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    let (code, random) = (net.code(1), net.random());
    let first = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    let reply = net.post(&first);
    let Step::Send(_ping) = e.handle(reply, NOW, &random) else { panic!() };
    let (account_id, _) = e.device().account(1).unwrap();
    let ck = net.centres[0].accounts[&account_id].ck;
    let body = Centre::body(5, &claim(2), 0, None);
    let refusal = net.centres[0].seal_response(&account_id, 0, &ck, &body);
    assert_eq!(e.handle(Incoming::Reply(refusal), NOW, &random), Step::Failed(Reason::Status { centre_id: 1, status: 5 }));
    assert!(!e.busy());
    assert_eq!(e.centres()[0].exchanges, 1);
}

#[test]
fn a_close_record_ends_the_session() {
    let (mut net, mut e) = paired(1, false);
    net.sign_in(&mut e).unwrap();
    let out = e.send_begin(b"x", NOW).unwrap();
    let sess_id: [u8; 16] = out.body[6..22].try_into().unwrap();
    let close = net.site.seal_record(&sess_id, &minicrypt_core::structs::RecordContent::Close);
    assert_eq!(e.handle(Incoming::Reply(close), NOW, &net.random()), Step::Failed(Reason::SessionLost));
    assert_eq!(e.send_begin(b"x", NOW), Err(Reason::NoSession));
}

#[test]
fn a_record_that_does_not_open_ends_the_session() {
    // A well-formed record whose seal fails, in answer to data. The engine does not pass over
    // it to whatever follows: the session is abandoned (the HTTP profile, 6.4).
    let (mut net, mut e) = paired(1, false);
    net.sign_in(&mut e).unwrap();
    let out = e.send_begin(b"x", NOW).unwrap();
    let Incoming::Reply(mut echo) = net.post(&out) else { panic!() };
    let last = echo.len() - 1;
    echo[last] ^= 1;
    assert_eq!(e.handle(Incoming::Reply(echo), NOW, &net.random()), Step::Failed(Reason::SessionLost));
    assert!(e.last_refusal().is_some());
    assert_eq!(e.send_begin(b"x", NOW), Err(Reason::NoSession));
}

#[test]
fn one_flow_at_a_time() {
    let (mut net, mut e) = enrolled(1);
    let random = net.random();
    assert_eq!(e.handle(Incoming::Nothing, NOW, &random), Step::Failed(Reason::NothingToDo));
    assert_eq!(e.resume(NOW, &random), Step::Failed(Reason::NothingToDo));
    let code = net.code(1);
    let _ = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    assert!(e.busy());
    let before = e.state();
    assert_eq!(e.enrol_begin(&centre_url(1), &code, NOW, &random), Err(Reason::Busy));
    assert_eq!(e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random), Err(Reason::Busy));
    assert_eq!(e.sign_in_begin(net.site.site_id, NOW, &random), Err(Reason::Busy));
    assert_eq!(e.send_begin(b"x", NOW), Err(Reason::Busy));
    assert_eq!(e.advance_begin(NOW), Err(Reason::Busy));
    assert_eq!(e.remove_site(&net.site.site_id), Err(Reason::Busy));
    assert_eq!(e.state(), before);
}

// ------------------------------------------------------------------ pairing

#[test]
fn a_pairing_is_tickets_a_first_contact_a_session_and_an_advance() {
    for (n, hybrid) in [(1, false), (1, true), (2, false), (2, true), (3, true)] {
        let (mut net, mut e) = enrolled(n);
        net.log.clear();
        let outcome = net.pair(&mut e, hybrid).unwrap();
        let Outcome::Paired { site_id, pairing_id, profile, mode, level, below_floor, received } = outcome else { panic!("{outcome:?}") };
        assert_eq!(site_id, net.site.site_id);
        assert_eq!((profile, mode), (if n > 1 { 1 } else { 2 }, if hybrid { 1 } else { 2 }));
        assert_eq!((level, below_floor), (2, false));
        assert!(received.is_empty());
        // One ticket request to each centre, then the site: first contact, open, advance.
        let types: Vec<u8> = net.log.iter().map(|o| o.body[5]).collect();
        let mut want = vec![0x10; usize::from(n)];
        want.extend([0x21, 0x30, 0x32]);
        assert_eq!(types, want);
        for (k, o) in net.log.iter().enumerate() {
            let url = if k < usize::from(n) { centre_url(k as u16 + 1) } else { "https://example.com/.well-known/minicrypt".to_string() };
            assert_eq!((&o.url, o.resend), (&url, false));
        }
        // Step 7 of 7.5: the first advance is made, and both ends are at generation 1.
        assert_eq!(net.site.pairings[&pairing_id].gen, 1);
        assert!(net.in_sync(&e) && !e.busy());
        let info = &e.sites()[0];
        assert_eq!((info.service_name.as_str(), info.generation, info.active, info.records), ("example.com", 1, true, 1));
        assert_eq!((info.pairing_id, info.identity_hash, info.refresh_pending), (pairing_id, net.site.identity_hash, false));
        assert_eq!(e.assurance(&site_id, NOW), Ok((2, false)));
    }
}

#[test]
fn a_pairing_survives_any_one_loss_and_a_restart_at_every_step() {
    let mut runs = 0;
    for (n, hybrid) in [(1, true), (2, false)] {
        for restart in [false, true] {
            // Posts without loss: n tickets, the first contact, the open, the advance.
            for k in 0..usize::from(n) + 3 {
                for request in [false, true] {
                    let (mut net, mut e) = enrolled(n);
                    (net.posts, net.restart) = (0, restart);
                    net.log.clear();
                    if request {
                        net.lose_request = Some(k);
                    } else {
                        net.lose_response = Some(k);
                    }
                    let outcome = net.pair(&mut e, hybrid);
                    assert!(matches!(outcome, Ok(Outcome::Paired { .. })), "n {n}, loss at {k}, request {request}: {outcome:?}");
                    assert!(net.in_sync(&e), "n {n}, loss at {k}, request {request}");
                    assert_eq!(e.sites()[0].generation, 1);
                    assert!(!e.busy());
                    if k <= usize::from(n) {
                        // To a centre, and the first contact: the same bytes again.
                        assert_eq!(net.log[k].body, net.log[k + 1].body);
                        assert!(net.log[k + 1].resend);
                    } else {
                        // 8.5: a `SessionOpen` is never sent again. A new one is built.
                        assert_ne!(net.log[k].body, net.log[k + 1].body);
                        assert_eq!(net.log[k + 1].body[5], 0x30);
                    }
                    runs += 1;
                }
            }
        }
    }
    assert_eq!(runs, 2 * 2 * (4 + 5));
}

#[test]
fn a_pairing_resumes_after_a_restart_between_any_two_steps() {
    // The restart falls after the reply is handled and the state stored, before the send.
    for stop in 0..4 {
        let (mut net, mut e) = enrolled(1);
        let random = net.random();
        let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
        for _ in 0..stop {
            let reply = net.post(&out);
            let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!() };
            out = next;
        }
        let mut e = Engine::open(Some(&e.state())).unwrap();
        let Step::Send(again) = e.resume(NOW, &net.random()) else { panic!("stop {stop}") };
        assert_eq!(again.url, out.url);
        if stop < 2 {
            assert_eq!((&again.body, again.resend), (&out.body, true), "stop {stop}");
        }
        assert!(matches!(net.run(&mut e, again), Ok(Outcome::Paired { .. })), "stop {stop}");
        assert!(net.in_sync(&e));
    }
}

#[test]
fn a_centre_that_refuses_a_ticket_is_left_out() {
    // Three centres, one of which answers "Unknown site". The site asks for two.
    let (mut net, mut e) = enrolled(3);
    net.site.policy.min_centres = 2;
    net.centres[0].ticket_status = 2;
    let outcome = net.pair(&mut e, true).unwrap();
    assert!(matches!(outcome, Outcome::Paired { profile: 1, .. }), "{outcome:?}");
    assert_eq!(legs(&net), [2, 3]);
    assert!(net.in_sync(&e));
    // 7.7: "Too few centres reachable: First contact fails. No downgrade." With two centres
    // the one ticket that came is not made into a pairing under T.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    net.centres[0].ticket_status = 2;
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::TicketCount)));
    assert!(!e.busy() && e.sites().is_empty() && net.site.pairings.is_empty());
    // The device refused to build the request, and nothing is kept of the site.
    let stored = e.state();
    assert_eq!(stored[stored.len() - 5..], [0, 0, 0, 0, 0], "no site, no flow");

    // Every centre refuses: the pairing fails, and says what each answered.
    let (mut net, mut e) = enrolled(2);
    net.centres[0].ticket_status = 2;
    net.centres[1].ticket_status = 3;
    assert_eq!(net.pair(&mut e, true), Err(Reason::NoTickets(vec![(1, 2), (2, 3)])));
    assert!(!e.busy() && e.sites().is_empty());
    assert!(net.site.pairings.is_empty());
    // Nothing is kept of the site: the state is what an engine with the two centres and no
    // flow would hold, and a sign-in finds no pairing.
    let random = net.random();
    assert_eq!(e.sign_in_begin(net.site.site_id, NOW, &random), Err(Reason::NoPairing));
    let stored = e.state();
    e.cancel();
    assert_eq!(e.state(), stored);
    assert_eq!(stored[stored.len() - 5..], [0, 0, 0, 0, 0], "no site, no flow");
}

#[test]
fn the_devices_own_checks_end_a_pairing() {
    // 7.3: a ticket that lives 601 seconds. The device refuses before anything reaches the site.
    let (mut net, mut e) = enrolled(1);
    net.centres[0].lie.life = Some(601);
    net.log.clear();
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::TicketLife)));
    assert!(net.log.iter().all(|o| o.url == centre_url(1)));
    assert!(!e.busy() && e.sites().is_empty() && net.site.pairings.is_empty());

    // 7.1: fewer tickets than the site's policy asks for.
    let (mut net, mut e) = enrolled(2);
    net.centres[1].ticket_status = 2;
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::TicketCount)));
    assert!(!e.busy());

    // 6.3: a component whose introducer nobody checked supports no claim.
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    operators(&mut e, 1);
    let (code, random) = (net.code(1), net.random());
    let first = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    net.run(&mut e, first).unwrap();
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::DeviceClaim)));
}

#[test]
fn a_response_no_trusted_key_signed_is_silence() {
    let (mut net, mut e) = enrolled(1);
    net.log.clear();
    let random = net.random();
    let mut terms = net.terms(true);
    terms.online_keys[0].public_key[0] ^= 1;
    let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &random).unwrap();
    for _ in 0..2 {
        let reply = net.post(&out);
        let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!() };
        out = next;
    }
    // The first contact was answered, the signature did not verify, and the request is kept.
    assert_eq!((net.log[1].body[5], e.last_refusal()), (0x21, Some(Refused::Signature)));
    assert_eq!((&out.body, out.resend), (&net.log[1].body, true));
    assert!(e.sites().is_empty());
    // With no key at all, the same.
    let (mut net, mut e) = enrolled(1);
    let mut terms = net.terms(false);
    terms.online_keys.clear();
    let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &random).unwrap();
    for _ in 0..2 {
        let reply = net.post(&out);
        let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!() };
        out = next;
    }
    assert_eq!(e.last_refusal(), Some(Refused::Certificate));
    assert!(e.sites().is_empty());
    // The owner gives up. Nothing of the site is left.
    e.cancel();
    assert!(!e.busy() && e.sites().is_empty());
    assert_eq!(e.device().contact_request(&net.site.site_id), None);
}

#[test]
fn a_first_contact_whose_tickets_expired_starts_again_with_new_ones() {
    let (mut net, mut e) = enrolled(1);
    let random = net.random();
    let ticket = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    let reply = net.post(&ticket);
    let Step::Send(fc) = e.handle(reply, NOW, &net.random()) else { panic!() };
    assert_eq!(fc.body[5], 0x21);
    let expiry = e.device().contact_expiry(&net.site.site_id).unwrap();
    assert_eq!(expiry, NOW + 600);
    // 7.7: silence before the tickets expire: the same bytes.
    assert_eq!(e.handle(Incoming::Nothing, expiry - 1, &net.random()), Step::Send(Outgoing { resend: true, ..fc.clone() }));
    // At expiry: a new bind and a new ticket request.
    let Step::Send(again) = e.handle(Incoming::Nothing, expiry, &net.random()) else { panic!() };
    assert_eq!((again.url.as_str(), again.body[5], again.resend), (centre_url(1).as_str(), 0x10, true));
    assert_ne!(again.body, ticket.body);
    assert_eq!(e.device().contact_request(&net.site.site_id), None);
    for c in &mut net.centres {
        c.now = expiry;
    }
    net.site.now = expiry;
    assert!(matches!(net.run(&mut e, again), Ok(Outcome::Paired { .. })));
    assert!(net.in_sync(&e));
}

#[test]
fn every_repeat_is_bounded() {
    // 7.7: "Every repeat is bounded. A device that resends, or starts again, does so a bounded
    // number of times, and then tells its owner." At each step of a pairing with two centres,
    // the peer answers with something the engine cannot use: silence, an empty body, or bytes
    // that are no message. The engine repeats as often as its limit allows, and then gives up.
    // Nothing stored has moved, and `resume` takes the flow up again. One request is not a
    // repeat: the open under the second candidate key, which is tried once (8.5).
    const LIMIT: u32 = 5;
    for hostile in [Incoming::Nothing, Incoming::Reply(vec![]), Incoming::Reply(vec![0x4D; 64])] {
        let (mut net, mut e) = enrolled(2);
        e.set_repeat_limit(LIMIT);
        let random = net.random();
        let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
        let mut seen = Vec::new();
        for step in 0.. {
            assert!(step < 20, "the flow does not end");
            // Each kind of request meets the hostile peer once.
            let kind = (out.url.clone(), out.body[5]);
            if !seen.contains(&kind) {
                seen.push(kind);
                let (stored, first) = (e.state(), out.body[5]);
                let (mut repeats, mut sends) = (0, 0);
                let end = loop {
                    match e.handle(hostile.clone(), NOW, &net.random()) {
                        Step::Send(next) => {
                            repeats += u32::from(next.resend);
                            sends += 1;
                            assert!(repeats <= LIMIT, "{hostile:?}, type {first:#04x}: more repeats than the limit");
                            assert!(sends <= LIMIT + 1, "{hostile:?}, type {first:#04x}: requests that are not counted");
                            // A session is in memory, and a lost one is followed by a new open.
                            // Every other request comes again as the same bytes.
                            if !matches!(first, 0x30 | 0x32) {
                                assert!(next.resend);
                                assert_eq!(next.body, out.body);
                            }
                            assert_eq!(e.state(), stored, "{hostile:?}, type {first:#04x}: the stored state moved");
                            out = next;
                        }
                        step => break step,
                    }
                };
                assert_eq!(end, Step::Failed(Reason::GaveUp), "{hostile:?}, type {first:#04x}");
                assert_eq!(repeats, LIMIT, "{hostile:?}, type {first:#04x}");
                // Every request was a repeat but one: after an open that showed nothing, the
                // open under the second candidate key. After an advance that showed nothing,
                // the new session is a repeat from its first open.
                assert_eq!(sends - repeats, u32::from(first == 0x30), "{hostile:?}, type {first:#04x}");
                // The flow is still there, as it was stored, and the owner may take it up again.
                assert!(e.busy());
                assert_eq!(e.state(), stored);
                let Step::Send(again) = e.resume(NOW, &net.random()) else { panic!("{hostile:?}, type {first:#04x}") };
                if !matches!(first, 0x30 | 0x32) {
                    assert_eq!(again.body, out.body);
                }
                out = again;
            }
            let reply = net.post(&out);
            match e.handle(reply, NOW, &net.random()) {
                Step::Send(next) => out = next,
                step => {
                    assert!(matches!(step, Step::Done(Outcome::Paired { .. })), "{step:?}");
                    break;
                }
            }
        }
        // Two ticket requests, the first contact, an open and an advance.
        assert_eq!(seen.len(), 5);
        assert!(net.in_sync(&e));
    }
}

#[test]
fn the_limit_of_repeats_is_the_callers_to_set() {
    // The count starts with each flow, and at the limit the next repeat is not made.
    for limit in [0u32, 1, 3, REPEAT_LIMIT] {
        let (mut net, mut e) = paired(1, false);
        if limit != REPEAT_LIMIT {
            e.set_repeat_limit(limit);
        }
        for _flow in 0..2 {
            let random = net.random();
            let _ = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
            let (mut repeats, mut sends) = (0, 0);
            let end = loop {
                match e.handle(Incoming::Nothing, NOW, &net.random()) {
                    Step::Send(next) => {
                        repeats += u32::from(next.resend);
                        sends += 1;
                        assert!(sends <= limit + 1, "limit {limit}: the flow does not end");
                    }
                    step => break step,
                }
            };
            assert_eq!((end, repeats), (Step::Failed(Reason::GaveUp), limit));
            // A sign-in stores no flow, so nothing is left of it: no attempt to go on with.
            assert!(!e.busy());
            assert_eq!(e.handle(Incoming::Nothing, NOW, &net.random()), Step::Failed(Reason::NothingToDo));
        }
        assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { .. })));
    }
}

#[test]
fn the_count_of_repeats_starts_again_with_each_flow() {
    // A flow that gave up leaves its count at the limit. The flow after it loses one message,
    // and its one repeat is within a limit of one: the count began again.
    use minicrypt_core::structs::ComponentReply;
    let (mut net, mut e) = paired(2, true);
    e.set_repeat_limit(1);
    let give_up = |net: &mut Net, e: &mut Engine| {
        let random = net.random();
        let _ = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
        let mut end = e.handle(Incoming::Nothing, NOW, &net.random());
        for _ in 0..4 {
            if let Step::Send(_) = end {
                end = e.handle(Incoming::Nothing, NOW, &net.random());
            }
        }
        assert_eq!(end, Step::Failed(Reason::GaveUp));
    };
    // A pairing whose first ticket request is lost.
    give_up(&mut net, &mut e);
    net.lose_request = Some(net.posts);
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
    // An enrolment at a new centre, whose activation is lost.
    give_up(&mut net, &mut e);
    net.centres.push(Centre::new(3));
    net.lose_request = Some(net.posts);
    assert!(matches!(net.enrol(&mut e, 3), Ok(Outcome::Enrolled { .. })));
    // The same from a network component.
    give_up(&mut net, &mut e);
    net.centres.push(Centre::new(4));
    let (enrol_id, seed): ([u8; 16], [u8; 32]) = (net.rng.bytes(), net.rng.bytes());
    net.centres[3].issue(enrol_id, seed, Observed { channel: 3, subtype: 0, kex: 1 }, 1);
    let reply = ComponentReply { enrol_id: Bytes(enrol_id), s: Bytes(seed) }.encode().unwrap();
    let random = net.random();
    let first = e.enrol_network_begin(&centre_url(4), 4, &reply, 1, NOW, &random).unwrap();
    net.lose_request = Some(net.posts);
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Enrolled { .. })));
    // And a sign-in after all of them repeats as often as the limit allows, and no more.
    give_up(&mut net, &mut e);
    assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { .. })));
}

#[test]
fn a_site_that_does_not_advance_is_paired_all_the_same_and_asked_once_a_session() {
    // 8.3: "A device MUST advance as the first act of the first session after pairing. If the
    // state record names generation 0, the device tries once more in each later session, and
    // no more than once. The pairing is made all the same."
    let (mut net, mut e) = enrolled(1);
    net.site.stuck = true;
    net.log.clear();
    let outcome = net.pair(&mut e, true).unwrap();
    let Outcome::Paired { pairing_id, .. } = outcome else { panic!("{outcome:?}") };
    // The ticket, the first contact, one open and one advance. No second session is opened.
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x10, 0x21, 0x30, 0x32]);
    assert!(net.log.iter().all(|o| !o.resend));
    assert!(!e.busy());
    let info = &e.sites()[0];
    assert_eq!((info.generation, info.active), (0, true));
    assert_eq!(net.site.pairings[&pairing_id].gen, 0);
    // The pairing is usable as it is: the session of the pairing carries data.
    let out = e.send_begin(b"hello", NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"hello".to_vec()])));
    // "No more than once": the session has had its advance, and the engine builds no other.
    assert_eq!(e.advance_begin(NOW), Err(Reason::AdvanceTried));

    // Each later session: the open, and one advance, whatever its answer.
    for _session in 0..3 {
        net.log.clear();
        let stored = e.state();
        let outcome = net.sign_in(&mut e).unwrap();
        assert!(matches!(outcome, Outcome::SignedIn { generation: 0, .. }), "{outcome:?}");
        assert_eq!(net.log.iter().map(|o| (o.body[5], o.resend)).collect::<Vec<_>>(), [(0x30, false), (0x32, false)]);
        assert_eq!(net.site.pairings[&pairing_id].gen, 0);
        // The session stands, and nothing stored has moved.
        assert_eq!(e.advance_begin(NOW), Err(Reason::AdvanceTried));
        let out = e.send_begin(b"again", NOW).unwrap();
        assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"again".to_vec()])));
        assert_eq!(e.state(), stored);
        assert_eq!(net.log.len(), 3, "the refused advance sent nothing");
    }

    // When the site does advance, the one try of that session is enough.
    net.site.stuck = false;
    net.log.clear();
    assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 1, .. })));
    assert_eq!(net.log.len(), 2);
    assert!(net.in_sync(&e));
    // At generation 1 an advance is the owner's to ask for again.
    let out = e.advance_begin(NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Advanced { generation: 2, received: vec![] }));
    // And once the device is past generation 0, a sign-in is an open and no more.
    net.log.clear();
    assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 2, .. })));
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x30]);
}

#[test]
fn the_one_try_of_a_later_session_is_not_repeated_when_its_answer_is_lost() {
    // 8.3: "no more than once". The answer to the one advance of a later session is lost. The
    // HTTP profile, 6.4: the session is abandoned, and the engine opens no other on its own.
    let (mut net, mut e) = enrolled(1);
    net.site.stuck = true;
    net.pair(&mut e, true).unwrap();
    let random = net.random();
    let open = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
    let reply = net.post(&open);
    let Step::Send(advance) = e.handle(reply, NOW, &net.random()) else { panic!() };
    assert_eq!((advance.body[5], advance.resend), (0x32, false));
    assert_eq!(e.handle(Incoming::Nothing, NOW, &net.random()), Step::Failed(Reason::SessionLost));
    assert!(!e.busy());
    assert_eq!(e.send_begin(b"x", NOW), Err(Reason::NoSession));
    // The site had the advance, and was not stuck after all: the next sign-in finds it under
    // the next key (8.5), and sends no advance.
    let (mut net, mut e) = enrolled(1);
    net.site.stuck = true;
    net.pair(&mut e, true).unwrap();
    net.site.stuck = false;
    let random = net.random();
    let open = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
    let reply = net.post(&open);
    let Step::Send(advance) = e.handle(reply, NOW, &net.random()) else { panic!() };
    let _lost = net.post(&advance);
    assert_eq!(e.handle(Incoming::Nothing, NOW, &net.random()), Step::Failed(Reason::SessionLost));
    net.log.clear();
    assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 1, .. })));
    // The open under the current key, which the site no longer holds, and the one under the next.
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x30, 0x30]);
    assert!(net.in_sync(&e));
}

#[test]
fn a_centre_whose_tickets_are_always_expired_is_given_up() {
    // 7.3 gives the device no check of a ticket's times against a clock, so a centre can hand
    // out tickets that expired long ago, and the site answers nothing to them. Each silence
    // then finds the tickets past their expiry and starts again with new ones (7.7). Starting
    // again is a repeat. It is counted, the engine gives up at its limit, and the stored state
    // does not grow.
    let (mut net, mut e) = enrolled(1);
    net.centres[0].lie.issued_at = Some(NOW - 100_000);
    let random = net.random();
    let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    assert!(!out.resend);
    let size = e.state().len();
    let mut rounds = 0;
    let end = loop {
        assert!(rounds <= REPEAT_LIMIT, "the flow does not end");
        assert_eq!(out.body[5], 0x10);
        let reply = net.post(&out);
        let Step::Send(fc) = e.handle(reply, NOW, &net.random()) else { panic!("round {rounds}") };
        assert_eq!(fc.body[5], 0x21);
        assert_eq!(net.post(&fc), Incoming::Reply(vec![]), "the site answers nothing to an expired ticket");
        match e.handle(Incoming::Reply(vec![]), NOW, &net.random()) {
            Step::Send(next) => {
                assert!(next.resend, "round {rounds}: starting again is a repeat");
                out = next;
            }
            step => break step,
        }
        rounds += 1;
        // An outstanding ticket request, and nothing kept of the rounds before.
        assert_eq!(e.state().len(), size, "round {rounds}");
    };
    assert_eq!((end, rounds), (Step::Failed(Reason::GaveUp), REPEAT_LIMIT));
    assert_eq!(e.state().len(), size);
    assert!(e.busy() && e.sites().is_empty() && net.site.pairings.is_empty());
    e.cancel();
    assert!(!e.busy());
}

// ------------------------------------------------------------------ what layer 5 supplies

/// The legs of the record the site last built.
fn legs(net: &Net) -> Vec<u16> {
    minicrypt_core::structs::AssuranceRecord::decode(&net.site.last_ar).unwrap().legs.iter().map(|l| l.centre_id).collect()
}

#[test]
fn the_default_profile_follows_the_operators() {
    // 7.1: the default profile is "F for a device with associations at two or more centres
    // under different operators. T otherwise."
    // Two centres, two operators: F, with both tickets.
    let (mut net, mut e) = enrolled(2);
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert_eq!(legs(&net), [1, 2]);
    // Two centres of one operator: T, with one ticket. The site asks for one contribution.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    let _ = e.device_mut().set_operators(Operators::new(&[(1, 7), (2, 7)])).unwrap();
    net.site.operators = [(1, 7), (2, 7)].into();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 2, .. })));
    assert_eq!(legs(&net), [1]);
    // Where the manifest held names neither centre, such centres count as one: the default is
    // T. And no ticket is asked of either (7.5, check 6), so nothing reaches a centre.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    let _ = e.device_mut().set_operators(Operators::default()).unwrap();
    net.log.clear();
    assert_eq!(net.pair(&mut e, true), Err(Reason::NoTickets(vec![(1, NOT_IN_USE), (2, NOT_IN_USE)])));
    assert!(net.log.is_empty() && !e.busy() && e.sites().is_empty());
    // Three centres, two of one operator: F, and all three tickets go.
    let (mut net, mut e) = enrolled(3);
    net.site.policy.min_centres = 2;
    let _ = e.device_mut().set_operators(Operators::new(&[(1, 7), (2, 7), (3, 8)])).unwrap();
    net.site.operators = [(1, 7), (2, 7), (3, 8)].into();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert_eq!(legs(&net), [1, 2, 3]);
    // "The default profile is worked out when a pairing starts, from the associations the
    // device then holds". One operator at the start: T. The manifest held names two before the
    // tickets have come, and the pairing stays under T.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    let _ = e.device_mut().set_operators(Operators::new(&[(1, 7), (2, 7)])).unwrap();
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &net.random()).unwrap();
    operators(&mut e, 2);
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Paired { profile: 2, .. })));
    assert_eq!(legs(&net), [1]);
    // "Under T it uses one ticket. It may ask more than one of its centres, and which ticket
    // it uses is its own choice." The owner names T, both centres are asked, and the first
    // ticket is the one.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    let terms = PairTerms { profile: Some(2), ..net.terms(true) };
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &net.random()).unwrap();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Paired { profile: 2, .. })));
    assert_eq!(legs(&net), [1]);
    // 6.8: an account with a retirement stored is closed to the device. It is not asked, and
    // it is no association: the one centre that is left makes profile T.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    let _ = e.device_mut().retire_begin(2).unwrap();
    net.log.clear();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 2, .. })));
    assert_eq!(legs(&net), [1]);
    assert!(net.log.iter().all(|o| o.url != centre_url(2)));
}

#[test]
fn two_centres_of_one_operator_are_one_contribution() {
    // 7.5, check 2: "The tickets come from at least `min_centres` distinct operators." The
    // site asks for two, and the device's two centres have one operator. Nothing reaches the site.
    let (mut net, mut e) = enrolled(2);
    let _ = e.device_mut().set_operators(Operators::new(&[(1, 7), (2, 7)])).unwrap();
    net.log.clear();
    let terms = PairTerms { profile: Some(1), ..net.terms(true) };
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &net.random()).unwrap();
    assert_eq!(net.run(&mut e, first), Err(Reason::Refused(Refused::TicketCount)));
    assert!(net.log.iter().all(|o| o.url != "https://example.com/.well-known/minicrypt"));
    assert!(!e.busy() && e.sites().is_empty());
}

#[test]
fn an_old_copy_of_the_sites_record_stops_a_pairing() {
    // 7.3, check 5: "`site_state` names no later version of the site's record than the one the
    // device holds. If it does, the device stops, fetches the record (section 10.8) and starts
    // again with new tickets."
    let (mut net, mut e) = enrolled(1);
    net.centres[0].record_version = 2;
    net.log.clear();
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::RecordVersion)));
    assert!(net.log.iter().all(|o| o.url == centre_url(1)), "nothing reached the site");
    assert!(!e.busy() && e.sites().is_empty() && net.site.pairings.is_empty());
    // The caller fetches the record, and the pairing starts again with new tickets.
    net.site.record_version = 2;
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
    assert!(net.in_sync(&e));
    // A centre that holds an older version than the device is no reason to stop.
    let (mut net, mut e) = enrolled(1);
    net.site.record_version = 5;
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
}

#[test]
fn a_centre_whose_leg_a_breach_touches_is_left_out() {
    // 7.7: "A breach touches a centre's leg: The device leaves that centre out."
    let old = ((NOW - 60_000) / 3_600) as u32;
    let breach = |centres: &[u16]| PolicyTable { version: 1, trusted_kex: 0b10, declared_break: false, breaches: centres.iter().map(|c| (*c, NOW - 50_000, NOW - 40_000)).collect() };
    // The site's key at centre 1 took effect before the breach ended, and was not renewed.
    let aged = |net: &mut Net, id: u16| {
        let site_id = net.site.site_id;
        net.centres[usize::from(id) - 1].sites.get_mut(&site_id).unwrap().e_eff = old;
        net.site.centres.get_mut(&id).unwrap().e_eff = old;
    };
    let (mut net, mut e) = enrolled(3);
    net.site.policy.min_centres = 2;
    aged(&mut net, 1);
    let _ = e.device_mut().set_policy_table(breach(&[1])).unwrap();
    net.log.clear();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    // Every centre was asked: the device learns `E_eff` from the ticket response (7.3).
    assert_eq!(net.log.iter().filter(|o| o.body[5] == 0x10).count(), 3);
    assert_eq!(legs(&net), [2, 3]);
    assert_eq!(e.assurance(&net.site.site_id, NOW), Ok((2, false)));

    // 7.7: "Too few centres reachable: First contact fails. No downgrade." A device with two
    // operators asks for F, and with one centre left out it has one contribution (7.5, check 2).
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    aged(&mut net, 1);
    let _ = e.device_mut().set_policy_table(breach(&[1])).unwrap();
    net.log.clear();
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::TicketCount)));
    assert!(net.log.iter().all(|o| o.body[5] == 0x10), "nothing reached the site");
    assert!(!e.busy() && e.sites().is_empty());
    // The owner may name T. That is a choice, and the centre is left out all the same.
    let terms = PairTerms { profile: Some(2), ..net.terms(true) };
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &net.random()).unwrap();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Paired { profile: 2, .. })));
    assert_eq!(legs(&net), [2]);

    // 9.5: a key renewed since the breach ended is not touched, and the centre stays in.
    let (mut net, mut e) = enrolled(2);
    let _ = e.device_mut().set_policy_table(breach(&[1])).unwrap();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert_eq!(legs(&net), [1, 2]);

    // Every centre is touched: the device's own check refuses (7.5, check 4), before the site.
    let (mut net, mut e) = enrolled(2);
    aged(&mut net, 1);
    aged(&mut net, 2);
    let _ = e.device_mut().set_policy_table(breach(&[1, 2])).unwrap();
    net.log.clear();
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::BreachedLeg)));
    assert!(net.log.iter().all(|o| o.body[5] == 0x10));
    assert!(!e.busy() && e.sites().is_empty());
}

#[test]
fn a_centre_that_serves_no_tickets_is_not_asked_again() {
    // 6.8: status 6 is "not served", and "the device sends that centre no further request of
    // that type".
    let (mut net, mut e) = enrolled(3);
    net.site.policy.min_centres = 2;
    net.centres[0].unserved = vec![3];
    net.log.clear();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert_eq!(legs(&net), [2, 3]);
    assert_eq!(e.device().not_served(1).unwrap(), [3]);
    assert_eq!(net.log.iter().filter(|o| o.url == centre_url(1)).count(), 1);
    // The next pairing sends centre 1 nothing, though the centre would now serve it.
    e.remove_site(&net.site.site_id).unwrap();
    net.centres[0].unserved.clear();
    net.log.clear();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert!(net.log.iter().all(|o| o.url != centre_url(1)));
    assert_eq!(legs(&net), [2, 3]);
    // 6.8: the device "MAY forget what it learned when it takes a new manifest". The caller
    // says when.
    let _ = e.device_mut().forget_not_served(1).unwrap();
    e.remove_site(&net.site.site_id).unwrap();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert_eq!(legs(&net), [1, 2, 3]);

    // The same where the centre that serves none is the last asked: the pairing goes on with
    // the tickets it has, the first time and every time after.
    let (mut net, mut e) = enrolled(3);
    net.site.policy.min_centres = 2;
    net.centres[2].unserved = vec![3];
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert_eq!(legs(&net), [1, 2]);
    e.remove_site(&net.site.site_id).unwrap();
    net.log.clear();
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { profile: 1, .. })));
    assert!(net.log.iter().all(|o| o.url != centre_url(3)));

    // 7.7: "Too few centres reachable: First contact fails. No downgrade." Two operators make
    // the default F, and one ticket is one contribution.
    let (mut net, mut e) = enrolled(2);
    net.site.policy.min_centres = 1;
    net.centres[1].unserved = vec![3];
    assert_eq!(net.pair(&mut e, true), Err(Reason::Refused(Refused::TicketCount)));
    assert!(!e.busy() && e.sites().is_empty() && net.site.pairings.is_empty());
    // The owner may name T, and the pairing is made with the ticket there is.
    let terms = PairTerms { profile: Some(2), ..net.terms(true) };
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &net.random()).unwrap();
    net.log.clear();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Paired { profile: 2, .. })));
    assert_eq!(legs(&net), [1]);
    assert!(net.log.iter().all(|o| o.url != centre_url(2)));

    // No centre serves tickets: the pairing ends, and says what each answered.
    let (mut net, mut e) = enrolled(2);
    net.centres[0].unserved = vec![3];
    net.centres[1].unserved = vec![3];
    assert_eq!(net.pair(&mut e, true), Err(Reason::NoTickets(vec![(1, 6), (2, 6)])));
    assert!(!e.busy() && e.sites().is_empty());
    // And the next one ends before anything is sent.
    net.log.clear();
    let before = e.state();
    assert_eq!(net.pair(&mut e, true), Err(Reason::NoTickets(vec![(1, 6), (2, 6)])));
    assert!(net.log.is_empty() && !e.busy());
    assert_eq!(e.state(), before);
}

#[test]
fn what_pair_begin_refuses() {
    let (mut net, mut e) = enrolled(1);
    let random = net.random();
    let before = e.state();
    let hash = net.site.identity_hash;
    assert!(matches!(e.pair_begin("ftp://example.com", hash, net.terms(true), NOW, &random), Err(Reason::Input(_))));
    assert!(matches!(e.pair_begin("https://example.com/login", hash, net.terms(true), NOW, &random), Err(Reason::Input(_))));
    assert!(matches!(e.pair_begin(SITE_URL, hash, PairTerms { profile: Some(3), ..net.terms(true) }, NOW, &random), Err(Reason::Input(_))));
    assert_eq!(e.pair_begin(SITE_URL, hash, PairTerms { centres: vec![9], ..net.terms(true) }, NOW, &random), Err(Reason::NoCentre));
    assert_eq!(e.pair_begin(SITE_URL, hash, PairTerms { centres: vec![1, 1, 1, 1, 1], ..net.terms(true) }, NOW, &random), Err(Reason::Input("at most four centres")));
    assert!(matches!(e.pair_begin(SITE_URL, hash, net.terms(true), NOW, &[]), Err(Reason::Input(_))));
    let mut long = net.terms(true);
    long.online_keys[0].public_key = vec![0; 65];
    assert_eq!(e.pair_begin(SITE_URL, hash, long, NOW, &random), Err(Reason::Input("online keys")));
    let mut many = net.terms(true);
    many.online_keys = vec![many.online_keys[0].clone(); 256];
    assert_eq!(e.pair_begin(SITE_URL, hash, many, NOW, &random), Err(Reason::Input("online keys")));
    assert_eq!(e.state(), before);
    assert!(!e.busy());
    // No centre at all.
    let mut fresh = Engine::open(None).unwrap();
    assert_eq!(fresh.pair_begin(SITE_URL, hash, net.terms(true), NOW, &random), Err(Reason::NoCentre));

    // 7.2: a site the device is paired with shows another identity key. Nothing is sent
    // until the owner removes the site.
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
    let before = e.state();
    let mut other = hash;
    other[0] ^= 1;
    assert_eq!(e.pair_begin(SITE_URL, other, net.terms(true), NOW, &random), Err(Reason::Refused(Refused::Pin)));
    assert_eq!(e.state(), before);
    e.remove_site(&net.site.site_id).unwrap();
    assert!(e.sites().is_empty());
    assert!(e.pair_begin(SITE_URL, other, net.terms(true), NOW, &random).is_ok());
}

#[test]
fn a_cancelled_pairing_leaves_a_request_that_the_next_one_completes_first() {
    let (mut net, mut e) = enrolled(1);
    let random = net.random();
    let ticket = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    e.cancel();
    assert!(!e.busy() && e.sites().is_empty());
    // 6.8: the request is still outstanding, and no second one may be built beside it.
    assert_eq!(e.device().outstanding(1), Some(&ticket.body[..]));
    let random = net.random();
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    assert_eq!(first.body, ticket.body);
    net.log.clear();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Paired { .. })));
    // The old request, then a new one whose ticket is used.
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x10, 0x10, 0x21, 0x30, 0x32]);
    assert_ne!(net.log[0].body, net.log[1].body);
    assert!(net.in_sync(&e));
}

#[test]
fn a_cancelled_enrolment_forgets_the_centre() {
    let mut net = Net::new(1);
    let mut e = Engine::open(None).unwrap();
    let (code, random) = (net.code(1), net.random());
    let fresh = e.state();
    let _ = e.enrol_begin(&centre_url(1), &code, NOW, &random).unwrap();
    assert_ne!(e.state(), fresh);
    e.cancel();
    assert_eq!(e.state(), fresh);
    assert!(!e.busy() && e.centres().is_empty());
}

// ------------------------------------------------------------------ sessions

#[test]
fn signing_in_opens_a_session_and_data_and_advances_go_through_it() {
    let (mut net, mut e) = paired(1, true);
    net.log.clear();
    let outcome = net.sign_in(&mut e).unwrap();
    let Outcome::SignedIn { site_id, generation: 1, channel_binding, level: 2, below_floor: false, received } = outcome else { panic!("{outcome:?}") };
    assert_eq!(site_id, net.site.site_id);
    assert!(received.is_empty());
    assert_eq!((net.log.len(), net.log[0].body[5]), (1, 0x30));
    assert_ne!(channel_binding, [0; 32]);
    assert!(!e.busy());

    let out = e.send_begin(b"hello", NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"hello".to_vec()])));
    // The HTTP profile, 6.3: an empty data record asks for what is waiting, and an empty
    // one that comes back is not handed on.
    let out = e.send_begin(b"", NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![])));
    let out = e.advance_begin(NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Advanced { generation: 2, received: vec![] }));
    assert!(net.in_sync(&e));
    // A site with nothing waiting answers with an empty body, which here is an answer. The
    // fixture site always answers, so its answer is put aside.
    let out = e.send_begin(b"", NOW).unwrap();
    let _ = net.post(&out);
    assert_eq!(e.handle(Incoming::Reply(vec![]), NOW, &net.random()), Step::Done(Outcome::Received(vec![])));
    // A close record, and the session is gone.
    let close = e.close().unwrap();
    assert_eq!(net.post(&close), Incoming::Reply(vec![]));
    assert_eq!(e.send_begin(b"x", NOW), Err(Reason::NoSession));
    assert_eq!(e.advance_begin(NOW), Err(Reason::NoSession));
    assert_eq!(e.close(), None);
}

#[test]
fn several_records_in_one_response_are_read_in_order() {
    let (mut net, mut e) = paired(1, false);
    net.sign_in(&mut e).unwrap();
    let out = e.send_begin(b"one", NOW).unwrap();
    let Incoming::Reply(mut body) = net.post(&out) else { panic!() };
    // The HTTP profile, 6.1: a run of records needs no framing. The site adds two.
    let sess_id: [u8; 16] = out.body[6..22].try_into().unwrap();
    for text in [&b""[..], b"three"] {
        body.extend(net.site.seal_record(&sess_id, &minicrypt_core::structs::RecordContent::Data(minicrypt_core::wire::Blob(text.to_vec()))));
    }
    assert_eq!(e.handle(Incoming::Reply(body), NOW, &net.random()), Step::Done(Outcome::Received(vec![b"one".to_vec(), b"three".to_vec()])));
}

#[test]
fn data_that_comes_with_a_state_record_is_handed_on() {
    // The HTTP profile, 6.1: the site's "response holds what those records are answered with,
    // a state record for each advance or refresh among them (sections 8.3 and 8.4), and any
    // data the site has waiting for that session." 6.3: an empty record is not handed on.
    let waiting = || vec![b"one".to_vec(), vec![], b"two".to_vec()];
    let handed = vec![b"one".to_vec(), b"two".to_vec()];

    // With the state record of an advance.
    let (mut net, mut e) = paired(1, true);
    net.sign_in(&mut e).unwrap();
    net.site.waiting = waiting();
    let out = e.advance_begin(NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Advanced { generation: 2, received: handed.clone() }));
    // It is handed on once.
    let out = e.send_begin(b"x", NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"x".to_vec()])));
    let out = e.advance_begin(NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Advanced { generation: 3, received: vec![] }));

    // With the state record of the first advance of a pairing (7.5, step 7).
    let (mut net, mut e) = enrolled(1);
    net.site.waiting = waiting();
    let outcome = net.pair(&mut e, true).unwrap();
    let Outcome::Paired { received, .. } = outcome else { panic!("{outcome:?}") };
    assert_eq!(received, handed);

    // With the state record of the one advance of a later session at generation 0 (8.3).
    let (mut net, mut e) = enrolled(1);
    net.site.stuck = true;
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
    let _ = e.close();
    net.site.waiting = waiting();
    let outcome = net.sign_in(&mut e).unwrap();
    let Outcome::SignedIn { generation: 0, received, .. } = outcome else { panic!("{outcome:?}") };
    assert_eq!(received, handed);
    // And what waits when the site answers data comes with that answer, after it.
    net.site.waiting = waiting();
    let out = e.send_begin(b"zero", NOW).unwrap();
    assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"zero".to_vec(), b"one".to_vec(), b"two".to_vec()])));
}

#[test]
fn a_lost_reply_to_a_record_ends_the_session() {
    for (what, junk) in [("lost", None), ("cut short", Some(1)), ("not a record", Some(0)), ("empty", Some(2)), ("data and no state record", Some(3))] {
        let (mut net, mut e) = paired(1, false);
        net.sign_in(&mut e).unwrap();
        let out = e.advance_begin(NOW).unwrap();
        let reply = match (net.post(&out), junk) {
            (_, None) => Incoming::Nothing,
            (Incoming::Reply(mut body), Some(1)) => {
                body.pop();
                Incoming::Reply(body)
            }
            (_, Some(2)) => Incoming::Reply(vec![]),
            // The site's next record in sequence would be this one, had it not stated.
            (Incoming::Reply(state), Some(3)) => {
                let sess_id: [u8; 16] = state[6..22].try_into().unwrap();
                net.site.sessions.get_mut(&sess_id).unwrap().tseq -= 1;
                Incoming::Reply(net.site.seal_record(&sess_id, &minicrypt_core::structs::RecordContent::Data(minicrypt_core::wire::Blob(b"x".to_vec()))))
            }
            _ => Incoming::Reply(vec![0x4D, 0x43, 0, 7, 1, 0x0F]),
        };
        // The HTTP profile, 6.4: the device sends nothing more in that session.
        assert_eq!(e.handle(reply, NOW, &net.random()), Step::Failed(Reason::SessionLost), "{what}");
        assert_eq!(e.send_begin(b"x", NOW), Err(Reason::NoSession));
        // The site advanced. The next sign-in finds it under the next key (8.5), and adopts.
        assert!(!net.in_sync(&e));
        net.log.clear();
        assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 2, .. })), "{what}");
        assert_eq!(net.log.len(), 2);
        assert!(!net.log[0].resend && !net.log[1].resend);
        assert!(net.in_sync(&e));
    }
}

#[test]
fn a_sign_in_tries_each_candidate_and_starts_again() {
    let (mut net, mut e) = paired(1, false);
    let random = net.random();
    let first = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
    let sids = e.device().candidates(&net.site.site_id).unwrap();
    assert_eq!(sids.len(), 2);
    let mut seen = vec![first.clone()];
    for _ in 0..4 {
        let Step::Send(next) = e.handle(Incoming::Nothing, NOW, &net.random()) else { panic!() };
        seen.push(next);
    }
    // Current, next, and then from the first again, which is marked as a retry. No open is
    // sent twice: each has a new nonce.
    let sid = |o: &Outgoing| <[u8; 16]>::try_from(&o.body[6..22]).unwrap();
    assert_eq!(seen.iter().map(sid).collect::<Vec<_>>(), [sids[0].sid, sids[1].sid, sids[0].sid, sids[1].sid, sids[0].sid]);
    assert_eq!(seen.iter().map(|o| o.resend).collect::<Vec<_>>(), [false, false, true, true, true]);
    assert_ne!(seen[0].body, seen[2].body);
    // An accept that does not verify is silence too.
    let Incoming::Reply(mut accept) = net.post(&seen[4]) else { panic!("the site holds the current key") };
    accept[40] ^= 1;
    assert!(matches!(e.handle(Incoming::Reply(accept), NOW, &net.random()), Step::Send(_)));
    assert_eq!(e.last_refusal(), Some(Refused::AcceptTag));
    e.cancel();
    assert!(!e.busy());
    assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { .. })));
}

#[test]
fn what_sign_in_refuses() {
    let (mut net, mut e) = enrolled(1);
    let random = net.random();
    assert_eq!(e.sign_in_begin(net.site.site_id, NOW, &random), Err(Reason::NoPairing));
    assert_eq!(e.send_begin(b"x", NOW), Err(Reason::NoSession));
    assert_eq!(e.remove_site(&[9; 16]), Err(Reason::Refused(Refused::State("no pairing with that site"))));
    net.pair(&mut e, true).unwrap();
    assert!(matches!(e.sign_in_begin(net.site.site_id, NOW, &[0; 31]), Err(Reason::Input(_))));
    assert_eq!(e.sign_in_begin([9; 16], NOW, &random), Err(Reason::NoPairing));
}

#[test]
fn a_pairing_below_its_floor_says_so_at_sign_in() {
    let (mut net, mut e) = paired(1, true);
    // 9.5: the site's leg at the one centre is breached from before the pairing.
    let table = minicrypt_device::policy::PolicyTable { version: 2, trusted_kex: 0, declared_break: false, breaches: vec![(1, 0, u64::MAX)] };
    let _ = e.device_mut().set_policy_table(table).unwrap();
    let outcome = net.sign_in(&mut e).unwrap();
    assert!(matches!(outcome, Outcome::SignedIn { level: 0, below_floor: true, .. }), "{outcome:?}");
}

// ------------------------------------------------------------------ addresses

#[test]
fn a_url_is_a_service_name_and_one_endpoint() {
    let ok = |url: &str, name: &str, post: &str| {
        let e = Endpoint::parse(url).unwrap_or_else(|r| panic!("{url}: {r}"));
        assert_eq!((e.service_name.as_str(), e.url.as_str()), (name, post), "{url}");
    };
    // 6.9: lower case, no trailing dot, the port left out when it is 443, no scheme or path.
    ok("https://example.com", "example.com", "https://example.com/.well-known/minicrypt");
    ok("https://EXAMPLE.com./", "example.com", "https://example.com/.well-known/minicrypt");
    ok("HTTPS://example.com:443", "example.com", "https://example.com/.well-known/minicrypt");
    ok("https://example.com:8443/.well-known/minicrypt", "example.com:8443", "https://example.com:8443/.well-known/minicrypt");
    ok("http://localhost:4000", "localhost:4000", "http://localhost:4000/.well-known/minicrypt");
    ok("http://example.com", "example.com:80", "http://example.com/.well-known/minicrypt");
    ok("http://example.com:443", "example.com", "http://example.com:443/.well-known/minicrypt");
    ok("https://[::1]:8443", "[::1]:8443", "https://[::1]:8443/.well-known/minicrypt");
    ok("https://[::1]", "[::1]", "https://[::1]/.well-known/minicrypt");
    ok("https://xn--bcher-kva.example", "xn--bcher-kva.example", "https://xn--bcher-kva.example/.well-known/minicrypt");
    // A host of 255 bytes is the longest read. One byte more is refused, and so is one long
    // enough to overflow the two-byte length the stored state gives a URL.
    let long = "a".repeat(255);
    assert_eq!(Endpoint::parse(&format!("https://{long}")).unwrap().service_name, long);
    assert_eq!(Endpoint::parse(&format!("https://{long}a")), Err(Reason::Input("the host is too long")));
    assert_eq!(Endpoint::parse(&format!("https://{}", "a".repeat(70_000))), Err(Reason::Input("the host is too long")));
    // "Matching is exact."
    assert_ne!(Endpoint::parse("https://www.example.com").unwrap().site_id(), Endpoint::parse("https://example.com").unwrap().site_id());
    assert_eq!(Endpoint::parse("https://Example.com.").unwrap().site_id(), minicrypt_core::kdf::site_id("example.com"));
    for bad in [
        "example.com",
        "ftp://example.com",
        "https://",
        "https:///path",
        "https://example.com/other",
        "https://example.com/.well-known/minicrypt/x",
        "https://bücher.example",
        "https://user@example.com",
        "https://example.com?x=1",
        "https://example.com#x",
        "https://example.com:",
        "https://example.com:99999",
        "https://example.com:+80",
        "https://example.com:8a",
        "https://.",
        "https://example.com..",
        "https://exa mple.com",
        "",
    ] {
        assert!(matches!(Endpoint::parse(bad), Err(Reason::Input(_))), "{bad}");
    }
}

// ------------------------------------------------------------------ stored state

#[test]
fn the_state_reads_back_at_every_step_and_refuses_anything_else() {
    // States from the middle of every flow.
    let mut states = vec![Engine::open(None).unwrap().state()];
    let mut net = Net::new(2);
    let mut e = Engine::open(None).unwrap();
    for id in 1..=2 {
        // The operators, set between the two enrolments: every state from then on holds them.
        if id == 2 {
            operators(&mut e, 2);
        }
        let (code, random) = (net.code(id), net.random());
        let options = EnrolOptions { introducer_checked: true, ..EnrolOptions::default() };
        let mut out = e.enrol_begin_with(&centre_url(id), &code, options, NOW, &random).unwrap();
        for step in 0.. {
            assert!(step < 20, "the flow does not end");
            states.push(e.state());
            let reply = net.post(&out);
            match e.handle(reply, NOW, &net.random()) {
                Step::Send(next) => out = next,
                step => {
                    assert!(matches!(step, Step::Done(_)));
                    break;
                }
            }
        }
    }
    let random = net.random();
    let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    for step in 0.. {
        assert!(step < 20, "the flow does not end");
        states.push(e.state());
        let reply = net.post(&out);
        match e.handle(reply, NOW, &net.random()) {
            Step::Send(next) => out = next,
            step => {
                    assert!(matches!(step, Step::Done(_)));
                    break;
                }
        }
    }
    states.push(e.state());
    assert_eq!(states.len(), 1 + 2 + 2 + 5 + 1);
    let mut tried = 0;
    for state in &states {
        let back = Engine::open(Some(state)).unwrap();
        assert_eq!(&back.state(), state);
        // Cut short anywhere, or with a byte added: refused, and no panic.
        for cut in 0..state.len() {
            assert!(matches!(Engine::open(Some(&state[..cut])), Err(Reason::Stored(_))), "cut at {cut}");
            tried += 1;
        }
        let mut longer = state.clone();
        longer.push(0);
        assert!(matches!(Engine::open(Some(&longer)), Err(Reason::Stored(_))));
        // One byte changed: either refused, or a state that writes back what was read.
        for i in 0..state.len() {
            let mut changed = state.clone();
            changed[i] ^= 0x55;
            match Engine::open(Some(&changed)) {
                Ok(engine) => assert_eq!(engine.state(), changed, "byte {i}"),
                Err(reason) => assert!(matches!(reason, Reason::Stored(_))),
            }
            tried += 1;
        }
    }
    assert!(tried > 10_000, "{tried}");
    // The fields that are checked by name.
    let state = &states[0];
    let mut wrong = state.clone();
    wrong[0] = b'X';
    assert_eq!(Engine::open(Some(&wrong)).err(), Some(Reason::Stored("not an engine state")));
    // Version 1 was the state of Draft 0.7, which had no version of a site's record. Version 2
    // stored a pairing with no profile, to be worked out when the tickets had come.
    // Version 3 had no reader of layer 5, and no refresh among its flows.
    for other in [0, 1, 2, 3, 5] {
        let mut wrong = state.clone();
        wrong[4] = other;
        assert_eq!(Engine::open(Some(&wrong)).err(), Some(Reason::Stored("version")));
    }
    // A pairing that has asked more centres than it has. The state just after `pair_begin`
    // ends: the index of the centre being asked, a flag, no grants, no statuses, and a flag
    // that says the flow is no refresh.
    let state = &states[5];
    let at = state.len() - 5;
    assert_eq!(state[at..], [0, 0, 0, 0, 0]);
    let mut wrong = state.clone();
    wrong[at] = 2;
    assert!(Engine::open(Some(&wrong)).is_ok(), "two centres, both asked");
    wrong[at] = 3;
    assert_eq!(Engine::open(Some(&wrong)).err(), Some(Reason::Stored("flow")));
    // 8.4: "A refresh has no hybrid input". The same flow stored as a refresh, with the
    // number of records the pairing had: it is read in symmetric-only mode, and not in
    // hybrid mode. The mode stands before the profile.
    let mode = state.len() - 5 - 5 - 32 - 2;
    assert!(matches!(state[mode], 0 | 1));
    let mut as_refresh = state.clone();
    *as_refresh.last_mut().unwrap() = 1;
    as_refresh.extend_from_slice(&[0, 0, 0, 1]);
    as_refresh[mode] = 0;
    assert!(Engine::open(Some(&as_refresh)).is_ok_and(|e| e.busy()));
    as_refresh[mode] = 1;
    assert_eq!(Engine::open(Some(&as_refresh)).err(), Some(Reason::Stored("flow")));
    // The profile of a pairing is stored: it was worked out when the pairing started (7.1).
    // It stands before `bind`, the two centres and the five bytes above. A pairing with none
    // is not read.
    let at = state.len() - 5 - 5 - 32 - 1;
    assert!(matches!(state[at], 1 | 2));
    for other in [0, 3] {
        let mut wrong = state.clone();
        wrong[at] = other;
        assert_eq!(Engine::open(Some(&wrong)).err(), Some(Reason::Stored("profile")));
    }
}

#[test]
fn an_engine_read_from_a_changed_state_never_panics() {
    // A state that reads back after a byte was changed is driven through every call.
    let (mut net, mut e) = paired(1, true);
    let random = net.random();
    let _ = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
    let state = e.state();
    let mut driven = 0;
    for i in 0..state.len() {
        let mut changed = state.clone();
        changed[i] ^= 1 << (i % 8);
        let Ok(mut engine) = Engine::open(Some(&changed)) else { continue };
        let _ = (engine.centres(), engine.sites(), engine.busy(), engine.assurance(&net.site.site_id, NOW));
        let _ = engine.resume(NOW, &random);
        let _ = engine.handle(Incoming::Nothing, NOW, &random);
        let _ = engine.handle(Incoming::Reply(vec![0; 40]), NOW, &random);
        let _ = engine.sign_in_begin(net.site.site_id, NOW, &random);
        let _ = engine.handle(Incoming::Nothing, NOW, &random);
        let _ = engine.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random);
        let _ = engine.handle(Incoming::Reply(vec![1; 90]), NOW, &random);
        engine.cancel();
        let _ = engine.state();
        driven += 1;
    }
    assert!(driven > 400, "{driven}");
}

#[test]
fn noise_from_the_network_changes_nothing_and_never_panics() {
    // At every step of a pairing and a sign-in, the reply is replaced by noise of many
    // shapes. The step asks for the same thing again, or for the next candidate, and the
    // device's own state does not move.
    let (mut net, mut e) = enrolled(1);
    let random = net.random();
    let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    let mut calls = 0;
    for step in 0.. {
        assert!(step < 20, "the flow does not end");
        let good = net.post(&out);
        let Incoming::Reply(body) = &good else { panic!() };
        let mut noise: Vec<Vec<u8>> = vec![vec![], vec![0; 1], out.body.clone(), body[..body.len() - 1].to_vec(), [&body[..], &[0]].concat()];
        for i in (0..body.len()).step_by(body.len() / 40 + 1) {
            // 6.8: the device opens an `ExchangeResponse` with the head it expects, and does
            // not read the head that came: centre, account and counter, bytes 6 to 31.
            if out.body[5] == 0x10 && (6..32).contains(&i) {
                continue;
            }
            let mut flipped = body.clone();
            flipped[i] ^= 0x80;
            noise.push(flipped);
        }
        for junk in noise {
            let stored = e.state();
            let mut probe = Engine::open(Some(&stored)).unwrap();
            let device = probe.device().to_bytes();
            let step = probe.handle(Incoming::Reply(junk), NOW, &random);
            calls += 1;
            if out.body[5] == 0x30 || out.body[5] == 0x32 {
                // A session is in memory: the probe, read from the stored state, has none.
                assert_eq!(step, Step::Failed(Reason::NothingToDo));
            } else {
                assert_eq!(step, Step::Send(Outgoing { resend: true, ..out.clone() }));
            }
            assert_eq!(probe.device().to_bytes(), device);
        }
        match e.handle(good, NOW, &net.random()) {
            Step::Send(next) => out = next,
            step => {
                assert!(matches!(step, Step::Done(Outcome::Paired { .. })));
                break;
            }
        }
    }
    assert!(calls > 150, "{calls}");
    assert_eq!(SitePolicy::default(), net.site.policy);
}

#[test]
fn a_pairing_that_sends_nothing_is_no_flow() {
    // An account that the device holds and the engine was given no address for. The ticket
    // request is built, and there is nowhere to send it.
    let mut net = Net::new(2);
    net.site.policy.min_centres = 1;
    let mut e = Engine::open(None).unwrap();
    operators(&mut e, 2);
    assert!(matches!(net.enrol(&mut e, 1), Ok(Outcome::Enrolled { .. })));
    let _ = enrol(e.device_mut(), &mut net.centres[1], &mut net.rng, Observed::OPTICAL, 2);
    let terms = PairTerms { profile: Some(2), centres: vec![2], ..net.terms(true) };
    let random = net.random();
    assert_eq!(e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &random).err(), Some(Reason::NoCentre));
    assert!(e.device().outstanding(2).is_some(), "the request for centre 2 was built");
    // Nothing was sent, nothing is in progress, and nothing is kept of the site.
    assert!(!e.busy() && e.sites().is_empty());
    assert_eq!(e.sign_in_begin(net.site.site_id, NOW, &random).err(), Some(Reason::NoPairing));
    // The centre the engine can reach gives the ticket.
    let terms = PairTerms { profile: Some(2), centres: vec![1], ..net.terms(true) };
    let first = e.pair_begin(SITE_URL, net.site.identity_hash, terms, NOW, &random).unwrap();
    assert!(matches!(net.run(&mut e, first), Ok(Outcome::Paired { profile: 2, .. })));
}

// ------------------------------------------------------------------ 8.4: refresh

fn refresh(net: &mut Net, e: &mut Engine, terms: RefreshTerms) -> Result<Outcome, Reason> {
    let random = net.random();
    let first = e.refresh_begin(net.site.site_id, terms, NOW, &random)?;
    net.run(e, first)
}

/// Closes the session that is open, as a caller does: the close record goes to the site.
fn close(net: &mut Net, e: &mut Engine) {
    if let Some(out) = e.close() {
        let _ = net.post(&out);
    }
}

#[test]
fn a_refresh_is_tickets_and_one_record_in_a_session() {
    for n in [1u16, 2] {
        for open in [false, true] {
            let (mut net, mut e) = paired(n, true);
            let site_id = net.site.site_id;
            let pairing_id = e.sites()[0].pairing_id;
            close(&mut net, &mut e);
            if open {
                net.sign_in(&mut e).unwrap();
            }
            net.log.clear();
            // The HTTP profile, 6.1: what the site has waiting comes with the state record.
            net.site.waiting = vec![b"waiting".to_vec()];
            let outcome = refresh(&mut net, &mut e, RefreshTerms::default());
            let profile = if n > 1 { 1 } else { 2 };
            assert_eq!(outcome, Ok(Outcome::Refreshed { site_id, generation: 2, profile, level: 2, below_floor: false, received: vec![b"waiting".to_vec()] }), "n {n}, open {open}");
            // A ticket request to each centre, then the site: an open where no session was,
            // and the record that carries the refresh.
            let types: Vec<u8> = net.log.iter().map(|o| o.body[5]).collect();
            let mut want = vec![0x10; usize::from(n)];
            want.extend(if open { vec![0x32] } else { vec![0x30, 0x32] });
            assert_eq!(types, want);
            // 8.4, 8.5: both ends hold the refresh key at the next generation, and `AR'` is
            // appended to the history.
            assert!(net.in_sync(&e) && !e.busy());
            let info = &e.sites()[0];
            assert_eq!((info.generation, info.records, info.refresh_pending, info.profile), (2, 2, false, profile));
            assert_eq!(net.site.pairings[&pairing_id].ars.len(), 2);
            assert_ne!(net.site.pairings[&pairing_id].pk, *kdf::advance(&net.site.pairings[&pairing_id].pk, &pairing_id, 2));
            // The session that carried it goes on.
            let out = e.send_begin(b"after", NOW).unwrap();
            assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"after".to_vec()])));
            // And the next session is under the new key.
            close(&mut net, &mut e);
            assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 2, .. })));
        }
    }
}

#[test]
fn a_refresh_survives_any_one_loss_and_a_restart_at_every_step() {
    let mut runs = 0;
    for n in [1u16, 2] {
        for restart in [false, true] {
            // Posts without loss: n tickets, the open, the record.
            for k in 0..usize::from(n) + 2 {
                for request in [false, true] {
                    let (mut net, mut e) = paired(n, true);
                    close(&mut net, &mut e);
                    (net.posts, net.restart) = (0, restart);
                    net.log.clear();
                    if request {
                        net.lose_request = Some(k);
                    } else {
                        net.lose_response = Some(k);
                    }
                    let outcome = refresh(&mut net, &mut e, RefreshTerms::default());
                    assert!(matches!(outcome, Ok(Outcome::Refreshed { generation: 2, .. })), "n {n}, loss at {k}, request {request}: {outcome:?}");
                    assert!(net.in_sync(&e) && !e.busy(), "n {n}, loss at {k}, request {request}");
                    let info = &e.sites()[0];
                    assert_eq!((info.generation, info.records, info.refresh_pending), (2, 2, false));
                    if k < usize::from(n) {
                        // To a centre: the same bytes again (6.8).
                        assert_eq!(net.log[k].body, net.log[k + 1].body);
                        assert!(net.log[k + 1].resend);
                    } else {
                        // 8.5: a lost open or a lost answer to a record is followed by a new
                        // `SessionOpen`, which shows which key the site holds.
                        assert_eq!(net.log[k + 1].body[5], 0x30);
                        assert_ne!(net.log[k].body, net.log[k + 1].body);
                    }
                    runs += 1;
                }
            }
        }
    }
    assert_eq!(runs, 2 * 2 * (3 + 4));
}

#[test]
fn a_refresh_resumes_after_a_restart_between_any_two_steps() {
    // The restart falls after a reply is handled and the state stored, before the send. At
    // the last stop the record has gone, the site has committed, and the device restarts
    // before it reads the answer.
    for stop in 0..=3 {
        let (mut net, mut e) = paired(1, true);
        close(&mut net, &mut e);
        net.log.clear();
        let random = net.random();
        let mut out = e.refresh_begin(net.site.site_id, RefreshTerms::default(), NOW, &random).unwrap();
        for _ in 0..stop.min(2) {
            let reply = net.post(&out);
            let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!("stop {stop}") };
            out = next;
        }
        if stop == 3 {
            assert_eq!(out.body[5], 0x32);
            let _ = net.post(&out);
            assert_eq!(net.site.pairings[&e.sites()[0].pairing_id].gen, 2);
        }
        let stored = e.state();
        let mut e = Engine::open(Some(&stored)).unwrap();
        assert_eq!(e.state(), stored);
        assert_eq!(e.sites()[0].refresh_pending, stop >= 1, "stop {stop}");
        let Step::Send(again) = e.resume(NOW, &net.random()) else { panic!("stop {stop}") };
        if stop == 0 {
            // The ticket request, as it was.
            assert_eq!((&again.body, again.resend), (&out.body, true));
        } else {
            // 8.4: a device that "cannot tell what became of it" opens a session.
            assert_eq!((again.url.as_str(), again.body[5]), ("https://example.com/.well-known/minicrypt", 0x30));
        }
        let outcome = net.run(&mut e, again);
        assert!(matches!(outcome, Ok(Outcome::Refreshed { generation: 2, .. })), "stop {stop}: {outcome:?}");
        assert!(net.in_sync(&e) && !e.busy());
        // One ticket was asked for, whatever the stop.
        assert_eq!(net.log.iter().filter(|o| o.body[5] == 0x10).count(), 1);
    }
}

#[test]
fn a_refresh_the_site_does_not_commit_is_given_up_with_an_advance() {
    for open in [false, true] {
        let (mut net, mut e) = paired(1, true);
        close(&mut net, &mut e);
        if open {
            net.sign_in(&mut e).unwrap();
        }
        net.site.no_refresh = true;
        net.site.waiting = vec![b"waiting".to_vec()];
        net.log.clear();
        assert_eq!(refresh(&mut net, &mut e, RefreshTerms::default()), Err(Reason::RefreshNotMade));
        // 8.4: "A device that no longer wants a pending refresh, or cannot tell what became
        // of it, advances (section 8.3). There is no other way". The advance follows the
        // refresh in the same session.
        let types: Vec<u8> = net.log.iter().map(|o| o.body[5]).collect();
        assert_eq!(types, if open { vec![0x10, 0x32, 0x32] } else { vec![0x10, 0x30, 0x32, 0x32] });
        let info = &e.sites()[0];
        assert_eq!((info.generation, info.records, info.refresh_pending), (2, 1, false));
        assert!(net.in_sync(&e) && !e.busy());
        // The session stands, and what came with the state records is not lost: it comes
        // with the next thing read.
        let out = e.send_begin(b"x", NOW).unwrap();
        assert_eq!(net.run(&mut e, out), Ok(Outcome::Received(vec![b"waiting".to_vec(), b"x".to_vec()])));
        // The next refresh is a new one, with new tickets.
        net.site.no_refresh = false;
        net.log.clear();
        assert!(matches!(refresh(&mut net, &mut e, RefreshTerms::default()), Ok(Outcome::Refreshed { generation: 3, .. })));
        assert_eq!(net.log[0].body[5], 0x10);
        assert!(net.in_sync(&e));
    }
}

#[test]
fn a_refresh_in_a_session_at_generation_0() {
    // 8.3: "If the state record names generation 0, the device tries once more in each later
    // session, and no more than once." The session a refresh opens is such a session.
    let stuck = || {
        let (mut net, mut e) = enrolled(1);
        net.site.stuck = true;
        assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
        assert_eq!(e.sites()[0].generation, 0);
        close(&mut net, &mut e);
        net.log.clear();
        (net, e)
    };
    // The site answers the advance with generation 0, and commits the refresh.
    let (mut net, mut e) = stuck();
    let outcome = refresh(&mut net, &mut e, RefreshTerms::default());
    assert!(matches!(outcome, Ok(Outcome::Refreshed { generation: 1, .. })), "{outcome:?}");
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x10, 0x30, 0x32, 0x32]);
    assert!(net.in_sync(&e) && !e.busy());
    assert_eq!(e.sites()[0].records, 2);

    // The site answers the advance with generation 0, and does not commit the refresh. This
    // session has had its one advance, so the refresh stays pending.
    let (mut net, mut e) = stuck();
    net.site.no_refresh = true;
    assert_eq!(refresh(&mut net, &mut e, RefreshTerms::default()), Err(Reason::RefreshNotMade));
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x10, 0x30, 0x32, 0x32]);
    let info = &e.sites()[0];
    assert_eq!((info.generation, info.records, info.refresh_pending), (0, 1, true));
    assert!(!e.busy());
    // The advance of the next sign-in gives it up (8.4).
    close(&mut net, &mut e);
    net.site.stuck = false;
    assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 1, .. })));
    let info = &e.sites()[0];
    assert_eq!((info.generation, info.records, info.refresh_pending), (1, 1, false));
    assert!(net.in_sync(&e));

    // The site answers the advance of the session with generation 1: it has advanced, and
    // the advance key is the one both hold. The refresh is dropped (8.5).
    let (mut net, mut e) = stuck();
    net.site.stuck = false;
    assert_eq!(refresh(&mut net, &mut e, RefreshTerms::default()), Err(Reason::RefreshNotMade));
    let info = &e.sites()[0];
    assert_eq!((info.generation, info.records, info.refresh_pending), (1, 1, false));
    assert!(net.in_sync(&e) && !e.busy());
}

#[test]
fn a_refresh_that_was_left_pending_is_taken_up_as_it_is() {
    let (mut net, mut e) = paired(2, true);
    close(&mut net, &mut e);
    net.log.clear();
    // Both tickets come, the request is built and stored as pending, and the owner gives up.
    let random = net.random();
    let mut out = e.refresh_begin(net.site.site_id, RefreshTerms::default(), NOW, &random).unwrap();
    for _ in 0..2 {
        let reply = net.post(&out);
        let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!() };
        out = next;
    }
    assert_eq!(out.body[5], 0x30);
    e.cancel();
    assert!(!e.busy() && e.sites()[0].refresh_pending);
    // A refresh that can send nothing is no flow. Here the pending one is taken up, and
    // there are no random bytes to open its session with.
    let stored = e.state();
    assert_eq!(e.refresh_begin(net.site.site_id, RefreshTerms::default(), NOW, &[]).err(), Some(Reason::Input("too few random bytes")));
    assert!(!e.busy() && e.sites()[0].refresh_pending);
    assert_eq!(e.state(), stored);
    // 8.4: "It MUST NOT start a refresh while another is pending." The next one asks for no
    // ticket, and sends the one that is pending.
    net.log.clear();
    let outcome = refresh(&mut net, &mut e, RefreshTerms::default());
    assert!(matches!(outcome, Ok(Outcome::Refreshed { generation: 2, profile: 1, .. })), "{outcome:?}");
    assert_eq!(net.log.iter().map(|o| o.body[5]).collect::<Vec<_>>(), [0x30, 0x32]);
    assert!(net.in_sync(&e) && !e.busy());
    assert_eq!(e.sites()[0].records, 2);
}

#[test]
fn what_refresh_begin_refuses() {
    let (mut net, mut e) = enrolled(1);
    let site_id = net.site.site_id;
    let random = net.random();
    assert_eq!(e.refresh_begin(site_id, RefreshTerms::default(), NOW, &random).err(), Some(Reason::NoPairing));
    assert!(matches!(net.pair(&mut e, true), Ok(Outcome::Paired { .. })));
    let before = e.state();
    let with = |profile: Option<u8>, centres: &[u16]| RefreshTerms { profile, centres: centres.to_vec() };
    assert_eq!(e.refresh_begin(site_id, with(Some(3), &[]), NOW, &random).err(), Some(Reason::Input("profile")));
    assert_eq!(e.refresh_begin(site_id, with(None, &[2]), NOW, &random).err(), Some(Reason::NoCentre));
    assert_eq!(e.refresh_begin(site_id, with(None, &[1, 1, 1, 1, 1]), NOW, &random).err(), Some(Reason::Input("at most four centres")));
    assert_eq!(e.refresh_begin(site_id, RefreshTerms::default(), NOW, &[]).err(), Some(Reason::Input("too few random bytes")));
    assert_eq!(e.refresh_begin([9; 16], RefreshTerms::default(), NOW, &random).err(), Some(Reason::NoPairing));
    assert!(!e.busy());
    assert_eq!(e.state(), before, "a refusal stores nothing");
    // One flow at a time.
    let _ = e.refresh_begin(site_id, RefreshTerms::default(), NOW, &random).unwrap();
    assert_eq!(e.refresh_begin(site_id, RefreshTerms::default(), NOW, &random).err(), Some(Reason::Busy));
}

// ------------------------------------------------------------------ 8.6: the WireGuard key

#[test]
fn the_wireguard_key_is_derived_from_the_pair_key_of_the_generation_held() {
    let (mut net, mut e) = enrolled(1);
    let site_id = net.site.site_id;
    assert_eq!(e.wg_psk(&site_id).err(), Some(Reason::NoPairing));
    let Ok(Outcome::Paired { pairing_id, .. }) = net.pair(&mut e, true) else { panic!() };
    // 8.6: `Derive(PK_i, "MC1 wg psk", 32)`. The site derives the same from the key it holds.
    let theirs = |net: &Net| *kdf::wg_psk(&net.site.pairings[&pairing_id].pk);
    let first = *e.wg_psk(&site_id).unwrap();
    assert_eq!(first, theirs(&net));
    assert_ne!(first, net.site.pairings[&pairing_id].pk, "it is not the pair key");
    // It changes with every advance and every refresh.
    let out = e.advance_begin(NOW).unwrap();
    assert!(matches!(net.run(&mut e, out), Ok(Outcome::Advanced { generation: 2, .. })));
    let second = *e.wg_psk(&site_id).unwrap();
    assert_eq!(second, theirs(&net));
    assert_ne!(second, first);
    assert!(matches!(refresh(&mut net, &mut e, RefreshTerms::default()), Ok(Outcome::Refreshed { generation: 3, .. })));
    let third = *e.wg_psk(&site_id).unwrap();
    assert_eq!(third, theirs(&net));
    assert!(third != second && third != first);
    // It is the same after a restart, and there is none for a site the device has no pairing
    // with.
    let back = Engine::open(Some(&e.state())).unwrap();
    assert_eq!(*back.wg_psk(&site_id).unwrap(), third);
    assert_eq!(e.wg_psk(&[9; 16]).err(), Some(Reason::NoPairing));
}

#[test]
fn the_wireguard_key_is_given_for_an_active_pairing_only() {
    // 8.6: "The keys of this section are given for an active pairing only: until a side has
    // verified a record from the other, its peer has proved nothing."
    let (mut net, mut e) = enrolled(1);
    let site_id = net.site.site_id;
    let random = net.random();
    let mut out = e.pair_begin(SITE_URL, net.site.identity_hash, net.terms(true), NOW, &random).unwrap();
    // The ticket, the first contact and the open are answered. The advance is not sent yet.
    for _ in 0..3 {
        let reply = net.post(&out);
        let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!() };
        out = next;
    }
    assert_eq!((out.body[5], e.sites()[0].active), (0x32, false));
    assert_eq!(e.wg_psk(&site_id).err(), Some(Reason::Refused(Refused::State("the pairing is not active"))));
    assert!(matches!(net.run(&mut e, out), Ok(Outcome::Paired { .. })));
    assert!(e.wg_psk(&site_id).is_ok());
}

// ------------------------------------------------------------------ layer 5: the reader in the engine

/// A network whose site publishes itself in layer 5, and an engine that reads it. The engine
/// began with the first manifest, by its hash, and holds the first policy table and each
/// centre's snapshot, witnessed. It is enrolled at each of the `n` centres.
fn published_with(n: u16, min_centres: u8) -> (Net, Engine, Layer5) {
    let mut net = Net::new(n);
    (net.site.policy.min_centres, net.site.policy.max_age_days) = (min_centres, 30);
    let site = Published::new("example.com", &net.site.online_pk, net.site.policy);
    net.site.identity_hash = site.record.identity_hash();
    net.site.cert_id = site.cert.cert_id();
    let w = Layer5::new(n, site);
    let mut e = Engine::open(None).unwrap();
    e.layer5_begin(&w.manifest_bytes(), Some(&w.manifest.hash())).unwrap();
    assert_eq!(e.take_policy(&w.policy_message()), Ok(1));
    for id in 1..=n {
        assert!(e.take_snapshot(&w.snapshot_message(id), NOW, true).is_ok());
        assert!(matches!(net.enrol(&mut e, id), Ok(Outcome::Enrolled { .. })));
    }
    (net, e, w)
}

fn published(n: u16) -> (Net, Engine, Layer5) {
    published_with(n, n.max(1) as u8)
}

/// Pins the site from the answers of these centres.
fn pin(e: &mut Engine, w: &Layer5, profile: u8, centres: &[u16]) -> Result<PinReport, Reason> {
    let answers: Vec<(u16, Vec<u8>)> = centres.iter().map(|c| (*c, w.answer(*c))).collect();
    let refs: Vec<(u16, &[u8])> = answers.iter().map(|(c, bytes)| (*c, bytes.as_slice())).collect();
    e.pin(SITE_URL, profile, &refs, None, NOW)
}

fn pair_pinned(net: &mut Net, e: &mut Engine, terms: PinnedTerms) -> Result<Outcome, Reason> {
    let random = net.random();
    let first = e.pair_pinned_begin(SITE_URL, terms, NOW, &random)?;
    net.run(e, first)
}

fn layer5(check: Check) -> Reason {
    Reason::Refused(Refused::Layer5(check))
}

#[test]
fn the_engine_reads_layer_5_and_the_state_machine_takes_what_it_holds() {
    let w = Layer5::new(2, Published::new("example.com", &Site::new("example.com").online_pk, SitePolicy::default()));
    let mut e = Engine::open(None).unwrap();
    // An engine with no reader reads nothing of layer 5.
    assert!(e.layer5().is_none());
    assert_eq!(e.take_manifest(&w.gov.manifest_message(&w.gov.next(&w.manifest), &[0, 1])), Err(Reason::NoManifest));
    assert_eq!(e.take_policy(&w.policy_message()), Err(Reason::NoManifest));
    assert_eq!(e.take_snapshot(&w.snapshot_message(1), NOW, true), Err(Reason::NoManifest));
    assert_eq!(pin(&mut e, &w, 1, &[1, 2]), Err(Reason::NoManifest));
    assert_eq!(e.take_record(&w.site.published().to_bytes_unchecked()), Err(Reason::NoManifest));
    assert_eq!(e.take_certificate(&w.site.site_id, &w.site.cert.to_bytes_unchecked()), Err(Reason::NoManifest));
    assert_eq!(e.pair_pinned_begin(SITE_URL, PinnedTerms::default(), NOW, &[0; RANDOM_LEN]).err(), Some(Reason::NoManifest));
    assert!(e.take_alarms().is_empty());
    let before = e.state();

    // 10.3: "A reader starts from a manifest it was given out of band, pinned in its software."
    let mut other = w.manifest.hash();
    other[0] ^= 1;
    assert_eq!(e.layer5_begin(&w.manifest_bytes(), Some(&other)), Err(layer5(Check::ManifestPinned)));
    assert_eq!(e.state(), before);
    // "A reader refuses to begin from a manifest that is numbered 1 and names another, or
    // that is numbered higher and names none." By its bytes or by its hash, the engine gets
    // no reader from either.
    let names_another = l5::Manifest { prev: Bytes([7; 64]), ..w.manifest.clone() };
    let names_none = l5::Manifest { version: 2, ..w.manifest.clone() };
    for bad in [&names_another, &names_none] {
        assert_eq!(e.layer5_begin(&bad.to_bytes_unchecked(), None), Err(layer5(Check::ManifestBegin)));
        assert_eq!(e.layer5_begin(&bad.to_bytes_unchecked(), Some(&bad.hash())), Err(layer5(Check::ManifestBegin)));
        assert!(e.layer5().is_none());
        assert_eq!(e.state(), before);
    }
    assert_eq!(e.layer5_begin(&w.manifest_bytes(), Some(&w.manifest.hash())), Ok(()));
    // From then on the state machine has the manifest's operators, and table 0.
    assert_eq!(e.device().operators().pairs(), &[(1, operator(1)), (2, operator(2))]);
    assert_eq!(*e.device().policy_table(), PolicyTable { version: 0, trusted_kex: 0b10, declared_break: false, breaches: Vec::new() });
    // A reader begins once: with the same manifest nothing changes, and no other is taken.
    let begun = e.state();
    assert_eq!(e.layer5_begin(&w.manifest_bytes(), None), Ok(()));
    assert_eq!(e.state(), begun);
    let next = w.gov.next(&w.manifest);
    assert_eq!(e.layer5_begin(&next.to_bytes_unchecked(), None), Err(layer5(Check::ManifestPinned)));
    assert_eq!(e.state(), begun);

    assert_eq!(e.take_policy(&w.policy_message()), Ok(1));
    assert_eq!(e.device().policy_table().version, 1);
    for c in [1, 2] {
        assert_eq!(e.take_snapshot(&w.snapshot_message(c), NOW, true).map(|s| (s.seq, s.witnessed)), Ok((1, true)));
    }
    // The reader is stored with the engine's state.
    let stored = e.state();
    let back = Engine::open(Some(&stored)).unwrap();
    assert_eq!(back.layer5(), e.layer5());
    assert_eq!(back.state(), stored);

    // A call that refuses may have changed the reader: it stops using a centre that showed
    // two histories (10.3), and the state machine takes no ticket of that centre from then on.
    let twin = l5::Snapshot { root: Bytes([5; 64]), ..w.snapshot_of(1).clone() };
    assert_eq!(e.take_snapshot(&message(&w.gov.shown(&twin, &[], &w.manifest)), NOW, false), Err(layer5(Check::TwoHistories)));
    assert!(!e.device().operators().active(1) && e.device().operators().active(2));
    assert_eq!(e.take_alarms(), vec![Alarm::TwoHistories { centre_id: 1 }]);
    assert!(e.take_alarms().is_empty(), "the owner is told once");
    // A manifest that suspends centre 2, and a table that declares a break and names a breach.
    let mut suspends = next.clone();
    suspends.centres[1].status = 2;
    assert_eq!(e.take_manifest(&w.gov.manifest_message(&suspends, &[0, 1])), Ok(2));
    assert!(!e.device().operators().active(1) && !e.device().operators().active(2));
    let declared = l5::PolicyTable { version: 2, issued_at: w.table.issued_at + 10, manifest_version: 2, flags: 1, rows: vec![l5::PolicyRow { centre_id: 2, start: NOW - 950_000, end: u64::MAX }], ..w.table.clone() };
    assert_eq!(e.take_policy(&w.gov.policy_message(&declared, &[0, 1])), Ok(2));
    assert_eq!(*e.device().policy_table(), PolicyTable { version: 2, trusted_kex: 0b10, declared_break: true, breaches: vec![(2, NOW - 950_000, u64::MAX)] });
    // A refusal of the reader is the engine's reason, and changes nothing.
    let stored = e.state();
    assert_eq!(e.take_policy(&w.policy_message()), Err(layer5(Check::TableManifest)));
    assert_eq!(e.take_manifest(&w.gov.manifest_message(&suspends, &[0, 1])), Err(layer5(Check::ManifestNumber)));
    assert_eq!(e.state(), stored);
    let back = Engine::open(Some(&stored)).unwrap();
    assert_eq!((back.layer5(), back.device().operators(), back.device().policy_table()), (e.layer5(), e.device().operators(), e.device().policy_table()));
}

#[test]
fn a_pinned_site_is_paired_with_from_what_the_reader_holds() {
    for (n, restart) in [(1u16, false), (2, false), (2, true)] {
        let (mut net, mut e, w) = published(n);
        // 7.2: no pairing with a site that is not pinned.
        assert_eq!(e.pair_pinned_begin(SITE_URL, PinnedTerms::default(), NOW, &net.random()).err(), Some(layer5(Check::NotPinned)));
        assert!(!e.busy());
        let centres: Vec<u16> = (1..=n).collect();
        let profile = if n > 1 { 1 } else { 2 };
        assert_eq!(pin(&mut e, &w, profile, &centres), Ok(PinReport { profile, centres: n as u8, site_asked: false, witnessed: true }));
        assert_eq!(pin(&mut e, &w, profile, &centres), Err(layer5(Check::Pinned)));
        assert_eq!(e.pin("example.com", profile, &[], None, NOW).err(), Some(Reason::Input("a URL begins with https:// or http://")));
        net.restart = restart;
        net.log.clear();
        // The caller names no identity key, no policy and no online key.
        let outcome = pair_pinned(&mut net, &mut e, PinnedTerms::default()).unwrap();
        let Outcome::Paired { site_id, profile: got, mode: 1, level: 2, below_floor: false, .. } = outcome else { panic!("{outcome:?}") };
        assert_eq!((site_id, got), (net.site.site_id, profile));
        assert!(net.in_sync(&e) && !e.busy());
        // The identity is the pinned key's, and the policy sent is the record's.
        assert_eq!(e.sites()[0].identity_hash, kdf::identity_hash(1, &w.site.identity.pk));
        let record = minicrypt_core::structs::AssuranceRecord::decode(&net.site.last_ar).unwrap();
        assert_eq!((record.min_centres, record.max_age_days, record.identity_hash.0), (n as u8, 30, kdf::identity_hash(1, &w.site.identity.pk)));
        // After a restart the site's terms are still the reader's.
        let mut e = Engine::open(Some(&e.state())).unwrap();
        close(&mut net, &mut e);
        assert!(matches!(net.sign_in(&mut e), Ok(Outcome::SignedIn { generation: 1, .. })));
        assert!(matches!(refresh(&mut net, &mut e, RefreshTerms::default()), Ok(Outcome::Refreshed { generation: 2, .. })));
        assert!(net.in_sync(&e));
    }
}

#[test]
fn a_pinned_pairing_checks_the_response_against_the_certificates_the_reader_holds() {
    // The site signs with a key that its record certifies nowhere.
    let (mut net, mut e, w) = published(1);
    pin(&mut e, &w, 2, &[1]).unwrap();
    let other = Site::new("other.example");
    (net.site.online_sk, net.site.online_pk) = (other.online_sk.clone(), other.online_pk.clone());
    net.log.clear();
    let mut out = e.pair_pinned_begin(SITE_URL, PinnedTerms::default(), NOW, &net.random()).unwrap();
    for _ in 0..2 {
        let reply = net.post(&out);
        let Step::Send(next) = e.handle(reply, NOW, &net.random()) else { panic!() };
        out = next;
    }
    assert_eq!((net.log[1].body[5], e.last_refusal()), (0x21, Some(Refused::Signature)));
    assert!(e.sites().is_empty());

    // 10.8: "The holder's clock is no more than 300 seconds before its start, and not after
    // its end." The response comes a second after the certificate has run out, and a second
    // before.
    for (late, refusal) in [(1, Some(Refused::Certificate)), (0, None)] {
        let (mut net, mut e, w) = published(1);
        pin(&mut e, &w, 2, &[1]).unwrap();
        let when = w.site.cert.not_after + late;
        let mut out = e.pair_pinned_begin(SITE_URL, PinnedTerms::default(), NOW, &net.random()).unwrap();
        for _ in 0..2 {
            let reply = net.post(&out);
            let Step::Send(next) = e.handle(reply, when, &net.random()) else { panic!() };
            out = next;
        }
        assert_eq!(e.last_refusal(), refusal);
        assert_eq!(e.sites().is_empty(), late == 1);
    }

    // A certificate the record lists and the device does not hold is fetched by its id, and
    // then the response verifies.
    let (mut net, mut e, w) = published(1);
    let bare = w.site.signed(&w.site.record, &[]);
    let answer = common::layer5::answer(1, 1, &w.leaves, &w.site.site_id, Some(&bare));
    e.pin(SITE_URL, 2, &[(1, &answer)], None, NOW).unwrap();
    assert!(e.layer5().unwrap().online_keys(&w.site.site_id, NOW).is_empty());
    let mut wrong = w.site.cert.clone();
    wrong.not_after += 1;
    assert_eq!(e.take_certificate(&w.site.site_id, &wrong.to_bytes_unchecked()), Err(layer5(Check::CertListed)));
    assert_eq!(e.take_certificate(&w.site.site_id, &w.site.cert.to_bytes_unchecked()), Ok(w.site.cert.cert_id()));
    assert!(matches!(pair_pinned(&mut net, &mut e, PinnedTerms::default()), Ok(Outcome::Paired { .. })));
    // A newer record under the pinned key is taken, and the next refresh is under its policy.
    let second = l5::SiteRecord { version: 2, max_age_days: 15, ..w.site.record.clone() };
    assert_eq!(e.take_record(&w.site.signed(&second, &[]).to_bytes_unchecked()), Ok(2));
    assert_eq!(e.take_record(&w.site.signed(&second, &[]).to_bytes_unchecked()), Err(layer5(Check::RecordNotNewer)));
    (net.site.record_version, net.site.policy.max_age_days) = (2, 15);
    net.centres[0].record_version = 2;
    assert!(matches!(refresh(&mut net, &mut e, RefreshTerms::default()), Ok(Outcome::Refreshed { generation: 2, .. })));
    // 9.4: the record of the refresh carries the policy, and the device checked it byte for
    // byte against the one it worked out from the record it holds.
    assert_eq!(minicrypt_core::structs::AssuranceRecord::decode(&net.site.last_ar).unwrap().max_age_days, 15);
}

#[test]
fn a_first_contact_or_a_refresh_under_profile_f_needs_a_pin_made_under_f() {
    // 10.8: "A first contact under profile F (section 7.5) needs a pin made on those terms."
    let (mut net, mut e, w) = published_with(2, 1);
    let site_id = net.site.site_id;
    assert_eq!(pin(&mut e, &w, 2, &[1]).map(|p| p.profile), Ok(2));
    // The default profile of a device with two operators is F.
    assert_eq!(e.pair_pinned_begin(SITE_URL, PinnedTerms::default(), NOW, &net.random()).err(), Some(layer5(Check::PinProfile)));
    assert_eq!(e.pair_pinned_begin(SITE_URL, PinnedTerms { profile: Some(1), ..PinnedTerms::default() }, NOW, &net.random()).err(), Some(layer5(Check::PinProfile)));
    assert!(!e.busy() && e.sites().is_empty());
    // Under profile T, as it was pinned, the pairing is made.
    let terms = PinnedTerms { profile: Some(2), ..PinnedTerms::default() };
    assert!(matches!(pair_pinned(&mut net, &mut e, terms), Ok(Outcome::Paired { profile: 2, .. })));
    // 7.2: "Every first contact and refresh for that service is verified against the pin."
    let to_f = RefreshTerms { profile: Some(1), ..RefreshTerms::default() };
    assert_eq!(e.refresh_begin(site_id, to_f.clone(), NOW, &net.random()).err(), Some(layer5(Check::PinProfile)));
    assert!(!e.busy() && !e.sites()[0].refresh_pending);
    // "A site pinned under profile T MAY be pinned again under profile F, to the same key."
    // Then the refresh raises the pairing to profile F.
    assert_eq!(pin(&mut e, &w, 1, &[1, 2]).map(|p| p.profile), Ok(1));
    assert_eq!(refresh(&mut net, &mut e, to_f), Ok(Outcome::Refreshed { site_id, generation: 2, profile: 1, level: 2, below_floor: false, received: vec![] }));
    assert!(net.in_sync(&e));
    assert_eq!((e.sites()[0].profile, e.sites()[0].records), (1, 2));
    assert_eq!(legs(&net), [1, 2]);
}

#[test]
fn what_the_reader_holds_decides_which_centres_are_asked_and_which_mode_is_built() {
    // 7.5, check 6: no ticket of a centre that the manifest held does not have as active.
    let (mut net, mut e, w) = published_with(2, 1);
    pin(&mut e, &w, 2, &[1]).unwrap();
    let mut suspends = w.gov.next(&w.manifest);
    suspends.centres[1].status = 2;
    assert_eq!(e.take_manifest(&w.gov.manifest_message(&suspends, &[0, 1])), Ok(2));
    net.log.clear();
    let terms = PinnedTerms { profile: Some(2), centres: vec![2], ..PinnedTerms::default() };
    assert_eq!(pair_pinned(&mut net, &mut e, terms), Err(Reason::NoTickets(vec![(2, NOT_IN_USE)])));
    assert!(net.log.is_empty() && !e.busy());
    // The pin stands under the new manifest, and centre 1 gives the ticket.
    let terms = PinnedTerms { profile: Some(2), ..PinnedTerms::default() };
    let outcome = pair_pinned(&mut net, &mut e, terms);
    assert!(matches!(outcome, Ok(Outcome::Paired { profile: 2, .. })), "{outcome:?} {:?}", e.last_refusal());
    assert_eq!(legs(&net), [1]);
    assert!(net.log.iter().all(|o| o.url != centre_url(2)));
    // One flow at a time, for a pinned site as for any.
    close(&mut net, &mut e);
    let random = net.random();
    let _ = e.pair_pinned_begin(SITE_URL, PinnedTerms { profile: Some(2), ..PinnedTerms::default() }, NOW, &random).unwrap();
    let stored = e.state();
    assert_eq!(e.pair_pinned_begin(SITE_URL, PinnedTerms { profile: Some(2), ..PinnedTerms::default() }, NOW, &random).err(), Some(Reason::Busy));
    assert_eq!(e.state(), stored);
    e.cancel();
    // A second pairing that can ask no centre sends nothing, and what is held of the site
    // from the pairing there is stays: its address, its keys, and the pairing itself.
    let stored = e.state();
    net.log.clear();
    let terms = PinnedTerms { profile: Some(2), centres: vec![2], ..PinnedTerms::default() };
    assert_eq!(pair_pinned(&mut net, &mut e, terms), Err(Reason::NoTickets(vec![(2, NOT_IN_USE)])));
    assert!(net.log.is_empty() && !e.busy());
    assert_eq!(e.state(), stored);
    let out = e.sign_in_begin(net.site.site_id, NOW, &random).unwrap();
    assert!(matches!(net.run(&mut e, out), Ok(Outcome::SignedIn { .. })));

    // 7.5: "While the policy table it holds declares a break (section 11.1) ... a device
    // builds none" in hybrid mode. 11.3: symmetric-only pairings are made as before.
    let (mut net, mut e, w) = published(1);
    pin(&mut e, &w, 2, &[1]).unwrap();
    let declared = l5::PolicyTable { version: 2, issued_at: w.table.issued_at + 10, flags: 1, ..w.table.clone() };
    assert_eq!(e.take_policy(&w.gov.policy_message(&declared, &[0, 1])), Ok(2));
    (net.centres[0].policy_version, net.site.policy_version) = (2, 2);
    net.log.clear();
    assert_eq!(pair_pinned(&mut net, &mut e, PinnedTerms::default()), Err(Reason::Refused(Refused::DeclaredBreak)));
    assert!(net.log.iter().all(|o| o.url != "https://example.com/.well-known/minicrypt"));
    assert!(!e.busy() && e.sites().is_empty());
    let terms = PinnedTerms { hybrid: false, ..PinnedTerms::default() };
    assert!(matches!(pair_pinned(&mut net, &mut e, terms), Ok(Outcome::Paired { mode: 2, .. })));
}
