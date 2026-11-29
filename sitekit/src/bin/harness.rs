//! A line-based harness around `Site`, for the driver that runs it beside the Python model
//! (model_driver/drive.py). For tests only: it prints keys. It needs the feature `inspect`.
//!
//! One command per line on standard input, its arguments separated by spaces. Bytes are hex,
//! and `-` is the empty string. One line comes back for each: `ok` and the results, or `err`
//! and the refusal. The site and its sessions live in this process.
//!
//! | Group | Commands |
//! | --- | --- |
//! | The site | `new`, `config`, `view`, `online`, `pending_limit`, `tick`, `state`, `load` |
//! | 6.10 | `comp_request`, `comp_asking`, `comp_reply`, `comp_forget`, `comp_relay`, `act_begin`, `act_requests`, `act_finish`, `give_up`, `legs` |
//! | 7.5 | `fc` |
//! | 8 | `open`, `record`, `data`, `close`, `wg`, `tls`, `cb`, `delete`, `delete_unused`, `delete_all` |
//! | 9 | `assurance` |
//! | 10 | `pin`, `manifest`, `policy`, `snapshot`, `answer`, `witness`, `take_record`, `install_online`, `signed_record`, `registration`, `entry`, `alerts`, `evidence`, `held` |
//! | Offline | `off_keygen`, `off_public`, `off_record`, `off_cert`, `off_cert_id`, `off_grant`, `off_withdrawal`, `off_for_witness`, `off_announcement` |
//! | Stored values | `chain`, `old`, `pending`, `scheduled`, `pairing`, `pairings`, `history`, `replay`, `responses`, `session`, `sessions` |

#![deny(unsafe_code)]

use std::io::{BufRead, Write as _};

use minicrypt_sitekit::assurance::{Breach, SitePolicy, View};
use minicrypt_sitekit::core::structs::Wire;
use minicrypt_sitekit::core::wire::{from_hex, to_hex};
use minicrypt_sitekit::offline::{self, KeyFile, RecordFields};
use minicrypt_sitekit::{inspect, Component, ContactRandom, Outcome, Refused, Sessions, Site};

type R<T> = Result<T, String>;

struct Args<'a>(std::str::SplitWhitespace<'a>);

impl Args<'_> {
    fn word(&mut self) -> R<&str> {
        self.0.next().ok_or_else(|| "too few arguments".to_string())
    }
    fn num<T: std::str::FromStr>(&mut self) -> R<T> {
        self.word()?.parse().map_err(|_| "not a number".to_string())
    }
    fn bytes(&mut self) -> R<Vec<u8>> {
        match self.word()? {
            "-" => Ok(Vec::new()),
            w => from_hex(w).ok_or_else(|| "not hex".to_string()),
        }
    }
    fn arr<const N: usize>(&mut self) -> R<[u8; N]> {
        self.bytes()?.try_into().map_err(|_| format!("not {N} bytes"))
    }
    /// A list: items separated by commas, or `-` for none.
    fn list(&mut self) -> R<Vec<&str>> {
        Ok(match self.word()? {
            "-" => Vec::new(),
            w => w.split(',').collect(),
        })
    }
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        "-".into()
    } else {
        to_hex(b)
    }
}

fn hexes<T: AsRef<[u8]>>(items: &[T]) -> String {
    if items.is_empty() {
        "-".into()
    } else {
        items.iter().map(|b| hex(b.as_ref())).collect::<Vec<_>>().join(",")
    }
}

fn no(e: Refused) -> String {
    format!("{e:?}")
}

fn parse<T: std::str::FromStr>(w: &str) -> R<T> {
    w.parse().map_err(|_| "not a number".to_string())
}

#[derive(Default)]
struct Harness {
    site: Option<Site>,
    sessions: Sessions,
    /// The state as last stored: what a restart would find.
    stored: Vec<u8>,
}

impl Harness {
    fn site(&mut self) -> R<&mut Site> {
        self.site.as_mut().ok_or_else(|| "no site".to_string())
    }

    /// 5.10: the store comes before the answer.
    fn keep<T>(&mut self, step: minicrypt_sitekit::Step<T>) -> T {
        if let Some(bytes) = step.store {
            self.stored = bytes;
        }
        step.out
    }

    fn run(&mut self, line: &str) -> R<String> {
        let mut a = Args(line.split_whitespace());
        let cmd = a.word()?.to_string();
        Ok(match cmd.as_str() {
            // ---- the site
            "new" => {
                let name = a.word()?.to_string();
                let site = Site::new(&name, &a.arr()?).map_err(no)?;
                self.stored = site.to_bytes();
                let out = format!("{} {}", hex(&site.site_id()), hex(&site.identity_hash()));
                self.site = Some(site);
                self.sessions = Sessions::new();
                out
            }
            "config" => {
                let record_version = a.num()?;
                let policy = SitePolicy { tolerance_f: a.num()?, tolerance_t: a.num()?, min_centres: a.num()?, min_assurance: a.num()?, max_age_days: a.num()? };
                let modes = a.num()?;
                let step = inspect::set_config(self.site()?, record_version, policy, modes);
                self.keep(step);
                String::new()
            }
            // view <policy_version> <kex_trusted> <flags> <centre:start:end,...> <centre:operator,...> <centre,...>
            "view" => {
                let (policy_version, kex_trusted, flags) = (a.num()?, a.num()?, a.num()?);
                let mut breaches = Vec::new();
                for item in a.list()? {
                    let p: Vec<&str> = item.split(':').collect();
                    let [c, s, e] = p.as_slice() else { return Err("a breach is centre:start:end".into()) };
                    breaches.push(Breach { centre_id: parse(c)?, start: parse(s)?, end: parse(e)? });
                }
                let mut operators = Vec::new();
                for item in a.list()? {
                    let (c, o) = item.split_once(':').ok_or("an operator is centre:operator")?;
                    operators.push((parse(c)?, parse(o)?));
                }
                let stopped = a.list()?.into_iter().map(parse).collect::<R<Vec<u16>>>()?;
                let step = inspect::set_view(self.site()?, View { policy_version, kex_trusted, flags, breaches, operators, stopped });
                self.keep(step);
                String::new()
            }
            "online" => {
                let (cert_id, sig_alg, sk, not_before, not_after) = (a.arr()?, a.num()?, a.bytes()?, a.num()?, a.num()?);
                let step = inspect::set_online_key(self.site()?, cert_id, sig_alg, &sk, not_before, not_after);
                self.keep(step);
                String::new()
            }
            "pending_limit" => {
                let limit = a.num()?;
                let step = self.site()?.set_pending_limit(limit);
                self.keep(step);
                String::new()
            }
            "tick" => {
                let now = a.num()?;
                let step = self.site()?.tick(now).map_err(no)?;
                self.keep(step);
                self.sessions.sweep(now);
                String::new()
            }
            "state" => hex(&self.site()?.to_bytes()),
            "stored" => hex(&self.stored),
            // A restart: the site is what was stored, and the sessions are gone.
            "load" => {
                let bytes = a.bytes()?;
                self.site = Some(Site::from_bytes(&bytes).map_err(no)?);
                self.stored = bytes;
                self.sessions = Sessions::new();
                String::new()
            }
            "restart" => {
                self.site = Some(Site::from_bytes(&self.stored).map_err(no)?);
                self.sessions = Sessions::new();
                String::new()
            }

            // ---- 6.10
            "comp_request" => {
                let (centre, now, nonce, rand) = (a.num()?, a.num()?, a.arr()?, a.arr()?);
                let step = self.site()?.component_request(centre, now, nonce, rand).map_err(no)?;
                hex(&self.keep(step))
            }
            // comp_asking <centre>: every request that waits for its reply, oldest first
            "comp_asking" => {
                let centre = a.num()?;
                hexes(&self.site()?.component_requests(centre))
            }
            // comp_reply <centre> <the request the reply answers> <reply> <kex> <now>
            "comp_reply" => {
                let (centre, request, reply, kex, now) = (a.num()?, a.bytes()?, a.bytes()?, a.num()?, a.num()?);
                let step = self.site()?.component_reply(centre, &request, &reply, kex, now).map_err(no)?;
                // A reply that answered a request and brought a component the site does not
                // take: the request is dropped, which is stored, and the answer is the refusal.
                hex(&self.keep(step).map_err(no)?)
            }
            "comp_forget" => {
                let centre = a.num()?;
                let step = self.site()?.component_forget(centre).map_err(no)?;
                self.keep(step);
                String::new()
            }
            // comp_relay <centre> <component_id> <sk> <asked_at> <hop> <kex> <now>
            "comp_relay" => {
                let centre = a.num()?;
                let c = Component { component_id: a.arr()?, sk: a.arr()?, asked_at: a.num()?, hop: a.num()?, kex: a.num()? };
                let now = a.num()?;
                let step = self.site()?.component_relayed(centre, &c, now).map_err(no)?;
                self.keep(step);
                String::new()
            }
            "act_begin" => {
                let (centre, now, nonce) = (a.num()?, a.num()?, a.arr()?);
                let step = self.site()?.activate_begin(centre, now, nonce).map_err(no)?;
                hex(&self.keep(step))
            }
            "act_requests" => {
                let centre = a.num()?;
                hexes(&self.site()?.activation_requests(centre))
            }
            "act_finish" => {
                let (centre, response, now) = (a.num()?, a.bytes()?, a.num()?);
                let step = self.site()?.activate_finish(centre, &response, now).map_err(no)?;
                let done = self.keep(step);
                format!("{} {}", done.g, done.e_eff)
            }
            "give_up" => {
                let (centre, now) = (a.num()?, a.num()?);
                let step = self.site()?.give_up(centre, now).map_err(no)?;
                format!("{:?}", self.keep(step))
            }
            "legs" => {
                let legs = self.site()?.legs();
                let items: Vec<String> = legs
                    .iter()
                    .map(|l| {
                        let pending = l.pending.map_or("-".to_string(), |(id, n)| format!("{}/{n}", hex(&id)));
                        let scheduled = l.scheduled.map_or("-".to_string(), |(g, e)| format!("{g}/{e}"));
                        format!("{}:{}:{}:{}:{}:{}:{}:{}", l.centre_id, l.g, l.e, l.e_eff, u8::from(l.asking), pending, scheduled, hex(&l.claim))
                    })
                    .collect();
                if items.is_empty() {
                    "-".into()
                } else {
                    items.join(",")
                }
            }

            // ---- 7.5
            // fc <now> <pairing_id> <site_nonce> <x_secret> <kem_m> <sig_rand> <FirstContact>
            "fc" => {
                let now = a.num()?;
                let random = ContactRandom { pairing_id: a.arr()?, site_nonce: a.arr()?, x_secret: a.arr()?, kem_m: a.arr()?, sig_rand: a.arr()? };
                let bytes = a.bytes()?;
                let step = self.site()?.first_contact(&bytes, now, &random).map_err(no)?;
                let stored = u8::from(step.store.is_some());
                format!("{} {stored}", hex(&self.keep(step)))
            }

            // ---- 8
            "open" => {
                let (now, nonce, bytes) = (a.num()?, a.arr()?, a.bytes()?);
                let site = self.site.as_ref().ok_or("no site")?;
                let opened = self.sessions.open(site, &bytes, now, nonce).map_err(no)?;
                format!("{} {} {}", hex(&opened.accept), hex(&opened.sess_id), hex(&opened.pairing_id))
            }
            // record <now> <Record>: `ok <what> <state record or -> <data or -> <activated> <stored>`
            "record" => {
                let (now, bytes) = (a.num()?, a.bytes()?);
                let site = self.site.as_mut().ok_or("no site")?;
                let step = self.sessions.record(site, &bytes, now).map_err(no)?;
                let stored = u8::from(step.store.is_some());
                let h = self.keep(step);
                // A record that opened and cannot be used is answered `Refused` (8.2), after
                // what it changed is stored.
                if let Outcome::Unusable(e) = &h.outcome {
                    return Err(no(*e));
                }
                let (what, data) = match &h.outcome {
                    Outcome::Data(d) => ("data".to_string(), hex(d)),
                    Outcome::Advance { moved } => (format!("advance:{}", u8::from(*moved)), "-".into()),
                    Outcome::Refresh(Ok(())) => ("refresh:ok".to_string(), "-".into()),
                    Outcome::Refresh(Err(e)) => (format!("refresh:{e:?}").replace(' ', "_"), "-".into()),
                    Outcome::Close => ("close".to_string(), "-".into()),
                    Outcome::Unusable(_) => ("unusable".to_string(), "-".into()),
                };
                format!("{what} {} {data} {} {stored}", hex(&h.reply.unwrap_or_default()), u8::from(h.activated))
            }
            "data" => {
                let (now, sess_id, data) = (a.num()?, a.arr()?, a.bytes()?);
                hex(&self.sessions.data(&sess_id, &data, now).map_err(no)?)
            }
            "close" => hex(&self.sessions.close(&a.arr()?).map_err(no)?),
            "wg" => {
                let (pairing_id, now) = (a.arr()?, a.num()?);
                hex(&self.site()?.wg_psk(&pairing_id, now).map_err(no)?[..])
            }
            "tls" => {
                let (pairing_id, now) = (a.arr()?, a.num()?);
                let (epsk, identity) = self.site()?.tls_psk(&pairing_id, now).map_err(no)?;
                format!("{} {}", hex(&epsk[..]), hex(&identity))
            }
            "cb" => hex(&self.sessions.channel_binding(&a.arr()?).ok_or("no session")?),
            "delete" => {
                let pairing_id = a.arr()?;
                let step = self.site()?.delete_pairing(&pairing_id).map_err(no)?;
                self.keep(step);
                self.sessions.drop_pairing(&pairing_id);
                String::new()
            }
            "delete_unused" => {
                let now = a.num()?;
                let step = self.site()?.delete_unused(now).map_err(no)?;
                let gone = self.keep(step);
                for id in &gone {
                    self.sessions.drop_pairing(id);
                }
                hexes(&gone)
            }
            "delete_all" => {
                let step = self.site()?.delete_all_pairings().map_err(no)?;
                self.sessions.clear();
                self.keep(step).to_string()
            }

            // ---- 9
            "assurance" => {
                let (pairing_id, now) = (a.arr()?, a.num()?);
                let site = self.site()?;
                format!("{} {}", site.assurance(&pairing_id, now).ok_or("no pairing")?, u8::from(site.protected(&pairing_id, now) == Some(true)))
            }

            // ---- 10
            "pin" => {
                let manifest = a.bytes()?;
                let step = self.site()?.pin_manifest(&manifest).map_err(no)?;
                self.keep(step);
                String::new()
            }
            "manifest" | "policy" | "snapshot" | "take_record" => {
                let (now, bytes) = (a.num()?, a.bytes()?);
                let site = self.site()?;
                let step = match cmd.as_str() {
                    "manifest" => site.take_manifest(&bytes),
                    "policy" => site.take_policy(&bytes),
                    "snapshot" => site.take_snapshot(&bytes, now),
                    _ => site.take_record(&bytes, now),
                }
                .map_err(no)?;
                format!("{:?}", self.keep(step))
            }
            "answer" => {
                let (centre, now, bytes) = (a.num()?, a.num()?, a.bytes()?);
                let step = self.site()?.take_answer(centre, &bytes, now).map_err(no)?;
                let v = self.keep(step);
                format!("{} {} {} {}", v.seq, v.time, u8::from(v.witnessed), hex(&v.entry.map(|e| e.to_bytes_unchecked()).unwrap_or_default()))
            }
            // witness <witness> <centre> <SnapshotMessage> <SiteAnswer>: `ok <witness> <centre> <seq> <time> <entry or ->`
            "witness" => {
                let (witness, centre, snapshot, answer) = (a.num()?, a.num()?, a.bytes()?, a.bytes()?);
                let step = self.site()?.read_witness(witness, centre, &snapshot, &answer).map_err(no)?;
                let v = self.keep(step);
                format!("{} {} {} {} {}", v.witness_id, v.centre_id, v.seq, v.time, hex(&v.entry.map(|e| e.to_bytes_unchecked()).unwrap_or_default()))
            }
            "install_online" => {
                let (now, cert, sk) = (a.num()?, a.bytes()?, a.bytes()?);
                let step = self.site()?.install_online_key(&cert, &sk, now).map_err(no)?;
                hex(&self.keep(step))
            }
            "signed_record" => hex(&self.site()?.signed_record().unwrap_or_default()),
            "registration" => hex(&self.site()?.registration().unwrap_or_default()),
            "entry" => {
                let centre = a.num()?;
                match self.site()?.entry(centre) {
                    Some(v) => format!("{} {} {} {}", v.seq, v.time, u8::from(v.witnessed), hex(&v.entry.map(|e| e.to_bytes_unchecked()).unwrap_or_default())),
                    None => "-".into(),
                }
            }
            "alerts" => {
                let now = a.num()?;
                let alerts: Vec<String> = self.site()?.alerts(now).iter().map(|x| format!("{x:?}").replace(' ', "")).collect();
                if alerts.is_empty() {
                    "-".into()
                } else {
                    alerts.join(";")
                }
            }
            // held: `ok <manifest version or -> <record version or -> <cert_id:not_before:not_after,... or ->`
            "held" => {
                let site = self.site()?;
                let keys: Vec<String> = site.online_keys().iter().map(|(id, from, to)| format!("{}:{from}:{to}", hex(id))).collect();
                format!(
                    "{} {} {}",
                    site.manifest_version().map_or("-".to_string(), |v| v.to_string()),
                    site.record_version().map_or("-".to_string(), |v| v.to_string()),
                    if keys.is_empty() { "-".to_string() } else { keys.join(",") }
                )
            }
            "evidence" => {
                let centre = a.num()?;
                match self.site()?.evidence(centre) {
                    Some(((a1, s1), (a2, s2))) => format!("{} {} {} {}", hex(&a1), hex(&s1), hex(&a2), hex(&s2)),
                    None => "-".into(),
                }
            }

            // ---- offline: the identity key. No site is needed, and none is touched.
            "off_keygen" => {
                let (sig_alg, seed) = (a.num()?, a.bytes()?);
                let key = KeyFile::generate(sig_alg, &seed).map_err(no)?;
                format!("{} {}", hex(&key.to_bytes()), hex(&key.public))
            }
            "off_public" => hex(&KeyFile::from_bytes(&a.bytes()?).map_err(no)?.public),
            "off_secret" => hex(KeyFile::from_bytes(&a.bytes()?).map_err(no)?.secret()),
            // off_record <key> <rand> <name> <version> <issued_at> <tol_f> <tol_t> <min_centres>
            //            <min_assurance> <max_age_days> <modes> <carriers> <grants_from> <cert_ids> <certs>
            "off_record" => {
                let key = KeyFile::from_bytes(&a.bytes()?).map_err(no)?;
                let rand = a.arr()?;
                let name = a.word()?.to_string();
                let (version, issued_at) = (a.num()?, a.num()?);
                let policy = SitePolicy { tolerance_f: a.num()?, tolerance_t: a.num()?, min_centres: a.num()?, min_assurance: a.num()?, max_age_days: a.num()? };
                let (modes, carriers, grants_from) = (a.num()?, a.num()?, a.num()?);
                let mut cert_ids = Vec::new();
                for c in a.list()? {
                    cert_ids.push(<[u8; 16]>::try_from(from_hex(c).ok_or("not hex")?).map_err(|_| "not 16 bytes")?);
                }
                let mut certs = Vec::new();
                for c in a.list()? {
                    certs.push(from_hex(c).ok_or("not hex")?);
                }
                let fields = RecordFields { name, version, issued_at, policy, modes, carriers, grants_from, cert_ids };
                hex(&offline::sign_record(&key, &fields, &certs, &rand).map_err(no)?)
            }
            // off_cert <key> <rand> <name> <online key file> <not_before> <not_after>
            "off_cert" => {
                let key = KeyFile::from_bytes(&a.bytes()?).map_err(no)?;
                let rand = a.arr()?;
                let name = a.word()?.to_string();
                let online = KeyFile::from_bytes(&a.bytes()?).map_err(no)?;
                let cert = offline::sign_certificate(&key, &name, &online, a.num()?, a.num()?, &rand).map_err(no)?;
                format!("{} {}", hex(&cert), hex(&offline::cert_id(&cert).map_err(no)?))
            }
            "off_cert_id" => hex(&offline::cert_id(&a.bytes()?).map_err(no)?),
            // off_grant <key> <rand> <name> <centre_id> <account_id> <issued_at> <not_after>
            "off_grant" => {
                let key = KeyFile::from_bytes(&a.bytes()?).map_err(no)?;
                let rand = a.arr()?;
                let name = a.word()?.to_string();
                hex(&offline::sign_grant(&key, &name, a.num()?, a.arr()?, a.num()?, a.num()?, &rand).map_err(no)?)
            }
            // off_withdrawal <key> <rand> <name> <pending> <pending_from>
            "off_withdrawal" => {
                let key = KeyFile::from_bytes(&a.bytes()?).map_err(no)?;
                let rand = a.arr()?;
                let name = a.word()?.to_string();
                hex(&offline::sign_withdrawal(&key, &name, a.arr()?, a.num()?, &rand).map_err(no)?)
            }
            "off_for_witness" => {
                let centre = a.num()?;
                hex(&offline::for_witness(centre, &a.bytes()?).map_err(no)?)
            }
            "off_announcement" => hex(&offline::announcement(&a.bytes()?).map_err(no)?),

            // ---- stored values
            "chain" | "old" => {
                let centre = a.num()?;
                let site = self.site()?;
                let v = if cmd == "chain" { inspect::chain(site, centre) } else { inspect::old_ticket_key(site, centre) };
                match v {
                    Some((g, e, key, e_eff)) => format!("{g} {e} {} {e_eff}", hex(&key)),
                    None => "-".into(),
                }
            }
            "pending" => {
                let centre = a.num()?;
                match inspect::pending(self.site()?, centre) {
                    Some((id, sk, requests)) => {
                        let reqs: Vec<String> = requests.iter().map(|(e, m)| format!("{e}:{}", m.map_or("-".to_string(), |m| hex(&m)))).collect();
                        format!("{} {} {}", hex(&id), hex(&sk), if reqs.is_empty() { "-".to_string() } else { reqs.join(",") })
                    }
                    None => "-".into(),
                }
            }
            "scheduled" => {
                let centre = a.num()?;
                match inspect::scheduled(self.site()?, centre) {
                    Some((g, e_eff, m, sk)) => format!("{g} {e_eff} {} {}", hex(&m), hex(&sk)),
                    None => "-".into(),
                }
            }
            "pairing" => {
                let id = a.arr()?;
                let site = self.site()?;
                match (site.pairing(&id), inspect::pair_key(site, &id)) {
                    (Some(p), Some(pk)) => {
                        format!("{} {} {} {} {} {} {} {} {} {}", p.mode, p.generation, hex(&pk), u8::from(p.active), p.policy.profile, p.policy.tolerance, p.policy.min_centres, p.policy.min_assurance, p.policy.max_age_days, p.records)
                    }
                    _ => "-".into(),
                }
            }
            "pairings" => hexes(&self.site()?.pairing_ids()),
            "history" => hexes(&self.site()?.history(&a.arr()?).ok_or("no pairing")?),
            "replay" => {
                let items: Vec<String> = inspect::replay_entries(self.site()?).iter().map(|(c, t, until)| format!("{c}:{}:{until}", hex(t))).collect();
                if items.is_empty() {
                    "-".into()
                } else {
                    items.join(",")
                }
            }
            "responses" => {
                let items: Vec<String> = inspect::stored_responses(self.site()?).iter().map(|(h, until, r)| format!("{}:{until}:{}", hex(h), hex(r))).collect();
                if items.is_empty() {
                    "-".into()
                } else {
                    items.join(",")
                }
            }
            "session" => match inspect::session_keys(&self.sessions, &a.arr()?) {
                Some((d2s, s2d, cb, recv, sent)) => format!("{} {} {} {recv} {sent}", hex(&d2s), hex(&s2d), hex(&cb)),
                None => "-".into(),
            },
            "sessions" => hexes(&inspect::session_ids(&self.sessions)),
            _ => return Err("unknown command".into()),
        })
    }
}

fn main() {
    let mut h = Harness::default();
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match h.run(&line) {
            Ok(s) if s.is_empty() => "ok".to_string(),
            Ok(s) => format!("ok {s}"),
            Err(e) => format!("err {e}"),
        };
        if writeln!(out, "{reply}").and_then(|()| out.flush()).is_err() {
            break;
        }
    }
}
