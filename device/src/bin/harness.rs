//! A line-based harness around `Device`, for the driver that runs it beside the Python model
//! (model_driver/drive.py). For tests only: it prints keys. It needs the feature `inspect`.
//!
//! One command per line on standard input, its arguments separated by spaces. Bytes are hex,
//! and `-` is the empty string. One line comes back for each: `ok` and the results, or `err`
//! and the refusal. The device, the ticket grants and the sessions live in this process.

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::io::{BufRead, Write as _};

use minicrypt_device::core::structs::{Response, Wire};
use minicrypt_device::core::wire::{from_hex, to_hex};
use minicrypt_device::layer5::{Alarm, Reader};
use minicrypt_device::policy::{DevicePolicy, Operators, PolicyTable, SitePolicy};
use minicrypt_device::{inspect, Device, HybridSecrets, Observed, OnlineKey, OpenAttempt, Received, Session, SiteInput, TicketGrant, Which};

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
    fn which(&mut self) -> R<Which> {
        match self.word()? {
            "current" => Ok(Which::Current),
            "next" => Ok(Which::Next),
            "pending" => Ok(Which::Pending),
            _ => Err("not a candidate".into()),
        }
    }
    fn site(&mut self) -> R<SiteInput> {
        let (site_id, identity_hash) = (self.arr()?, self.arr()?);
        let policy = SitePolicy { min_centres: self.num()?, tolerance_f: self.num()?, tolerance_t: self.num()?, min_assurance: self.num()?, max_age_days: self.num()? };
        Ok(SiteInput { site_id, identity_hash, policy, record_version: self.num()? })
    }
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        "-".into()
    } else {
        to_hex(b)
    }
}

fn which(w: Which) -> &'static str {
    match w {
        Which::Current => "current",
        Which::Next => "next",
        Which::Pending => "pending",
    }
}

#[derive(Default)]
struct Harness {
    dev: Device,
    grants: Vec<TicketGrant>,
    attempts: Vec<OpenAttempt>,
    sessions: HashMap<String, Session>,
    /// The device's reader of layer 5, once `l5_new` has given it a manifest.
    l5: Option<Reader>,
}

impl Harness {
    fn grants(&self, list: &str) -> R<Vec<TicketGrant>> {
        if list == "-" {
            return Ok(Vec::new());
        }
        list.split(',').map(|i| i.parse::<usize>().ok().and_then(|i| self.grants.get(i).cloned()).ok_or_else(|| "no such grant".to_string())).collect()
    }

    /// Runs one call of the reader, and gives the device what the reader then holds, as the
    /// engine does: who runs each centre and which are in use, and the policy table.
    fn read5<T>(&mut self, f: impl FnOnce(&mut Reader) -> Result<T, minicrypt_device::Refused>) -> R<T> {
        let reader = self.l5.as_mut().ok_or("no reader")?;
        let result = f(reader);
        let (operators, table) = (reader.operators(), reader.table());
        let _ = self.dev.set_operators(operators).map_err(|e| format!("{e:?}"))?;
        let _ = self.dev.set_policy_table(table).map_err(|e| format!("{e:?}"))?;
        result.map_err(|e| format!("{e:?}"))
    }

    fn session(&mut self, a: &mut Args) -> R<&mut Session> {
        let id = a.word()?.to_string();
        self.sessions.get_mut(&id).ok_or_else(|| "no such session".to_string())
    }

    fn run(&mut self, line: &str) -> R<String> {
        let mut a = Args(line.split_whitespace());
        let refused = |e: minicrypt_device::Refused| format!("{e:?}");
        Ok(match a.word()? {
            "new" => {
                *self = Harness::default();
                String::new()
            }
            "state" => hex(&self.dev.to_bytes()),
            // A restart: the device is read back from its stored bytes, and everything that
            // lives in memory is gone.
            "restart" => {
                let dev = Device::from_bytes(&self.dev.to_bytes()).map_err(refused)?;
                let grants = std::mem::take(&mut self.grants);
                // The reader is stored too, and read back.
                let l5 = match &self.l5 {
                    Some(reader) => {
                        let stored = reader.to_bytes();
                        let back = Reader::from_bytes(&stored).map_err(refused)?;
                        if back.to_bytes() != stored {
                            return Err("the reader does not read back as it was stored".into());
                        }
                        Some(back)
                    }
                    None => None,
                };
                *self = Harness { dev, grants, l5, ..Harness::default() };
                String::new()
            }
            "set_policy" => {
                let p = DevicePolicy { profile_floor: a.num()?, min_centres: a.num()?, tolerance_f: a.num()?, tolerance_t: a.num()?, min_assurance: a.num()?, max_age_days: a.num()? };
                let _ = self.dev.set_policy(p).map_err(refused)?;
                String::new()
            }
            "set_table" => {
                // `set_table version trusted break breaches...`: `break` is 1 while the table
                // declares a break (11.1).
                let mut t = PolicyTable { version: a.num()?, trusted_kex: a.num()?, declared_break: a.num::<u8>()? == 1, breaches: Vec::new() };
                while let Ok(c) = a.num::<u16>() {
                    t.breaches.push((c, a.num()?, a.num()?));
                }
                let _ = self.dev.set_policy_table(t).map_err(refused)?;
                String::new()
            }
            // Who runs each centre: `centre:operator` for each centre the manifest names, and
            // `centre:operator:status` for one whose status is not 1.
            "set_operators" => {
                let mut entries = Vec::new();
                for w in a.0.by_ref() {
                    let (c, rest) = w.split_once(':').ok_or("centre:operator")?;
                    let (o, status) = rest.split_once(':').unwrap_or((rest, "1"));
                    entries.push((c.parse().map_err(|_| "centre")?, o.parse().map_err(|_| "operator")?, status.parse().map_err(|_| "status")?));
                }
                let _ = self.dev.set_operators(Operators::with_status(&entries)).map_err(refused)?;
                String::new()
            }
            "assurance" => {
                let (level, below) = self.dev.assurance(&a.arr()?, a.num()?).map_err(refused)?;
                format!("{level} {}", u8::from(below))
            }

            // ---- layer 1
            "activate_begin" => {
                let (centre, enrol, seed) = (a.num()?, a.arr()?, a.arr()?);
                let observed = Observed { channel: a.num()?, subtype: a.num()?, kex: a.num()? };
                let (nonce, r) = (a.arr()?, a.arr()?);
                // For a transfer: what the payload said its source supported, `level:kex_alts`.
                let source = match a.0.next() {
                    Some(w) => {
                        let (l, k) = w.split_once(':').ok_or("level:kex_alts")?;
                        Some((l.parse().map_err(|_| "level")?, k.parse().map_err(|_| "kex_alts")?))
                    }
                    None => None,
                };
                let w = self.dev.activate_begin_from(centre, enrol, seed, observed, source, nonce, r).map_err(refused)?;
                hex(&w.out)
            }
            "activation_request" => self.dev.activation_request(a.num()?).map(hex).unwrap_or("none".into()),
            "activate_finish" => {
                let w = self.dev.activate_finish(a.num()?, &a.bytes()?).map_err(refused)?;
                format!("{} {}", hex(&w.out.account_id), w.out.claim.level)
            }
            "set_verified" => {
                let _ = self.dev.set_verified(a.num()?, &a.arr()?, a.num::<u8>()? == 1).map_err(refused)?;
                String::new()
            }
            "ping" => hex(&self.dev.ping_begin(a.num()?).map_err(refused)?.out),
            "ticket" => hex(&self.dev.ticket_begin(a.num()?, a.arr()?, a.arr()?).map_err(refused)?.out),
            "add" => {
                let (centre, enrol, seed) = (a.num()?, a.arr()?, a.arr()?);
                let observed = Observed { channel: a.num()?, subtype: a.num()?, kex: a.num()? };
                hex(&self.dev.add_component_begin(centre, enrol, seed, observed, a.arr()?).map_err(refused)?.out)
            }
            "rotate" => hex(&self.dev.rotate_begin(a.num()?, a.arr()?).map_err(refused)?.out),
            "retire" => hex(&self.dev.retire_begin(a.num()?).map_err(refused)?.out),
            // 6.7: the last argument of each is the time, in seconds.
            "transfer" => hex(&self.dev.transfer_begin(a.num()?, a.arr()?, a.arr()?, a.num::<u8>()? == 1, a.num()?).map_err(refused)?.out),
            // The transfer payload as text (12.4): the centres that have accepted it.
            "transfer_payload" => self.dev.transfer_payload(a.arr()?, a.num()?).map_err(refused)?.to_text().map_err(|e| format!("{e:?}"))?,
            "transfer_expire" => self.dev.transfer_expire(a.num()?).map_err(refused)?.out.to_string(),
            // 6.6: the revoke requests still to be sent, each as `centre:hex`.
            "revoke_requests" => self.dev.revoke_requests().iter().map(|(c, r)| format!("{c}:{}", hex(r))).collect::<Vec<_>>().join(" "),
            "revoke_sent" => {
                let _ = self.dev.revoke_sent(&a.bytes()?).map_err(refused)?;
                String::new()
            }
            "revocation" => self.dev.revocation_secret(a.num()?).map_err(refused)?.map(|r| hex(&r)).unwrap_or("none".into()),
            "in_doubt" => u8::from(self.dev.revocation_in_doubt(a.num()?).map_err(refused)?).to_string(),
            "account_in_doubt" => u8::from(self.dev.account_in_doubt(a.num()?).map_err(refused)?).to_string(),
            "supported" => {
                let (level, kex_alts) = self.dev.supported(a.num()?).map_err(refused)?;
                format!("{level} {kex_alts}")
            }
            "not_served" => {
                let types = self.dev.not_served(a.num()?).map_err(refused)?;
                if types.is_empty() { "-".into() } else { types.iter().map(u8::to_string).collect::<Vec<_>>().join(",") }
            }
            "outstanding" => self.dev.outstanding(a.num()?).map(hex).unwrap_or("none".into()),
            "exchange_finish" => {
                let done = self.dev.exchange_finish(a.num()?, &a.bytes()?).map_err(refused)?.out;
                let extra = match (done.ticket, &done.response) {
                    (Some(g), _) => {
                        self.grants.push(g);
                        format!("grant {}", self.grants.len() - 1)
                    }
                    (None, Some(Response::AddComponent { .. })) => "added".into(),
                    _ => "-".into(),
                };
                format!("{} {} {} {} {} {}", done.status, done.req_type, done.claim.level, u8::from(done.as_listed), u8::from(done.closed), extra)
            }
            "centres" => self.dev.centre_ids().iter().map(u16::to_string).collect::<Vec<_>>().join(","),
            "retiring" => u8::from(self.dev.retiring(a.num()?)).to_string(),
            "account" => {
                let centre: u16 = a.num()?;
                let (account_id, n) = self.dev.account(centre).map_err(refused)?;
                let ck = inspect::chain_key(&self.dev, centre).ok_or("no chain key")?;
                let comps = self.dev.components(centre).map_err(refused)?.len();
                let claim = self.dev.claim(centre).map_err(refused)?;
                format!("{} {} {} {} {} {}", hex(&account_id), n, hex(&ck), comps, claim.level, claim.kex_alts)
            }

            // ---- layer 2
            "fc_begin" | "refresh_begin" => {
                let refresh = line.starts_with("refresh_begin");
                let site = a.site()?;
                let profile: u8 = a.num()?;
                let (bind, nonce) = (a.arr()?, a.arr()?);
                let grants = self.grants(a.word()?)?;
                let hybrid = match a.0.next() {
                    Some(x) => Some(HybridSecrets { x_secret: from_hex(x).and_then(|b| b.try_into().ok()).ok_or("x_secret")?, kem_seed: a.arr()? }),
                    None => None,
                };
                if refresh {
                    hex(&self.dev.refresh_begin(&site, profile, bind, nonce, &grants).map_err(refused)?.out)
                } else {
                    hex(&self.dev.first_contact_begin(&site, profile, hybrid, bind, nonce, &grants).map_err(refused)?.out)
                }
            }
            "fc_abandon" => {
                let _ = self.dev.first_contact_abandon(&a.arr()?).map_err(refused)?;
                String::new()
            }
            "contact_request" => self.dev.contact_request(&a.arr()?).map(hex).unwrap_or("none".into()),
            "fc_finish" => {
                let (site_id, resp) = (a.arr()?, a.bytes()?);
                let key = OnlineKey { cert_id: a.arr()?, sig_alg: a.num()?, public_key: a.bytes()? };
                hex(&self.dev.first_contact_finish(&site_id, &resp, &[key]).map_err(refused)?.out)
            }
            "pairing" => {
                let site_id = a.arr()?;
                let v = self.dev.pairing_view(&site_id).ok_or("no pairing")?;
                let pk = inspect::pair_key(&self.dev, &site_id).ok_or("no pairing")?;
                let pending = inspect::pending_key(&self.dev, &site_id).map(|k| hex(&k)).unwrap_or("none".into());
                let p = v.policy;
                let history: Vec<String> = inspect::history(&self.dev, &site_id).iter().map(|r| hex(r)).collect();
                format!(
                    "{} {} {} {} {} {} {},{},{},{},{} {}",
                    hex(&v.pairing_id),
                    v.generation,
                    hex(&pk),
                    pending,
                    u8::from(v.active),
                    v.mode,
                    p.profile,
                    p.min_centres,
                    p.tolerance,
                    p.min_assurance,
                    p.max_age_days,
                    history.join(",")
                )
            }
            "pending_record" => inspect::pending_record(&self.dev, &a.arr()?).map(|r| hex(&r)).unwrap_or("none".into()),

            // ---- layer 3
            "candidates" => {
                let c = self.dev.candidates(&a.arr()?).map_err(refused)?;
                c.iter().map(|c| format!("{}:{}", which(c.which), hex(&c.sid))).collect::<Vec<_>>().join(" ")
            }
            "session_open" => {
                let (msg, attempt) = self.dev.session_open(&a.arr()?, a.which()?, a.arr()?).map_err(refused)?;
                self.attempts.push(attempt);
                format!("{} {}", self.attempts.len() - 1, hex(&msg))
            }
            "session_accept" => {
                let i: usize = a.num()?;
                let attempt = self.attempts.get(i).ok_or("no such attempt")?;
                let s = self.dev.session_accept(attempt, &a.bytes()?).map_err(refused)?.out;
                let id = hex(&s.sess_id());
                let (d2s, s2d) = inspect::session::keys(&s);
                self.sessions.insert(id.clone(), s);
                format!("{id} {} {}", hex(&d2s), hex(&s2d))
            }
            "data" => {
                let s = self.session(&mut a)?;
                hex(&s.data_record(&a.bytes()?).map_err(refused)?)
            }
            "advance" => {
                let id = a.word()?.to_string();
                let s = self.sessions.get_mut(&id).ok_or("no such session")?;
                hex(&self.dev.advance_record(s).map_err(refused)?)
            }
            "refresh" => {
                let id = a.word()?.to_string();
                let s = self.sessions.get_mut(&id).ok_or("no such session")?;
                hex(&self.dev.refresh_record(s).map_err(refused)?)
            }
            "record_open" => {
                let id = a.word()?.to_string();
                let rec = a.bytes()?;
                let s = self.sessions.get_mut(&id).ok_or("no such session")?;
                match self.dev.record_open(s, &rec).map_err(refused)?.out {
                    Received::Data(d) => format!("data {}", hex(&d)),
                    Received::State { generation, adopted } => format!("state {generation} {}", adopted.map(which).unwrap_or("none")),
                    Received::Close => "close".into(),
                }
            }

            // ---- layer 5: the device's reader
            "l5_new" => {
                self.l5 = Some(Reader::new(&a.bytes()?).map_err(refused)?);
                self.read5(|_| Ok(()))?;
                String::new()
            }
            "l5_manifest" => {
                let message = a.bytes()?;
                self.read5(|r| r.accept_manifest(&message))?.to_string()
            }
            "l5_policy" => {
                let message = a.bytes()?;
                self.read5(|r| r.accept_policy(&message))?.to_string()
            }
            "l5_snapshot" => {
                let (message, now, need) = (a.bytes()?, a.num()?, a.num::<u8>()? == 1);
                let s = self.read5(|r| r.accept_snapshot(&message, now, need))?;
                format!("{} {} {} {}", s.centre_id, s.seq, s.time, u8::from(s.witnessed))
            }
            // What a proof shows of a site's entry: `absent`, or the 174 bytes of the entry.
            "l5_entry" => {
                let (centre, site, proof, now) = (a.num()?, a.arr()?, a.bytes()?, a.num()?);
                let proof = minicrypt_device::core::layer5::Proof::decode(&proof).map_err(|e| format!("{:?}", minicrypt_device::Refused::from(e)))?;
                match self.read5(|r| r.entry(centre, &site, &proof, now))? {
                    Some(entry) => hex(&entry.to_bytes_unchecked()),
                    None => "absent".into(),
                }
            }
            // `l5_pin site profile now own centre:answer...`
            "l5_pin" => {
                let (site, profile, now, own) = (a.arr()?, a.num()?, a.num()?, a.bytes()?);
                let mut answers: Vec<(u16, Vec<u8>)> = Vec::new();
                for w in a.0.by_ref() {
                    let (centre, answer) = w.split_once(':').ok_or("centre:answer")?;
                    answers.push((centre.parse().map_err(|_| "centre")?, from_hex(answer).ok_or("not hex")?));
                }
                let given: Vec<(u16, &[u8])> = answers.iter().map(|(c, b)| (*c, b.as_slice())).collect();
                let own = if own.is_empty() { None } else { Some(own.as_slice()) };
                let report = self.read5(|r| r.pin(&site, profile, &given, own, now))?;
                format!("{} {} {} {}", report.profile, report.centres, u8::from(report.site_asked), u8::from(report.witnessed))
            }
            "l5_update" => {
                let signed = a.bytes()?;
                self.read5(|r| r.update(&signed))?.to_string()
            }
            "l5_online_key" => {
                let (site, cert, now) = (a.arr()?, a.bytes()?, a.num()?);
                let key = self.read5(|r| r.online_key(&site, &cert, now))?;
                format!("{} {} {}", hex(&key.cert_id), key.sig_alg, hex(&key.public_key))
            }
            "l5_certificate" => {
                let (site, cert) = (a.arr()?, a.bytes()?);
                hex(&self.read5(|r| r.certificate(&site, &cert))?)
            }
            "l5_online_keys" => {
                let (site, now) = (a.arr()?, a.num()?);
                let keys = self.l5.as_ref().ok_or("no reader")?.online_keys(&site, now);
                keys.iter().map(|k| format!("{}:{}:{}", hex(&k.cert_id), k.sig_alg, hex(&k.public_key))).collect::<Vec<_>>().join(" ")
            }
            "l5_allows" => {
                let (site, profile) = (a.arr()?, a.num()?);
                self.read5(|r| r.pin_allows(&site, profile))?;
                String::new()
            }
            // What the reader gives the state machine of a pinned site, in the order `fc_begin`
            // takes it: the identity hash, the site's policy, the version of its record.
            "l5_site" => {
                let site = a.arr()?;
                let i = self.read5(|r| r.site_input(&site))?;
                let p = i.policy;
                format!("{} {} {} {} {} {} {}", hex(&i.identity_hash), p.min_centres, p.tolerance_f, p.tolerance_t, p.min_assurance, p.max_age_days, i.record_version)
            }
            // What the reader holds: `manifest version hash`, `policy version`, then for each
            // centre it has seen `centre:held seq or -:witnessed:newest seq:newest time`, the
            // centres it has stopped using, and each pinned site.
            "l5_view" => {
                let r = self.l5.as_ref().ok_or("no reader")?;
                let mut out = format!("manifest {} {} policy {}", r.manifest().version, hex(&r.manifest_hash()), r.policy_table().map(|t| t.version).unwrap_or(0));
                for c in &r.manifest().centres {
                    let held = r.snapshot(c.centre_id);
                    let newest = r.newest(c.centre_id);
                    out += &format!(
                        " centre {}:{}:{}:{}:{}",
                        c.centre_id,
                        held.map(|s| s.seq.to_string()).unwrap_or("-".into()),
                        held.map(|s| u8::from(s.witnessed)).unwrap_or(0),
                        newest.map(|n| n.0.to_string()).unwrap_or("-".into()),
                        newest.map(|n| n.1.to_string()).unwrap_or("-".into())
                    );
                }
                out += &format!(" stopped {}", r.stopped().iter().map(u16::to_string).collect::<Vec<_>>().join(","));
                for site in r.pinned() {
                    let (Some(report), Some(record)) = (r.pin_report(&site), r.record(&site)) else { continue };
                    out += &format!(" pin {}:{}:{}:{}:{}", hex(&site), hex(&record.identity_hash()), report.profile, record.version, hex(&record.hash()));
                }
                out
            }
            // The two snapshots that show a centre keeps two histories, each with its signature.
            "l5_proof" => {
                let (first, second) = self.l5.as_ref().ok_or("no reader")?.two_histories(a.num()?).ok_or("none")?;
                format!("{} {}", hex(&first), hex(&second))
            }
            // What the owner must be told, and has not been.
            "l5_alarms" => {
                let alarms = self.l5.as_mut().ok_or("no reader")?.take_alarms();
                let one = |a: &Alarm| match a {
                    Alarm::TwoHistories { centre_id } => format!("histories:{centre_id}"),
                    Alarm::TwoManifests { version } => format!("manifests:{version}"),
                    Alarm::TwoTables { version } => format!("tables:{version}"),
                    Alarm::TwoRecords { site_id, .. } => format!("records:{}", hex(site_id)),
                    Alarm::AnotherKey { site_id } => format!("key:{}", hex(site_id)),
                };
                alarms.iter().map(one).collect::<Vec<_>>().join(" ")
            }
            // What the device holds of layer 5 after the reader spoke: the operators with the
            // centres not in use, and the policy table.
            "l5_applied" => {
                let (o, t) = (self.dev.operators(), self.dev.policy_table());
                let pairs: Vec<String> = o.pairs().iter().map(|(c, op)| format!("{c}:{op}:{}", u8::from(o.active(*c)))).collect();
                let breaches: Vec<String> = t.breaches.iter().map(|(c, s, e)| format!("{c}:{s}:{e}")).collect();
                format!("{} | {} {} {} {}", pairs.join(","), t.version, t.trusted(), u8::from(t.declared_break), breaches.join(","))
            }
            other => return Err(format!("unknown command {other}")),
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
            Ok(s) => format!("ok {s}"),
            Err(e) => format!("err {e}"),
        };
        if writeln!(out, "{}", reply.trim_end()).and_then(|_| out.flush()).is_err() {
            break;
        }
    }
}
