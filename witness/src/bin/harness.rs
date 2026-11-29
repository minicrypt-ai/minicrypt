//! A line-based harness around `Witness`, for the driver that runs it beside the Python model
//! (model_driver/drive.py). For tests only: it signs with the stand-in scheme, and its keys
//! come in on the command line.
//!
//! One command a line on standard input, its arguments separated by spaces. Bytes are hex, and
//! `-` is the empty string. One line comes back for each: `ok` and the results, or `err` and
//! the refusal. Any number of witnesses live in this process, each under a name.
//!
//! ```text
//! new NAME SK MANIFEST [BEFORE]     a witness with a pinned manifest
//! post NAME NOW BODY                any message to the one URL: the response body
//! manifest NAME NOW MESSAGE         a ManifestMessage: the centres it sealed
//! get NAME PATH                     a GET below /.well-known/minicrypt
//! view NAME CENTRE                  what the witness holds for a centre
//! allow NAME CENTRE                 the operator's word that it may catch up for a centre
//! restart NAME                      the witness is read back from its stored bytes
//! ```

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::io::{BufRead, Write as _};

use minicrypt_witness::core::wire::{from_hex, to_hex};
use minicrypt_witness::scheme::Standin;
use minicrypt_witness::{Point, Scheme, Witness};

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
}

fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        "-".into()
    } else {
        to_hex(b)
    }
}

fn point(p: Option<Point>) -> String {
    p.map_or("-".into(), |p| format!("{}:{}", p.seq, to_hex(&p.hash)))
}

struct One {
    w: Witness<Standin>,
    sk: Vec<u8>,
}

#[derive(Default)]
struct Harness {
    all: HashMap<String, One>,
}

impl Harness {
    fn one(&mut self, a: &mut Args) -> R<&mut One> {
        let name = a.word()?.to_string();
        self.all.get_mut(&name).ok_or_else(|| format!("no witness {name}"))
    }

    fn run(&mut self, line: &str) -> R<String> {
        let mut a = Args(line.split_whitespace());
        Ok(match a.word()? {
            "new" => {
                let name = a.word()?.to_string();
                let sk = a.bytes()?;
                let key = Standin::public(&sk).ok_or("not a key")?;
                let manifest = a.bytes()?;
                let before = a.0.next().map(|w| from_hex(w).ok_or("not hex")).transpose()?;
                let w = Witness::new(key, &manifest, before.as_deref()).map_err(|e| format!("{e:?}"))?;
                self.all.insert(name, One { w, sk });
                hex(&key)
            }
            // The answer, as the server would send it.
            "post" => {
                let one = self.one(&mut a)?;
                let (now, body) = (a.num()?, a.bytes()?);
                let handled = one.w.handle(&body, now, &one.sk, None);
                // What was stored is what the witness holds: it reads back as the same bytes.
                if let Some(state) = &handled.state {
                    let back = Witness::<Standin>::from_bytes(state).map_err(|e| format!("the stored state is refused: {e:?}"))?;
                    if back.to_bytes() != one.w.to_bytes() {
                        return Err("the stored state is not the state held".into());
                    }
                }
                match handled.refused {
                    Some(why) => return Err(format!("{why:?} {}", u8::from(handled.state.is_some()))),
                    None => hex(&handled.body),
                }
            }
            "manifest" => {
                let one = self.one(&mut a)?;
                let (_now, message): (u64, Vec<u8>) = (a.num()?, a.bytes()?);
                let sealed = one.w.take_manifest(&message, &one.sk, None).map_err(|e| format!("{:?}", e.why))?.out;
                if sealed.is_empty() { "-".into() } else { sealed.iter().map(u16::to_string).collect::<Vec<_>>().join(",") }
            }
            "get" => {
                let one = self.one(&mut a)?;
                hex(&one.w.get(a.word()?).ok_or("404")?)
            }
            "view" => {
                let one = self.one(&mut a)?;
                let centre: u16 = a.num()?;
                let v = one.w.centre(centre).ok_or("no such centre")?;
                let notices: Vec<String> = v.notices.iter().map(|(site, pending, from, since)| format!("{}:{}:{from}:{since}", to_hex(site), to_hex(pending))).collect();
                let settled: Vec<String> = v.settled.iter().map(|(site, pending, from)| format!("{}:{}:{from}", to_hex(site), to_hex(pending))).collect();
                format!(
                    "{} {} {} {} {} {} {} {} {} {} {} {}",
                    u8::from(v.started),
                    u8::from(v.stopped),
                    u8::from(v.signed_here),
                    point(v.signed),
                    point(v.head),
                    point(v.checked),
                    u8::from(v.centre_signature),
                    u8::from(v.own_signature),
                    if notices.is_empty() { "-".into() } else { notices.join(",") },
                    v.objections,
                    if settled.is_empty() { "-".into() } else { settled.join(",") },
                    u8::from(v.catch_up)
                )
            }
            "info" => {
                let one = self.one(&mut a)?;
                let (version, hash) = one.w.manifest();
                format!("{version} {} {}", to_hex(&hash), one.w.witness_id().map_or("-".into(), |i| i.to_string()))
            }
            "allow" => {
                let one = self.one(&mut a)?;
                let _ = one.w.allow_catch_up(a.num()?).map_err(|e| format!("{e:?}"))?;
                String::new()
            }
            "restart" => {
                let one = self.one(&mut a)?;
                one.w = Witness::from_bytes(&one.w.to_bytes()).map_err(|e| format!("{e:?}"))?;
                String::new()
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
