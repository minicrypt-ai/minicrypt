//! `minicrypt-site-key`: the offline tool for a site's identity key (10.7, 10.8).
//!
//! It runs on the machine that holds the identity key, which is not the server. It makes
//! keys, and signs the four things an identity key signs: the site's record, the certificate
//! of an online key, an operator's grant, and a withdrawal. Keys come from files and go to
//! files. Nothing here prints a key, and nothing here touches a network.

#[path = "shared/mod.rs"]
mod shared;

use minicrypt_sitekit::assurance::SitePolicy;
use minicrypt_sitekit::offline::{self, KeyFile, RecordFields};
use shared::{hex, now, random, read, unhex, write, Args};

const USAGE: &str = "minicrypt-site-key: the offline tool for a site's identity key

  generate      --alg 1|2|3 --out KEY
                  1 is an identity key. 2 and 3 are online keys (3 signs faster, with
                  larger signatures). The file is created, never written over.
  public        --key KEY --out PUBLIC
                  The public half alone: what the server is started with (an identity
                  key), or what this machine certifies (an online key).
  certificate   --identity KEY --name NAME --online KEY-OR-PUBLIC --out CERT
                  [--not-before TIME] [--not-after TIME | --days N]
                  Certifies an online key, for at most 90 days. Prints its cert_id.
  cert-id       --cert CERT
  record        --identity KEY --name NAME --version N --out RECORD [--cert CERT]...
                  [--issued-at TIME] [--tolerance-f N] [--tolerance-t N] [--min-centres N]
                  [--min-assurance N] [--max-age-days N] [--modes N] [--carriers N]
                  [--grants-from TIME]
                  Signs the site's record. Every certificate given is listed and carried.
  grant         --identity KEY --name NAME --centre N --account HEX32 --not-after TIME
                  --out GRANT [--issued-at TIME]
  withdrawal    --identity KEY --name NAME --pending HEX64 --pending-from TIME
                  --out WITHDRAWAL [--witness-centre N --witness-out FILE]
  announcement  --record RECORD --out REGISTRATION
                  The registration that announces a new identity key (purpose 2).

A TIME is in seconds since 1970, and is the clock's when left out.";

fn identity(a: &Args) -> Result<KeyFile, String> {
    let key = KeyFile::from_bytes(&read(a.get("identity")?)?).map_err(|e| format!("--identity: {e:?}"))?;
    if !key.has_secret() {
        return Err("--identity: this file holds the public half only".into());
    }
    Ok(key)
}

fn refused(e: minicrypt_sitekit::Refused) -> String {
    format!("refused: {e:?}")
}

fn run(words: &[String]) -> Result<(), String> {
    let Some((command, rest)) = words.split_first() else {
        return Err(USAGE.into());
    };
    let a = Args::parse(rest, &[])?;
    match command.as_str() {
        "generate" => {
            let alg: u8 = a.num("alg")?;
            let key = match KeyFile::seed_len(alg) {
                Some(96) => KeyFile::generate(alg, &random::<96>()?),
                Some(48) => KeyFile::generate(alg, &random::<48>()?),
                _ => return Err("--alg is 1, 2 or 3".into()),
            }
            .map_err(refused)?;
            write(a.get("out")?, &key.to_bytes(), true)
        }
        "public" => {
            let key = KeyFile::from_bytes(&read(a.get("key")?)?).map_err(|e| format!("--key: {e:?}"))?;
            write(a.get("out")?, &key.public_only().to_bytes(), false)
        }
        "certificate" => {
            let online = KeyFile::from_bytes(&read(a.get("online")?)?).map_err(|e| format!("--online: {e:?}"))?;
            let not_before: u64 = a.num_or("not-before", now())?;
            let not_after: u64 = match a.opt("days")? {
                Some(_) if a.has("not-after") => return Err("give --not-after or --days, not both".into()),
                Some(_) => not_before.saturating_add(a.num::<u64>("days")?.saturating_mul(86_400)),
                None => a.num("not-after")?,
            };
            let cert = offline::sign_certificate(&identity(&a)?, a.get("name")?, &online, not_before, not_after, &random()?).map_err(refused)?;
            write(a.get("out")?, &cert, false)?;
            println!("{}", hex(&offline::cert_id(&cert).map_err(refused)?));
            Ok(())
        }
        "cert-id" => {
            println!("{}", hex(&offline::cert_id(&read(a.get("cert")?)?).map_err(refused)?));
            Ok(())
        }
        "record" => {
            let mut certs = Vec::new();
            let mut cert_ids = Vec::new();
            for path in a.all("cert") {
                let cert = read(path)?;
                cert_ids.push(offline::cert_id(&cert).map_err(|e| format!("{path}: {e:?}"))?);
                certs.push(cert);
            }
            let fields = RecordFields {
                name: a.get("name")?.to_string(),
                version: a.num("version")?,
                issued_at: a.num_or("issued-at", now())?,
                policy: SitePolicy {
                    tolerance_f: a.num_or("tolerance-f", 0)?,
                    tolerance_t: a.num_or("tolerance-t", 0)?,
                    min_centres: a.num_or("min-centres", 1)?,
                    min_assurance: a.num_or("min-assurance", 0)?,
                    max_age_days: a.num_or("max-age-days", 0)?,
                },
                modes: a.num_or("modes", 3)?,
                carriers: a.num_or("carriers", 1)?,
                grants_from: a.num_or("grants-from", 0)?,
                cert_ids,
            };
            let record = offline::sign_record(&identity(&a)?, &fields, &certs, &random()?).map_err(refused)?;
            write(a.get("out")?, &record, false)
        }
        "grant" => {
            let grant = offline::sign_grant(&identity(&a)?, a.get("name")?, a.num("centre")?, unhex("account", a.get("account")?)?, a.num_or("issued-at", now())?, a.num("not-after")?, &random()?).map_err(refused)?;
            write(a.get("out")?, &grant, false)
        }
        "withdrawal" => {
            let w = offline::sign_withdrawal(&identity(&a)?, a.get("name")?, unhex("pending", a.get("pending")?)?, a.num("pending-from")?, &random()?).map_err(refused)?;
            write(a.get("out")?, &w, false)?;
            if a.has("witness-centre") || a.has("witness-out") {
                let wrapped = offline::for_witness(a.num("witness-centre")?, &w).map_err(refused)?;
                write(a.get("witness-out")?, &wrapped, false)?;
            }
            Ok(())
        }
        "announcement" => {
            let reg = offline::announcement(&read(a.get("record")?)?).map_err(refused)?;
            write(a.get("out")?, &reg, false)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&words) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
