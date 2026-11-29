//! `demo-governance`: the demonstration's stand-in for governance.
//!
//! Governance signs the manifest and the policy table (10.2, 10.10). No program of this tree
//! is governance: the draft says what it signs and not how it keeps its keys or meets. This
//! tool makes three governance keys on the machine that runs the demonstration, and signs a
//! first manifest and a first policy table with them. It is for `demo/run.sh` and for nothing
//! else. Keys it makes protect nothing: they sit in files beside the parties they govern.
//!
//! It also makes a centre's snapshot key, which is the centre operator's to make: the centre
//! is given the seed in a file and has no command that writes one.
//!
//! Every structure and every signature is `minicrypt-core`'s. Nothing here writes a layout.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use minicrypt_core::layer5::{self, GovSignature, GovSignatures, Manifest, ManifestCentre, ManifestMessage, ManifestWitness, PolicyMessage, PolicyTable};
use minicrypt_core::pq;
use minicrypt_core::structs::Wire;
use minicrypt_core::wire::{from_hex, to_hex, Bytes};
use zeroize::Zeroizing;

const USAGE: &str = "demo-governance: the demonstration's stand-in for governance (10.10)

  keys          --dir DIR [--count 3]
                  Makes governance keys: DIR/gov-N.key, each the hex of a signing key, and
                  DIR/gov-N.pub. A file that exists is never written over.
  snapshot-key  --seed-out FILE
                  Makes the seed of a centre's snapshot key, 96 bytes as hex, and prints
                  the public half. This is the centre operator's step, not governance's.
  manifest      --dir DIR --threshold N --quorum N --out FILE [--bare-out FILE]
                  [--witness ID:OPERATOR:KEY]... [--centre ID:OPERATOR:KEY]...
                  Signs manifest 1 with the first N keys of DIR. KEY is a public key in
                  hex. Every centre is active. Writes a ManifestMessage, and with
                  --bare-out the Manifest alone, as a reader pins it (10.3).
  policy        --dir DIR --manifest FILE --kex-trusted BITS --out FILE [--version 1]
                  Signs a policy table under that manifest: no breach, no break. BITS is
                  the trusted key exchanges as a number (5.9). Writes a PolicyMessage.";

type R<T> = Result<T, String>;

struct Args(Vec<String>);

impl Args {
    fn all(&mut self, name: &str) -> R<Vec<String>> {
        let mut found = Vec::new();
        while let Some(at) = self.0.iter().position(|a| a == name) {
            if at + 1 >= self.0.len() {
                return Err(format!("{name} needs a value"));
            }
            self.0.remove(at);
            found.push(self.0.remove(at));
        }
        Ok(found)
    }
    fn opt(&mut self, name: &str) -> R<Option<String>> {
        let mut found = self.all(name)?;
        match found.len() {
            0 | 1 => Ok(found.pop()),
            _ => Err(format!("{name} is given twice")),
        }
    }
    fn need(&mut self, name: &str) -> R<String> {
        self.opt(name)?.ok_or_else(|| format!("{name} is needed"))
    }
    fn done(&self) -> R<()> {
        match self.0.first() {
            Some(a) => Err(format!("{a} is not understood")),
            None => Ok(()),
        }
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn random<const N: usize>() -> R<Zeroizing<[u8; N]>> {
    let mut r = Zeroizing::new([0u8; N]);
    getrandom::getrandom(r.as_mut()).map_err(|_| "the system gave no randomness".to_string())?;
    Ok(r)
}

/// Writes a new file. `secret` gives it mode 0600. A file that exists is not written over.
fn create(path: &Path, bytes: &[u8], secret: bool) -> R<()> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true).mode(if secret { 0o600 } else { 0o644 });
    let mut f = o.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_hex(path: &Path, len: usize) -> R<Zeroizing<Vec<u8>>> {
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?);
    let bytes = Zeroizing::new(from_hex(text.trim()).ok_or_else(|| format!("{}: not hex", path.display()))?);
    if bytes.len() != len {
        return Err(format!("{}: expected {len} bytes", path.display()));
    }
    Ok(bytes)
}

fn key64(hex: &str) -> R<Bytes<64>> {
    let bytes = from_hex(&hex.to_ascii_lowercase()).ok_or("a key is 64 bytes in hex")?;
    Ok(Bytes(bytes.try_into().map_err(|_| "a key is 64 bytes in hex")?))
}

/// A `sig_alg` 1 key pair from 96 fresh random bytes.
fn keypair() -> R<(Zeroizing<[u8; 96]>, Zeroizing<Vec<u8>>, Vec<u8>)> {
    let seed = random::<96>()?;
    let (sk, pk) = pq::sig_keygen(1, seed.as_ref()).map_err(|e| e.to_string())?;
    Ok((seed, sk, pk))
}

fn keys(mut a: Args) -> R<()> {
    let dir = a.need("--dir")?;
    let count: u8 = a.opt("--count")?.map_or(Ok(3), |c| c.parse().map_err(|_| "--count is a number"))?;
    a.done()?;
    for i in 0..count {
        let (_, sk, pk) = keypair()?;
        create(&Path::new(&dir).join(format!("gov-{i}.key")), Zeroizing::new(to_hex(&sk)).as_bytes(), true)?;
        create(&Path::new(&dir).join(format!("gov-{i}.pub")), to_hex(&pk).as_bytes(), false)?;
    }
    println!("{count} governance keys, sig_alg 1");
    Ok(())
}

fn snapshot_key(mut a: Args) -> R<()> {
    let out = a.need("--seed-out")?;
    a.done()?;
    let (seed, _, pk) = keypair()?;
    create(Path::new(&out), Zeroizing::new(to_hex(seed.as_ref())).as_bytes(), true)?;
    println!("{}", to_hex(&pk));
    Ok(())
}

/// The governance keys of `dir`, in order: each signing key with its public half.
fn governance(dir: &str) -> R<Vec<(Zeroizing<Vec<u8>>, Bytes<64>)>> {
    let mut found = Vec::new();
    loop {
        let key = Path::new(dir).join(format!("gov-{}.key", found.len()));
        if !key.exists() {
            break;
        }
        let sk = read_hex(&key, 128)?;
        let public = key64(std::fs::read_to_string(key.with_extension("pub")).map_err(|e| e.to_string())?.trim())?;
        found.push((sk, public));
    }
    if found.is_empty() {
        return Err(format!("{dir}: no governance key. Run `keys` first."));
    }
    Ok(found)
}

/// The signatures of the first `threshold` keys on `message`, hedged (5.5).
fn sign(keys: &[(Zeroizing<Vec<u8>>, Bytes<64>)], threshold: u8, message: &[u8]) -> R<GovSignatures> {
    let mut signatures = Vec::new();
    for (i, (sk, public)) in keys.iter().enumerate().take(threshold as usize) {
        let signature = layer5::sign(sk, message, Some(random::<32>()?.as_ref())).map_err(|e| e.to_string())?;
        layer5::verify(&public.0, message, &signature.0).map_err(|e| e.to_string())?;
        signatures.push(GovSignature { key_index: i as u8, signature });
    }
    Ok(GovSignatures(signatures))
}

/// `ID:OPERATOR:KEY`.
fn party(text: &str) -> R<(u16, u16, Bytes<64>)> {
    let bad = || format!("{text}: expected ID:OPERATOR:KEY");
    let mut parts = text.split(':');
    let (Some(id), Some(operator), Some(key), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err(bad()) };
    Ok((id.parse().map_err(|_| bad())?, operator.parse().map_err(|_| bad())?, key64(key)?))
}

fn manifest(mut a: Args) -> R<()> {
    let (dir, out, bare) = (a.need("--dir")?, a.need("--out")?, a.opt("--bare-out")?);
    let threshold: u8 = a.need("--threshold")?.parse().map_err(|_| "--threshold is a number")?;
    let quorum: u8 = a.need("--quorum")?.parse().map_err(|_| "--quorum is a number")?;
    let mut witnesses = Vec::new();
    for w in a.all("--witness")? {
        let (witness_id, operator_id, key) = party(&w)?;
        witnesses.push(ManifestWitness { witness_id, operator_id, key });
    }
    let mut centres = Vec::new();
    for c in a.all("--centre")? {
        let (centre_id, operator_id, key) = party(&c)?;
        // 12.10: status 1 is active.
        centres.push(ManifestCentre { centre_id, operator_id, status: 1, key });
    }
    a.done()?;
    witnesses.sort_by_key(|w| w.witness_id);
    centres.sort_by_key(|c| c.centre_id);
    let keys = governance(&dir)?;
    // 10.2: the first manifest names no manifest before it, and is signed by its own keys.
    let manifest = Manifest { version: 1, issued_at: now(), prev: Bytes([0; 64]), threshold, gov_keys: keys.iter().map(|k| k.1).collect(), quorum, witnesses, centres };
    // `encode` reads back what it wrote: a manifest that 12.10 refuses is not signed.
    let alone = manifest.encode().map_err(|e| format!("the manifest is refused: {e}"))?;
    let signatures = sign(&keys, threshold, &manifest.signed_message())?;
    let message = ManifestMessage { manifest, signatures }.encode().map_err(|e| e.to_string())?;
    create(Path::new(&out), &message, false)?;
    if let Some(bare) = bare {
        create(Path::new(&bare), &alone, false)?;
    }
    println!("manifest 1, {} bytes", message.len());
    Ok(())
}

fn policy(mut a: Args) -> R<()> {
    let (dir, held, out) = (a.need("--dir")?, a.need("--manifest")?, a.need("--out")?);
    let kex_trusted: u16 = a.need("--kex-trusted")?.parse().map_err(|_| "--kex-trusted is a number")?;
    let version: u32 = a.opt("--version")?.map_or(Ok(1), |v| v.parse().map_err(|_| "--version is a number"))?;
    a.done()?;
    let held = ManifestMessage::decode(&std::fs::read(&held).map_err(|e| format!("{held}: {e}"))?).map_err(|e| format!("{held}: {e}"))?.manifest;
    let keys = governance(&dir)?;
    // 10.3: a table names the manifest it was signed under, and that manifest's keys sign it.
    let table = PolicyTable { version, issued_at: now(), manifest_version: held.version, kex_trusted, flags: 0, rows: Vec::new() };
    table.encode().map_err(|e| format!("the table is refused: {e}"))?;
    let signatures = sign(&keys, held.threshold, &table.signed_message())?;
    let message = PolicyMessage { table, signatures }.encode().map_err(|e| e.to_string())?;
    create(Path::new(&out), &message, false)?;
    println!("policy table {version}, {} bytes", message.len());
    Ok(())
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let command = if args.is_empty() { String::new() } else { args.remove(0) };
    let done = match command.as_str() {
        "keys" => keys(Args(args)),
        "snapshot-key" => snapshot_key(Args(args)),
        "manifest" => manifest(Args(args)),
        "policy" => policy(Args(args)),
        _ => Err(USAGE.to_string()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
