//! `minicrypt-witness`: a witness over HTTP.
//!
//! ```text
//! minicrypt-witness keygen --key FILE
//! minicrypt-witness init   --state FILE --key FILE --manifest FILE [--manifest-before FILE]
//! minicrypt-witness serve  --state FILE --key FILE [--listen ADDR:PORT] [--max-body BYTES]
//! minicrypt-witness status --state FILE
//! minicrypt-witness catch-up --state FILE --centre N
//! ```
//!
//! The signing key is read from its file and is never printed or logged.

#![deny(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::{SystemTime, UNIX_EPOCH};

use minicrypt_witness::core::layer5::ManifestMessage;
use minicrypt_witness::core::pq;
use minicrypt_witness::core::structs::Wire;
use minicrypt_witness::core::wire::{from_hex, message_type, to_hex, ty};
use minicrypt_witness::http::{serve, Config, Event, Store};
use minicrypt_witness::scheme::SLH_DSA_SK_LEN;
use minicrypt_witness::{Scheme, SlhDsa, Witness};
use zeroize::Zeroizing;

type R<T> = Result<T, String>;

const USAGE: &str = "minicrypt-witness keygen --key FILE
minicrypt-witness init   --state FILE --key FILE --manifest FILE [--manifest-before FILE]
minicrypt-witness serve  --state FILE --key FILE [--listen ADDR:PORT] [--max-body BYTES]
minicrypt-witness status --state FILE
minicrypt-witness catch-up --state FILE --centre N";

struct Args(Vec<String>);

impl Args {
    fn value(&mut self, name: &str) -> R<Option<String>> {
        let Some(at) = self.0.iter().position(|a| a == name) else { return Ok(None) };
        if at + 1 >= self.0.len() {
            return Err(format!("{name} needs a value"));
        }
        self.0.remove(at);
        Ok(Some(self.0.remove(at)))
    }
    fn need(&mut self, name: &str) -> R<String> {
        self.value(name)?.ok_or_else(|| format!("{name} is needed"))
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

/// The signing key: the hex of its 128 bytes, in a file nobody else can read.
fn read_key(path: &Path) -> R<Zeroizing<Vec<u8>>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(format!("{}: the key file is readable by others. Its mode must be 0600.", path.display()));
        }
    }
    let text = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?);
    let sk = Zeroizing::new(from_hex(text.trim()).ok_or_else(|| format!("{}: not a key", path.display()))?);
    if sk.len() != SLH_DSA_SK_LEN {
        return Err(format!("{}: not a key", path.display()));
    }
    Ok(sk)
}

fn load(store: &Store, path: &Path) -> R<Witness<SlhDsa>> {
    let bytes = store.read().map_err(|e| format!("{}: {e}", path.display()))?.ok_or_else(|| format!("{}: no state. Run init first.", path.display()))?;
    Witness::from_bytes(&bytes).map_err(|e| format!("{}: the stored state is refused: {e}", path.display()))
}

/// The pinned manifest: a `Manifest`, or the `ManifestMessage` that carries it. Its signatures
/// are not looked at: it is trusted because it is pinned (12.10).
fn read_manifest(path: &Path) -> R<Vec<u8>> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    match message_type(&bytes) {
        Ok(ty::MANIFEST) => Ok(bytes),
        Ok(ty::MANIFEST_MESSAGE) => Ok(ManifestMessage::decode(&bytes).map_err(|e| format!("{}: {e}", path.display()))?.manifest.to_bytes_unchecked()),
        _ => Err(format!("{}: neither a Manifest nor a ManifestMessage", path.display())),
    }
}

fn keygen(mut a: Args) -> R<()> {
    let path = PathBuf::from(a.need("--key")?);
    a.done()?;
    let seed = random::<96>()?;
    let (sk, pk) = pq::sig_keygen(1, seed.as_ref()).map_err(|e| e.to_string())?;
    if SlhDsa::public(&sk).map(|k| k.to_vec()) != Some(pk.clone()) {
        return Err("the key pair does not hold together".into());
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        o.mode(0o600);
    }
    let mut f = o.open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let text = Zeroizing::new(to_hex(&sk));
    f.write_all(text.as_bytes()).and_then(|_| f.write_all(b"\n")).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))?;
    // The public key is what governance writes into a manifest.
    println!("{}", to_hex(&pk));
    Ok(())
}

fn init(mut a: Args) -> R<()> {
    let (state, key, manifest, before) = (PathBuf::from(a.need("--state")?), PathBuf::from(a.need("--key")?), a.need("--manifest")?, a.value("--manifest-before")?);
    a.done()?;
    let sk = read_key(&key)?;
    let public = SlhDsa::public(&sk).ok_or("not a key")?;
    let manifest = read_manifest(Path::new(&manifest))?;
    let before = before.map(|b| read_manifest(Path::new(&b))).transpose()?;
    let store = Store::open(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    if store.read().map_err(|e| e.to_string())?.is_some() {
        return Err(format!("{}: a state is already there. A witness that starts again forgets what it signed.", state.display()));
    }
    let w = Witness::<SlhDsa>::new(public, &manifest, before.as_deref()).map_err(|e| format!("the manifest is refused: {e}"))?;
    store.write(&w.to_bytes()).map_err(|e| format!("{}: {e}", state.display()))?;
    report(&w);
    Ok(())
}

fn report(w: &Witness<SlhDsa>) {
    let (version, hash) = w.manifest();
    println!("public key  {}", to_hex(&w.key()));
    println!("manifest    {version}  {}", to_hex(hash.get(..8).unwrap_or_default()));
    println!("witness_id  {}", w.witness_id().map_or("none: the manifest does not name this key".into(), |id| id.to_string()));
    for id in w.centre_ids() {
        let Some(c) = w.centre(id) else { continue };
        let seq = |p: Option<minicrypt_witness::Point>| p.map_or("-".to_string(), |p| p.seq.to_string());
        println!(
            "centre {id}: started {}, stopped {}, signed {}, head {}, holds {}, serves {}, counts {}, settled {}, objections {}, may catch up {}",
            c.started,
            c.stopped,
            seq(c.signed),
            seq(c.head),
            seq(c.checked),
            seq(c.checked.filter(|_| c.own_signature)),
            c.notices.len(),
            c.settled.len(),
            c.objections,
            c.catch_up
        );
    }
}

fn status(mut a: Args) -> R<()> {
    let state = PathBuf::from(a.need("--state")?);
    a.done()?;
    let bytes = std::fs::read(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    report(&Witness::<SlhDsa>::from_bytes(&bytes).map_err(|e| format!("{}: the stored state is refused: {e}", state.display()))?);
    Ok(())
}

/// The operator's word that the witness may catch up for one centre (10.5). It is written into
/// the state while no server holds it, and the next catch-up for that centre spends it.
fn catch_up(mut a: Args) -> R<()> {
    let state = PathBuf::from(a.need("--state")?);
    let centre: u16 = a.need("--centre")?.parse().map_err(|_| "--centre takes a centre_id")?;
    a.done()?;
    let store = Store::open(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let mut w = load(&store, &state)?;
    let written = w.allow_catch_up(centre).map_err(|e| format!("centre {centre}: {e}"))?;
    store.write(&written.state).map_err(|e| format!("{}: {e}", state.display()))
}

fn run(mut a: Args) -> R<()> {
    let (state, key) = (PathBuf::from(a.need("--state")?), PathBuf::from(a.need("--key")?));
    let listen = a.value("--listen")?.unwrap_or_else(|| "127.0.0.1:8750".into());
    let mut config = Config::default();
    if let Some(n) = a.value("--max-body")? {
        config.max_body = n.parse().map_err(|_| "--max-body takes a number of bytes")?;
    }
    a.done()?;
    let sk = read_key(&key)?;
    let store = Store::open(&state).map_err(|e| format!("{}: {e}", state.display()))?;
    let mut w = load(&store, &state)?;
    if SlhDsa::public(&sk) != Some(w.key()) {
        return Err("the key is not the one this state was made for".into());
    }
    // The key signs, and what it signs verifies under the public key the state holds.
    let probe = b"minicrypt-witness: a signature made at start and sent to nobody";
    let fresh = random::<32>()?;
    let made = SlhDsa::sign(&sk, probe, Some(&fresh)).ok_or("the key does not sign")?;
    if !SlhDsa::verify(&w.key(), probe, &made) {
        return Err("the key does not sign for its public key".into());
    }
    let server = tiny_http::Server::http(&listen).map_err(|e| format!("{listen}: {e}"))?;
    eprintln!("minicrypt-witness: serving {listen}{}", minicrypt_witness::http::PATH);
    let stop = AtomicBool::new(false);
    let mut log = |e: &Event| match e {
        Event::Served { .. } => {}
        other => eprintln!("{} {other:?}", now()),
    };
    serve(&server, &mut w, &store, &sk, &config, &now, &|| random::<32>().ok().map(|r| *r), &stop, &mut log);
    Ok(())
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let command = if args.is_empty() { String::new() } else { args.remove(0) };
    let done = match command.as_str() {
        "keygen" => keygen(Args(args)),
        "init" => init(Args(args)),
        "serve" => run(Args(args)),
        "status" => status(Args(args)),
        "catch-up" => catch_up(Args(args)),
        _ => Err(USAGE.to_string()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        std::process::exit(2);
    }
}
