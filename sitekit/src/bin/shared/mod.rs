//! What the two binaries share: arguments, files, the clock and random bytes.

// Each binary uses its part.
#![allow(dead_code)]

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// `--name value` pairs. A name given twice keeps every value, in order.
pub struct Args(pub HashMap<String, Vec<String>>);

impl Args {
    /// Reads `--name value` pairs. `flags` are the names that take no value.
    pub fn parse(words: &[String], flags: &[&str]) -> Result<Args, String> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        let mut it = words.iter();
        while let Some(word) = it.next() {
            let name = word.strip_prefix("--").ok_or_else(|| format!("expected an option, found {word}"))?;
            let value = if flags.contains(&name) { String::new() } else { it.next().ok_or_else(|| format!("--{name} needs a value"))?.clone() };
            map.entry(name.to_string()).or_default().push(value);
        }
        Ok(Args(map))
    }

    pub fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn all(&self, name: &str) -> &[String] {
        self.0.get(name).map_or(&[], |v| v.as_slice())
    }

    pub fn opt(&self, name: &str) -> Result<Option<&str>, String> {
        match self.all(name) {
            [] => Ok(None),
            [one] => Ok(Some(one)),
            _ => Err(format!("--{name} is given twice")),
        }
    }

    pub fn get(&self, name: &str) -> Result<&str, String> {
        self.opt(name)?.ok_or_else(|| format!("--{name} is needed"))
    }

    pub fn num<T: std::str::FromStr>(&self, name: &str) -> Result<T, String> {
        parse_num(name, self.get(name)?)
    }

    pub fn num_or<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.opt(name)? {
            Some(v) => parse_num(name, v),
            None => Ok(default),
        }
    }
}

pub fn parse_num<T: std::str::FromStr>(name: &str, value: &str) -> Result<T, String> {
    value.parse().map_err(|_| format!("--{name}: {value} is not a number in range"))
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Fresh random bytes from the operating system. No answer is built without them.
pub fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| "the system gave no random bytes".to_string())?;
    Ok(out)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex<const N: usize>(name: &str, text: &str) -> Result<[u8; N], String> {
    let bad = || format!("--{name}: expected {} hex digits", 2 * N);
    if text.len() != 2 * N || !text.is_ascii() {
        return Err(bad());
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    Ok(out)
}

pub fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// Writes a file that only its owner reads. With `fresh`, a file that exists is left alone:
/// a key is never written over.
pub fn write(path: &str, bytes: &[u8], fresh: bool) -> Result<(), String> {
    let mut options = OpenOptions::new();
    options.write(true).mode(0o600);
    if fresh {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    let mut f = options.open(path).map_err(|e| format!("{path}: {e}"))?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(|e| format!("{path}: {e}"))
}

/// Replaces a file so that a crash leaves the old bytes or the new, and returns once the new
/// bytes are on the disk: written beside it, synced, renamed over it, and the directory synced.
pub fn replace(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp).map_err(err)?;
    f.write_all(bytes).and_then(|()| f.sync_all()).map_err(err)?;
    std::fs::rename(&tmp, path).map_err(err)?;
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    File::open(dir).and_then(|d| d.sync_all()).map_err(err)
}
