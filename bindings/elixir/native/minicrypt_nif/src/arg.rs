//! Reading the arguments of a call. Every reader returns an error for a term of the wrong type
//! or length. None of them panics, and none copies a key: an array is a view of the binary.

use rustler::{Binary, Term};

use crate::term::list_items;
use crate::Fail;

fn bad<T>(what: &str, want: &str) -> Result<T, Fail> {
    Err(Fail::Arg(format!("{what}: expected {want}")))
}

/// Exactly `N` arguments.
pub fn take<'a, const N: usize>(args: &[Term<'a>]) -> Result<[Term<'a>; N], Fail> {
    <[Term; N]>::try_from(args).map_err(|_| Fail::Arg(format!("expected {N} arguments, got {}", args.len())))
}

pub fn bytes<'a>(t: Term<'a>, what: &str) -> Result<&'a [u8], Fail> {
    match t.decode::<Binary>() {
        Ok(b) => Ok(b.as_slice()),
        Err(_) => bad(what, "a binary"),
    }
}

/// A binary of exactly `N` bytes.
pub fn arr<'a, const N: usize>(t: Term<'a>, what: &str) -> Result<&'a [u8; N], Fail> {
    match <&[u8; N]>::try_from(bytes(t, what)?) {
        Ok(a) => Ok(a),
        Err(_) => bad(what, &format!("a binary of {N} bytes")),
    }
}

/// `nil`, or a binary.
pub fn opt_bytes<'a>(t: Term<'a>, what: &str) -> Result<Option<&'a [u8]>, Fail> {
    if t.atom_to_string().is_ok_and(|a| a == "nil") {
        return Ok(None);
    }
    match t.decode::<Binary>() {
        Ok(b) => Ok(Some(b.as_slice())),
        Err(_) => bad(what, "a binary or nil"),
    }
}

/// A non-negative integer that fits `T`.
pub fn uint<T: TryFrom<u64>>(t: Term, what: &str) -> Result<T, Fail> {
    let fits = if t.is_integer() { t.decode::<u64>().ok().and_then(|v| T::try_from(v).ok()) } else { None };
    match fits {
        Some(v) => Ok(v),
        None => bad(what, &format!("an integer from 0 to 2^{} - 1", 8 * std::mem::size_of::<T>())),
    }
}

pub fn boolean(t: Term, what: &str) -> Result<bool, Fail> {
    match t.atom_to_string().as_deref() {
        Ok("true") => Ok(true),
        Ok("false") => Ok(false),
        _ => bad(what, "true or false"),
    }
}

pub fn atom(t: Term, what: &str) -> Result<String, Fail> {
    match t.atom_to_string() {
        Ok(name) => Ok(name),
        Err(_) => bad(what, "an atom"),
    }
}

/// A proper list.
pub fn list<'a>(t: Term<'a>, what: &str) -> Result<Vec<Term<'a>>, Fail> {
    match list_items(t) {
        Some(items) => Ok(items),
        None => bad(what, "a list"),
    }
}

/// A tuple of exactly `N` elements.
pub fn tuple<'a, const N: usize>(t: Term<'a>, what: &str) -> Result<[Term<'a>; N], Fail> {
    let items = rustler::types::tuple::get_tuple(t).ok().and_then(|v| <[Term; N]>::try_from(v).ok());
    match items {
        Some(items) => Ok(items),
        None => bad(what, &format!("a tuple of {N} elements")),
    }
}
