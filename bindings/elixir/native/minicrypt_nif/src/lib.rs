//! The Elixir binding of `minicrypt-core`: its primitives, its derivations, its key exchange and
//! signatures, its codec, and the tree and the signed messages of layer 5. It holds no state and
//! draws no randomness.
//!
//! There are two entry points, `call` and `call_dirty`. Both take the name of a function and a
//! list of arguments, and both run the same code. `call_dirty` runs it on a dirty CPU scheduler.
//! `Minicrypt.Core.Native` picks one for each call: the dirty one for the key exchange and the
//! signatures, and for any call whose arguments are large.
//!
//! Every call returns `{:ok, value}`, `:ok` or `{:error, reason}`. A term of the wrong type, a
//! binary of the wrong length, a wrong number of arguments and an unknown name are errors, and
//! so is everything the core refuses. Nothing here is meant to panic. Rustler would turn a
//! panic into an Erlang exception.

#![deny(unsafe_code)]

mod arg;
mod codec;
mod funcs;
mod layer5;
mod term;

use rustler::{Encoder, Env, Term};

mod atoms {
    rustler::atoms! { ok, error, malformed, open, combine, kex, signature, tree, bad_arg }
}

/// Why a call failed.
pub enum Fail {
    /// The core refused its input.
    Core(minicrypt_core::Error),
    /// The binding refused an argument before the core saw it.
    Arg(String),
}

impl From<minicrypt_core::Error> for Fail {
    fn from(e: minicrypt_core::Error) -> Self {
        Fail::Core(e)
    }
}

impl From<term::Error> for Fail {
    fn from(e: term::Error) -> Self {
        Fail::Arg(e.0)
    }
}

impl Fail {
    /// `{:malformed, text}`, `:open`, `{:combine, text}`, `:kex`, `:signature`, `{:tree, text}`
    /// or `{:bad_arg, text}`.
    fn reason<'a>(&self, env: Env<'a>) -> Term<'a> {
        use minicrypt_core::Error;
        match self {
            Fail::Core(Error::Malformed(why)) => (atoms::malformed(), *why).encode(env),
            Fail::Core(Error::Open) => atoms::open().encode(env),
            Fail::Core(Error::Combine(why)) => (atoms::combine(), *why).encode(env),
            Fail::Core(Error::Kex) => atoms::kex().encode(env),
            Fail::Core(Error::Signature) => atoms::signature().encode(env),
            Fail::Core(Error::Tree(why)) => (atoms::tree(), *why).encode(env),
            Fail::Arg(why) => (atoms::bad_arg(), why.as_str()).encode(env),
        }
    }
}

/// What a call gives back when it succeeds.
pub enum Reply<'a> {
    /// `{:ok, value}`.
    Value(Term<'a>),
    /// `:ok`, for a check that has nothing to return.
    Done,
}

pub type R<'a> = Result<Reply<'a>, Fail>;

fn run<'a>(env: Env<'a>, name: Term<'a>, args: Term<'a>) -> Term<'a> {
    let reply = arg::atom(name, "the function").and_then(|name| {
        let args = arg::list(args, "the arguments")?;
        funcs::call(env, &name, &args)
    });
    match reply {
        Ok(Reply::Value(value)) => (atoms::ok(), value).encode(env),
        Ok(Reply::Done) => atoms::ok().encode(env),
        Err(fail) => (atoms::error(), fail.reason(env)).encode(env),
    }
}

#[rustler::nif]
fn call<'a>(env: Env<'a>, name: Term<'a>, args: Term<'a>) -> Term<'a> {
    run(env, name, args)
}

#[rustler::nif(schedule = "DirtyCpu")]
fn call_dirty<'a>(env: Env<'a>, name: Term<'a>, args: Term<'a>) -> Term<'a> {
    run(env, name, args)
}

rustler::init!("Elixir.Minicrypt.Core.Native");
