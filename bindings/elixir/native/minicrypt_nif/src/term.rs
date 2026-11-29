//! The structures of `minicrypt-core`, to and from Erlang terms, through their `serde` forms.
//!
//! | Rust                      | Elixir                                          |
//! | ------------------------- | ----------------------------------------------- |
//! | a structure               | a map whose keys are atoms, the names of serde  |
//! | `Bytes<N>`, `Blob`        | a binary                                        |
//! | `u8`, `u16`, `u32`, `u64` | a non-negative integer                          |
//! | `Vec<T>`                  | a list                                          |
//! | `Option<T>`               | the key is there, or it is not                  |
//!
//! Nothing else is converted. A string never becomes a term and a term never becomes a string,
//! so every binary in a structure is a byte field. This format is not human-readable in the
//! sense of serde, which is how the core knows to give bytes and not hex.
//!
//! Reading is strict. A map with a key the structure does not have is refused, as is a missing
//! field, a number out of range and an improper list. Rustler has serde support of its own. It
//! is not used: it writes a `__struct__` key into every map and requires it back, it turns a
//! name into a binary when the atom does not exist yet, and it panics on a term it cannot read.

use rustler::types::atom::Atom;
use rustler::types::map::MapIterator;
use rustler::{Binary, Encoder, Env, NewBinary, Term};
use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::ser::{self, Impossible, Serialize};
use std::fmt::Display;

#[derive(Debug)]
pub struct Error(pub String);

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for Error {}
impl ser::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}
impl de::Error for Error {
    fn custom<T: Display>(msg: T) -> Self {
        Error(msg.to_string())
    }
}

fn no<T>(what: &str) -> Result<T, Error> {
    Err(Error(format!("{what} has no term form in this binding")))
}

/// A new binary holding `b`.
pub fn binary<'a>(env: Env<'a>, b: &[u8]) -> Term<'a> {
    let mut out = NewBinary::new(env, b.len());
    out.as_mut_slice().copy_from_slice(b);
    Binary::from(out).to_term(env)
}

/// The atom of a field or variant name. The names are fixed in the source, so the atom table
/// cannot grow from input.
pub fn atom<'a>(env: Env<'a>, name: &str) -> Result<Term<'a>, Error> {
    Atom::from_str(env, name).map(|a| a.to_term(env)).map_err(|_| Error(format!("{name} is not an atom")))
}

/// The elements of a proper list. Rustler's own list iterator panics on an improper one.
pub fn list_items<'a>(mut t: Term<'a>) -> Option<Vec<Term<'a>>> {
    let mut out = Vec::new();
    loop {
        if t.is_empty_list() {
            return Some(out);
        }
        let (head, tail) = t.list_get_cell().ok()?;
        out.push(head);
        t = tail;
    }
}

pub fn to_term<'a, T: Serialize + ?Sized>(env: Env<'a>, value: &T) -> Result<Term<'a>, Error> {
    value.serialize(Ser { env })
}

pub fn from_term<T: DeserializeOwned>(term: Term) -> Result<T, Error> {
    T::deserialize(De { term })
}

// ------------------------------------------------------------------ to a term

#[derive(Clone, Copy)]
struct Ser<'a> {
    env: Env<'a>,
}

macro_rules! refuse {
    ($($method:ident($($arg:ty),*) => $what:literal;)*) => {
        $(fn $method(self, $(_: $arg),*) -> Result<Term<'a>, Error> { no($what) })*
    };
}

impl<'a> ser::Serializer for Ser<'a> {
    type Ok = Term<'a>;
    type Error = Error;
    type SerializeSeq = SeqSer<'a>;
    type SerializeTuple = Impossible<Term<'a>, Error>;
    type SerializeTupleStruct = Impossible<Term<'a>, Error>;
    type SerializeTupleVariant = Impossible<Term<'a>, Error>;
    type SerializeMap = Impossible<Term<'a>, Error>;
    type SerializeStruct = StructSer<'a>;
    type SerializeStructVariant = Impossible<Term<'a>, Error>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_u8(self, v: u8) -> Result<Term<'a>, Error> {
        Ok(u64::from(v).encode(self.env))
    }
    fn serialize_u16(self, v: u16) -> Result<Term<'a>, Error> {
        Ok(u64::from(v).encode(self.env))
    }
    fn serialize_u32(self, v: u32) -> Result<Term<'a>, Error> {
        Ok(u64::from(v).encode(self.env))
    }
    fn serialize_u64(self, v: u64) -> Result<Term<'a>, Error> {
        Ok(v.encode(self.env))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Term<'a>, Error> {
        Ok(binary(self.env, v))
    }
    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<Term<'a>, Error> {
        value.serialize(self)
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<SeqSer<'a>, Error> {
        Ok(SeqSer { ser: self, items: Vec::with_capacity(len.unwrap_or(0)) })
    }
    fn serialize_struct(self, _name: &'static str, len: usize) -> Result<StructSer<'a>, Error> {
        Ok(StructSer { ser: self, keys: Vec::with_capacity(len), values: Vec::with_capacity(len) })
    }

    refuse! {
        serialize_bool(bool) => "a boolean";
        serialize_i8(i8) => "a signed integer";
        serialize_i16(i16) => "a signed integer";
        serialize_i32(i32) => "a signed integer";
        serialize_i64(i64) => "a signed integer";
        serialize_f32(f32) => "a float";
        serialize_f64(f64) => "a float";
        serialize_char(char) => "a character";
        serialize_str(&str) => "a string";
        serialize_none() => "an absent value that is written out";
        serialize_unit() => "a unit";
        serialize_unit_struct(&'static str) => "a unit structure";
        serialize_unit_variant(&'static str, u32, &'static str) => "an enumeration";
    }
    fn serialize_newtype_struct<T: Serialize + ?Sized>(self, _: &'static str, _: &T) -> Result<Term<'a>, Error> {
        no("a tuple structure")
    }
    fn serialize_newtype_variant<T: Serialize + ?Sized>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<Term<'a>, Error> {
        no("an enumeration")
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
        no("a tuple")
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, Error> {
        no("a tuple structure")
    }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, Error> {
        no("an enumeration")
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
        no("a map that is not a structure")
    }
    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, Error> {
        no("an enumeration")
    }
}

struct SeqSer<'a> {
    ser: Ser<'a>,
    items: Vec<Term<'a>>,
}

impl<'a> ser::SerializeSeq for SeqSer<'a> {
    type Ok = Term<'a>;
    type Error = Error;
    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.items.push(value.serialize(self.ser)?);
        Ok(())
    }
    fn end(self) -> Result<Term<'a>, Error> {
        Ok(self.items.encode(self.ser.env))
    }
}

struct StructSer<'a> {
    ser: Ser<'a>,
    keys: Vec<Term<'a>>,
    values: Vec<Term<'a>>,
}

impl<'a> ser::SerializeStruct for StructSer<'a> {
    type Ok = Term<'a>;
    type Error = Error;
    fn serialize_field<T: Serialize + ?Sized>(&mut self, key: &'static str, value: &T) -> Result<(), Error> {
        self.keys.push(atom(self.ser.env, key)?);
        self.values.push(value.serialize(self.ser)?);
        Ok(())
    }
    fn end(self) -> Result<Term<'a>, Error> {
        Term::map_from_term_arrays(self.ser.env, &self.keys, &self.values).map_err(|_| Error("a field name appears twice".into()))
    }
}

// ------------------------------------------------------------------ from a term

struct De<'a> {
    term: Term<'a>,
}

impl De<'_> {
    fn uint(&self) -> Result<u64, Error> {
        if !self.term.is_integer() {
            return Err(Error("expected an integer".into()));
        }
        self.term.decode::<u64>().map_err(|_| Error("expected an integer from 0 to 2^64 - 1".into()))
    }
}

macro_rules! refuse_term {
    ($($method:ident => $what:literal;)*) => {
        $(fn $method<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Error> { no($what) })*
    };
}

impl<'de> de::Deserializer<'de> for De<'_> {
    type Error = Error;

    fn is_human_readable(&self) -> bool {
        false
    }

    // serde's own visitors for u8, u16 and u32 refuse a value that does not fit.
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u64(self.uint()?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u64(self.uint()?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u64(self.uint()?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u64(self.uint()?)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let b: Binary = self.term.decode().map_err(|_| Error("expected a binary".into()))?;
        visitor.visit_bytes(b.as_slice())
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_bytes(visitor)
    }
    /// An optional field is its key being there. A key that is there holds the value.
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_some(self)
    }
    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let items = list_items(self.term).ok_or_else(|| Error("expected a list".into()))?;
        let mut seq = SeqDe { items: items.into_iter(), index: 0 };
        let value = visitor.visit_seq(&mut seq)?;
        match seq.items.next() {
            None => Ok(value),
            Some(_) => Err(Error("a list longer than its type".into())),
        }
    }
    fn deserialize_struct<V: Visitor<'de>>(self, _name: &'static str, fields: &'static [&'static str], visitor: V) -> Result<V::Value, Error> {
        let size = self.term.map_size().map_err(|_| Error("expected a map".into()))?;
        visitor.visit_map(MapDe { map: self.term, fields, next: 0, found: 0, size, value: None })
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    refuse_term! {
        deserialize_any => "a value of no stated type";
        deserialize_bool => "a boolean";
        deserialize_i8 => "a signed integer";
        deserialize_i16 => "a signed integer";
        deserialize_i32 => "a signed integer";
        deserialize_i64 => "a signed integer";
        deserialize_f32 => "a float";
        deserialize_f64 => "a float";
        deserialize_char => "a character";
        deserialize_str => "a string";
        deserialize_string => "a string";
        deserialize_unit => "a unit";
        deserialize_map => "a map that is not a structure";
        deserialize_identifier => "a name";
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(self, _: &'static str, _: V) -> Result<V::Value, Error> {
        no("a unit structure")
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(self, _: &'static str, _: V) -> Result<V::Value, Error> {
        no("a tuple structure")
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Error> {
        no("a tuple")
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(self, _: &'static str, _: usize, _: V) -> Result<V::Value, Error> {
        no("a tuple structure")
    }
    fn deserialize_enum<V: Visitor<'de>>(self, _: &'static str, _: &'static [&'static str], _: V) -> Result<V::Value, Error> {
        no("an enumeration")
    }
}

struct SeqDe<'a> {
    items: std::vec::IntoIter<Term<'a>>,
    index: usize,
}

impl<'de> SeqAccess<'de> for &mut SeqDe<'_> {
    type Error = Error;
    fn next_element_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<Option<S::Value>, Error> {
        let Some(term) = self.items.next() else { return Ok(None) };
        let at = self.index;
        self.index += 1;
        seed.deserialize(De { term }).map(Some).map_err(|e| Error(format!("[{at}]: {e}")))
    }
    fn size_hint(&self) -> Option<usize> {
        Some(self.items.len())
    }
}

/// The fields of a structure, looked up by name in a map. Every key of the map has to be one of
/// them.
struct MapDe<'a> {
    map: Term<'a>,
    fields: &'static [&'static str],
    next: usize,
    found: usize,
    size: usize,
    value: Option<(&'static str, Term<'a>)>,
}

impl MapDe<'_> {
    fn stray_key(&self) -> Error {
        let known = |k: &Term| k.atom_to_string().is_ok_and(|name| self.fields.contains(&name.as_str()));
        let stray = MapIterator::new(self.map).and_then(|mut pairs| pairs.find(|(k, _)| !known(k)));
        match stray.map(|(k, _)| k.atom_to_string()) {
            Some(Ok(name)) => Error(format!("unknown field {name}")),
            _ => Error("a key that is not an atom".into()),
        }
    }
}

impl<'de> MapAccess<'de> for MapDe<'_> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Error> {
        while self.next < self.fields.len() {
            let name = self.fields[self.next];
            self.next += 1;
            if let Ok(value) = self.map.map_get(atom(self.map.get_env(), name)?) {
                self.found += 1;
                self.value = Some((name, value));
                return seed.deserialize(de::value::BorrowedStrDeserializer::new(name)).map(Some);
            }
        }
        if self.found != self.size {
            return Err(self.stray_key());
        }
        Ok(None)
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, Error> {
        let (name, term) = self.value.take().ok_or_else(|| Error("a value was asked for before its key".into()))?;
        seed.deserialize(De { term }).map_err(|e| Error(format!("{name}: {e}")))
    }
}
