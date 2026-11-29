//! The functions of `prim.rs`, `kdf.rs` and `pq.rs`, each under its own name, with its
//! arguments in the order the core takes them. A name that is not one of them is looked for in
//! `layer5.rs`, and then in `codec.rs`.

use minicrypt_core::prim::{self, Input};
use minicrypt_core::wire::{Blob, B16, B32};
use minicrypt_core::{kdf, pq};
use rustler::{Encoder, Env, Term};
use serde::Deserialize;

use crate::arg::{arr, bytes, list, opt_bytes, take, tuple, uint};
use crate::term::{atom, binary, from_term};
use crate::{layer5, Fail, Reply, R};

/// AES-GCM-SIV takes at most 2^36 bytes of plaintext and of associated data. The crate
/// underneath returns an error over that, and `prim::seal` treats an error as impossible.
const SEAL_MAX: u64 = 1 << 36;

fn bin<'a>(env: Env<'a>, b: &[u8]) -> Reply<'a> {
    Reply::Value(binary(env, b))
}

/// A map from names to binaries.
fn bin_map<'a>(env: Env<'a>, pairs: &[(&str, &[u8])]) -> R<'a> {
    let keys = pairs.iter().map(|(name, _)| atom(env, name)).collect::<Result<Vec<_>, _>>()?;
    let values: Vec<Term> = pairs.iter().map(|(_, b)| binary(env, b)).collect();
    match Term::map_from_term_arrays(env, &keys, &values) {
        Ok(map) => Ok(Reply::Value(map)),
        Err(_) => Err(Fail::Arg("a name appears twice".into())),
    }
}

fn session_keys<'a>(env: Env<'a>, s: &kdf::SessionKeys) -> R<'a> {
    bin_map(env, &[("k_acc", &s.k_acc[..]), ("k_d2s", &s.k_d2s[..]), ("k_s2d", &s.k_s2d[..]), ("sess_id", &s.sess_id), ("cb", &s.cb[..])])
}

/// The fields of `kdf::PairContext`, as a map.
#[derive(Deserialize)]
struct PairContext {
    site_id: B16,
    bind: B32,
    profile: u8,
    mode: u8,
    identity_hash: B32,
    centre_ids: Vec<u16>,
    tickets: Blob,
    hybrid_flag: u8,
    kex_bit: u8,
}

pub fn call<'a>(env: Env<'a>, f: &str, a: &[Term<'a>]) -> R<'a> {
    Ok(match f {
        // ------------------------------------------------------------ prim.rs
        "h" => {
            let [x] = take(a)?;
            bin(env, &prim::h(bytes(x, "x")?))
        }
        "label" => {
            let [s] = take(a)?;
            let s = bytes(s, "s")?;
            // `prim::label` asserts these.
            match std::str::from_utf8(s) {
                Ok(text) if text.is_ascii() && !text.is_empty() && text.len() <= 255 => bin(env, &prim::label(text)),
                _ => return Err(Fail::Arg("s: expected 1 to 255 ASCII bytes".into())),
            }
        }
        "mac" => {
            let [k, x] = take(a)?;
            bin(env, &prim::mac(bytes(k, "k")?, bytes(x, "x")?))
        }
        "derive" => {
            let [k, info, len] = take(a)?;
            let len: usize = uint(len, "length")?;
            if !(1..=64).contains(&len) {
                return Err(Fail::Arg("length: expected 1 to 64".into()));
            }
            // `Derive(k, info, L)` is the first L bytes of one HMAC, whose input does not hold L.
            let full = prim::derive::<64>(bytes(k, "k")?, bytes(info, "info")?);
            bin(env, &full[..len])
        }
        "ct_eq" => {
            let [x, y] = take(a)?;
            Reply::Value(prim::ct_eq(bytes(x, "a")?, bytes(y, "b")?).encode(env))
        }
        "seal" => {
            let [k, nonce, aad, pt] = take(a)?;
            let (aad, pt) = (bytes(aad, "aad")?, bytes(pt, "pt")?);
            if aad.len() as u64 > SEAL_MAX || pt.len() as u64 > SEAL_MAX {
                return Err(Fail::Arg("aad and pt: expected at most 2^36 bytes each".into()));
            }
            bin(env, &prim::seal(arr(k, "k")?, arr(nonce, "nonce")?, aad, pt))
        }
        "open" => {
            let [k, nonce, aad, ct] = take(a)?;
            bin(env, &prim::open(arr(k, "k")?, arr(nonce, "nonce")?, bytes(aad, "aad")?, bytes(ct, "ct")?)?)
        }
        "combine" => {
            let [ctx, inputs] = take(a)?;
            let mut read = Vec::new();
            for input in list(inputs, "inputs")? {
                let [kind, id, key] = tuple(input, "an input")?;
                read.push(Input { kind: uint(kind, "kind")?, id: *arr(id, "id")?, key: arr(key, "key")? });
            }
            bin(env, &prim::combine(bytes(ctx, "ctx")?, &read)?[..])
        }
        "centre_id16" => {
            let [centre_id] = take(a)?;
            bin(env, &prim::centre_id16(uint(centre_id, "centre_id")?))
        }

        // ------------------------------------------------------------ kdf.rs, 12.9: identifiers
        "site_id" => {
            let [service_name] = take(a)?;
            match std::str::from_utf8(bytes(service_name, "service_name")?) {
                Ok(name) => bin(env, &kdf::site_id(name)),
                Err(_) => return Err(Fail::Arg("service_name: expected UTF-8".into())),
            }
        }
        "site_id_of" => {
            let [name] = take(a)?;
            bin(env, &kdf::site_id_of(bytes(name, "name")?))
        }
        "introducer_id" => {
            let [sig_alg, public_key] = take(a)?;
            bin(env, &kdf::introducer_id(uint(sig_alg, "sig_alg")?, bytes(public_key, "public_key")?))
        }
        "cert_id" => {
            let [certificate] = take(a)?;
            bin(env, &kdf::cert_id(bytes(certificate, "certificate")?))
        }
        "identity_hash" => {
            let [sig_alg, public_key] = take(a)?;
            bin(env, &kdf::identity_hash(uint(sig_alg, "sig_alg")?, bytes(public_key, "public_key")?))
        }

        // ------------------------------------------------------------ 6.2 to 6.6: device components
        "commit" => {
            let [s, centre_id, enrol_id] = take(a)?;
            bin(env, &kdf::commit(arr(s, "s")?, uint(centre_id, "centre_id")?, arr(enrol_id, "enrol_id")?))
        }
        "activation_key" => {
            let [s, centre_id, enrol_id] = take(a)?;
            bin(env, &kdf::activation_key(arr(s, "s")?, uint(centre_id, "centre_id")?, arr(enrol_id, "enrol_id")?)[..])
        }
        "act1" => {
            let [ak, preceding] = take(a)?;
            bin(env, &kdf::act1(arr(ak, "ak")?, bytes(preceding, "preceding")?))
        }
        "act2" => {
            let [ak, t] = take(a)?;
            bin(env, &kdf::act2(arr(ak, "ak")?, bytes(t, "t")?))
        }
        "chain_0" => {
            let [s, t] = take(a)?;
            bin(env, &kdf::chain_0(arr(s, "s")?, bytes(t, "t")?)[..])
        }
        "revoke_commit" => {
            let [r] = take(a)?;
            bin(env, &kdf::revoke_commit(arr(r, "r")?))
        }
        "add1" => {
            let [ak, centre_id, account_id, n, preceding] = take(a)?;
            let tag = kdf::add1(arr(ak, "ak")?, uint(centre_id, "centre_id")?, arr(account_id, "account_id")?, uint(n, "n")?, bytes(preceding, "preceding")?);
            bin(env, &tag)
        }
        "t_add" => {
            let [centre_id, account_id, n, add_request, add_response_without_tag2] = take(a)?;
            let t = kdf::t_add(
                uint(centre_id, "centre_id")?,
                arr(account_id, "account_id")?,
                uint(n, "n")?,
                bytes(add_request, "add_request")?,
                bytes(add_response_without_tag2, "add_response_without_tag2")?,
            );
            bin(env, &t)
        }
        "add2" => {
            let [ak, t_add] = take(a)?;
            bin(env, &kdf::add2(arr(ak, "ak")?, bytes(t_add, "t_add")?))
        }
        "chain_after_add" => {
            let [t_add, account_id, ck_r, enrol_id, s] = take(a)?;
            let ck = kdf::chain_after_add(bytes(t_add, "t_add")?, arr(account_id, "account_id")?, arr(ck_r, "ck_r")?, arr(enrol_id, "enrol_id")?, arr(s, "s")?)?;
            bin(env, &ck[..])
        }

        // ------------------------------------------------------------ 6.8: the centre channel
        "k_req" => {
            let [ck] = take(a)?;
            bin(env, &kdf::k_req(arr(ck, "ck")?)[..])
        }
        "k_resp" => {
            let [ck] = take(a)?;
            bin(env, &kdf::k_resp(arr(ck, "ck")?)[..])
        }
        "ratchet" => {
            let [ck] = take(a)?;
            bin(env, &kdf::ratchet(arr(ck, "ck")?)[..])
        }

        // ------------------------------------------------------------ 6.10: site associations
        "site_activation_key" => {
            let [sk, centre_id, site_id, component_id] = take(a)?;
            let ak = kdf::site_activation_key(arr(sk, "sk")?, uint(centre_id, "centre_id")?, arr(site_id, "site_id")?, arr(component_id, "component_id")?);
            bin(env, &ak[..])
        }
        "site_auth" => {
            let [sc, preceding] = take(a)?;
            bin(env, &kdf::site_auth(arr(sc, "sc")?, bytes(preceding, "preceding")?))
        }
        "site_chain_first" => {
            let [sk, t] = take(a)?;
            bin(env, &kdf::site_chain_first(arr(sk, "sk")?, bytes(t, "t")?)[..])
        }
        "site_epoch" => {
            let [sc] = take(a)?;
            bin(env, &kdf::site_epoch(arr(sc, "sc")?)[..])
        }
        "ticket_key" => {
            let [sc, g] = take(a)?;
            bin(env, &kdf::ticket_key(arr(sc, "sc")?, uint(g, "g")?)[..])
        }
        "site_mix" => {
            let [sc, component_id] = take(a)?;
            bin(env, &kdf::site_mix(arr(sc, "sc")?, arr(component_id, "component_id")?)[..])
        }
        "site_chain_later" => {
            let [t, site_id, m, component_id, sk] = take(a)?;
            let sc = kdf::site_chain_later(bytes(t, "t")?, arr(site_id, "site_id")?, arr(m, "m")?, arr(component_id, "component_id")?, arr(sk, "sk")?)?;
            bin(env, &sc[..])
        }
        "site_comp_message" => {
            let [preceding] = take(a)?;
            bin(env, &kdf::site_comp_message(bytes(preceding, "preceding")?))
        }

        // ------------------------------------------------------------ 7.3 to 7.5: tickets, the pair root
        "k_tkt" => {
            let [tk, ticket_id] = take(a)?;
            bin(env, &kdf::k_tkt(arr(tk, "tk")?, arr(ticket_id, "ticket_id")?)[..])
        }
        "pair_context" => {
            let [fields] = take(a)?;
            let c: PairContext = from_term(fields)?;
            // The context holds the count of centres in one byte.
            if c.centre_ids.len() > 255 {
                return Err(Fail::Arg("centre_ids: expected at most 255".into()));
            }
            let ctx = kdf::PairContext {
                site_id: &c.site_id.0,
                bind: &c.bind.0,
                profile: c.profile,
                mode: c.mode,
                identity_hash: &c.identity_hash.0,
                centre_ids: &c.centre_ids,
                tickets: &c.tickets.0,
                hybrid_flag: c.hybrid_flag,
                kex_bit: c.kex_bit,
            };
            bin(env, &ctx.bytes())
        }
        "k_c" => {
            let [ctx_pair, contributions] = take(a)?;
            let mut read: Vec<(u16, &[u8; 32])> = Vec::new();
            for contribution in list(contributions, "contributions")? {
                let [centre_id, key] = tuple(contribution, "a contribution")?;
                read.push((uint(centre_id, "centre_id")?, arr(key, "k_c")?));
            }
            bin(env, &kdf::k_c(bytes(ctx_pair, "ctx_pair")?, &read)?[..])
        }
        "k_fc_req" => {
            let [k_c] = take(a)?;
            bin(env, &kdf::k_fc_req(arr(k_c, "k_c")?)[..])
        }
        "k_0_hybrid" => {
            let [ctx_pair, device_share, site_share, bind, k_c, y_x, y_m] = take(a)?;
            let k_0 = kdf::k_0_hybrid(
                bytes(ctx_pair, "ctx_pair")?,
                bytes(device_share, "device_share")?,
                bytes(site_share, "site_share")?,
                arr(bind, "bind")?,
                arr(k_c, "k_c")?,
                arr(y_x, "y_x")?,
                arr(y_m, "y_m")?,
            )?;
            bin(env, &k_0[..])
        }
        "k_fc_resp" => {
            let [k_0] = take(a)?;
            bin(env, &kdf::k_fc_resp(arr(k_0, "k_0")?)[..])
        }
        "pk_0" => {
            let [k_0, pairing_id, ar] = take(a)?;
            bin(env, &kdf::pk_0(arr(k_0, "k_0")?, arr(pairing_id, "pairing_id")?, bytes(ar, "ar")?)[..])
        }
        "fc_sig_message" => {
            let [fc_resp_head, ar] = take(a)?;
            bin(env, &kdf::fc_sig_message(bytes(fc_resp_head, "fc_resp_head")?, bytes(ar, "ar")?))
        }

        // ------------------------------------------------------------ 8.2: sessions
        "sid" => {
            let [pk] = take(a)?;
            bin(env, &kdf::sid(arr(pk, "pk")?))
        }
        "session_secret" => {
            let [session_open, site_nonce, pairing_id, pk] = take(a)?;
            let s = kdf::session_secret(bytes(session_open, "session_open")?, arr(site_nonce, "site_nonce")?, arr(pairing_id, "pairing_id")?, arr(pk, "pk")?)?;
            bin(env, &s[..])
        }
        "session_keys" => {
            let [s] = take(a)?;
            return session_keys(env, &kdf::session_keys(arr(s, "s")?));
        }
        "session" => {
            let [session_open, site_nonce, pairing_id, pk] = take(a)?;
            let keys = kdf::session(bytes(session_open, "session_open")?, arr(site_nonce, "site_nonce")?, arr(pairing_id, "pairing_id")?, arr(pk, "pk")?)?;
            return session_keys(env, &keys);
        }
        "accept_tag" => {
            let [k_acc, session_open, site_nonce] = take(a)?;
            bin(env, &kdf::accept_tag(arr(k_acc, "k_acc")?, bytes(session_open, "session_open")?, arr(site_nonce, "site_nonce")?))
        }
        "record_nonce" => {
            let [seq] = take(a)?;
            bin(env, &kdf::record_nonce(uint(seq, "seq")?))
        }

        // ------------------------------------------------------------ 8.3, 8.4, 8.6
        "advance" => {
            let [pk, pairing_id, next] = take(a)?;
            bin(env, &kdf::advance(arr(pk, "pk")?, arr(pairing_id, "pairing_id")?, uint(next, "next")?)[..])
        }
        "refresh_root" => {
            let [k_c] = take(a)?;
            bin(env, &kdf::refresh_root(arr(k_c, "k_c")?)[..])
        }
        "refresh" => {
            let [pairing_id, next, first_contact, ar, pk, root] = take(a)?;
            let next_pk = kdf::refresh(
                arr(pairing_id, "pairing_id")?,
                uint(next, "next")?,
                bytes(first_contact, "first_contact")?,
                bytes(ar, "ar")?,
                arr(pk, "pk")?,
                arr(root, "root")?,
            )?;
            bin(env, &next_pk[..])
        }
        "half_hash" => {
            let [x] = take(a)?;
            bin(env, &kdf::half_hash(bytes(x, "x")?))
        }
        "tls_psk" => {
            let [pk] = take(a)?;
            bin(env, &kdf::tls_psk(arr(pk, "pk")?)[..])
        }
        "wg_psk" => {
            let [pk] = take(a)?;
            bin(env, &kdf::wg_psk(arr(pk, "pk")?)[..])
        }

        // ------------------------------------------------------------ pq.rs, 5.6: the key exchange
        "device_start" => {
            let [x_secret, kem_seed] = take(a)?;
            bin(env, &pq::device_start(*arr(x_secret, "x_secret")?, *arr(kem_seed, "kem_seed")?).share)
        }
        "site_respond" => {
            let [device_share, x_secret, m] = take(a)?;
            let (site_share, out) = pq::site_respond(bytes(device_share, "device_share")?, *arr(x_secret, "x_secret")?, *arr(m, "m")?)?;
            return bin_map(env, &[("site_share", &site_share), ("y_x", &out.y_x[..]), ("y_m", &out.y_m[..])]);
        }
        "device_finish" => {
            // The core keeps the device's two secrets in a `DeviceKex` whose fields are private.
            // This binding keeps nothing between calls, so the caller gives the secrets again.
            let [x_secret, kem_seed, site_share] = take(a)?;
            let kex = pq::device_start(*arr(x_secret, "x_secret")?, *arr(kem_seed, "kem_seed")?);
            let out = pq::device_finish(&kex, bytes(site_share, "site_share")?)?;
            return bin_map(env, &[("y_x", &out.y_x[..]), ("y_m", &out.y_m[..])]);
        }

        // ------------------------------------------------------------ 5.5: signatures
        "sig_keygen" => {
            let [sig_alg, seed] = take(a)?;
            let (signing_key, public_key) = pq::sig_keygen(uint(sig_alg, "sig_alg")?, bytes(seed, "seed")?)?;
            return bin_map(env, &[("signing_key", &signing_key[..]), ("public_key", &public_key)]);
        }
        "sign" => {
            let [sig_alg, sk, msg, opt_rand] = take(a)?;
            bin(env, &pq::sign(uint(sig_alg, "sig_alg")?, bytes(sk, "sk")?, bytes(msg, "msg")?, opt_bytes(opt_rand, "opt_rand")?)?)
        }
        "verify" => {
            let [sig_alg, pk, msg, sig] = take(a)?;
            pq::verify(uint(sig_alg, "sig_alg")?, bytes(pk, "pk")?, bytes(msg, "msg")?, bytes(sig, "sig")?)?;
            Reply::Done
        }

        _ => return layer5::call(env, f, a),
    })
}
