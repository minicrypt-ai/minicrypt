//! Section 5.3: what `Combine` refuses, what it gives to HMAC, and the test it requires.
//!
//! "An implementation MUST include a test that two calls which differ in one key and in nothing
//! else share no term message. A term message is what a term's HMAC is computed over:
//! `"MC1 combine" || tag_i || B`." With the `audit` feature the crate records the message of
//! every term, exactly as it gives it to HMAC under that input's key. The tests here make such
//! pairs of calls and compare what was recorded.
//!
//! Drafts 0.1 to 0.6 asked for another test, an audit of a condition on every caller. That
//! condition is gone. Each pair below is one that broke it: under the function of Draft 0.6 the
//! two calls gave every term the same message, and here they share none.
//!
//! The bindings and the output are also computed here a second time, from the `hmac` and `sha2`
//! crates and the formulas of 5.3, so that a fault in the function fails a test in this file
//! and not only the comparison with the model.

use hmac::{Hmac, KeyInit, Mac};
use minicrypt_core::kdf::{self, PairContext};
use minicrypt_core::prim::{self, audit, centre_id16, combine, kind, Input};
use minicrypt_core::structs::{FirstContact, Ticket, Wire};
use minicrypt_core::wire::Bytes;
use minicrypt_core::Error;
use sha2::{Digest, Sha512};

fn key(n: u8) -> [u8; 32] {
    [n; 32]
}

#[test]
fn refuses_what_5_3_forbids() {
    // "Every `k` MUST be 32 bytes" is the type of `Input::key`: no other length compiles.
    let k = key(1);
    let one = |kind, id: u8| Input { kind, id: [id; 16], key: &k };
    assert!(matches!(combine(b"ctx", &[]), Err(Error::Combine(_))), "no inputs");
    let nine: Vec<Input> = (0..9).map(|i| one(4, i)).collect();
    assert!(matches!(combine(b"ctx", &nine), Err(Error::Combine(_))), "nine inputs");
    assert!(combine(b"ctx", &nine[..8]).is_ok(), "eight inputs");
    assert!(matches!(combine(b"ctx", &[one(4, 1), one(4, 1)]), Err(Error::Combine(_))), "repeated tag");
    assert!(combine(b"ctx", &[one(4, 1), one(5, 1)]).is_ok(), "same id, different kind");
    assert!(matches!(combine(b"ctx", &[one(0, 1)]), Err(Error::Combine(_))), "kind 0");
    assert!(matches!(combine(b"ctx", &[one(11, 1)]), Err(Error::Combine(_))), "kind 11");
}

#[test]
fn pair_root_refuses_unordered_or_repeated_centres() {
    let (a, b) = (key(1), key(2));
    assert!(kdf::k_c(b"ctx", &[(1, &a), (2, &b)]).is_ok());
    assert!(matches!(kdf::k_c(b"ctx", &[(2, &a), (1, &b)]), Err(Error::Combine(_))), "descending");
    assert!(matches!(kdf::k_c(b"ctx", &[(1, &a), (1, &b)]), Err(Error::Combine(_))), "one centre twice");
    // 12.7 leaves the order of a request's tickets to step 3 of 7.5, so such a request decodes.
    // An attacker can therefore put one in front of a site, and the combiner is what refuses it.
    let unordered = request(vec![ticket(2, 2), ticket(1, 1)]);
    let got = FirstContact::decode(&unordered.encode().unwrap()).unwrap();
    assert_eq!(got.centre_ids(), [2, 1]);
    let contributions: Vec<(u16, &[u8; 32])> = got.centre_ids().into_iter().zip([&a, &b]).collect();
    assert!(matches!(kdf::k_c(b"ctx", &contributions), Err(Error::Combine(_))));
}

#[test]
fn hybrid_stage_refuses_an_all_zero_x25519_output() {
    let (k, y) = (key(1), key(2));
    assert!(kdf::k_0_hybrid(b"ctx", b"d", b"s", &key(3), &k, &y, &y).is_ok());
    assert!(matches!(kdf::k_0_hybrid(b"ctx", b"d", b"s", &key(3), &k, &[0; 32], &y), Err(Error::Combine(_))));
}

#[test]
fn order_of_inputs_changes_the_output() {
    let (a, b) = (key(1), key(2));
    let x = combine(b"ctx", &[Input { kind: 1, id: [0; 16], key: &a }, Input { kind: 2, id: [0; 16], key: &b }]).unwrap();
    let y = combine(b"ctx", &[Input { kind: 2, id: [0; 16], key: &b }, Input { kind: 1, id: [0; 16], key: &a }]).unwrap();
    assert_ne!(*x, *y);
}

// ------------------------------------------------------------------ 5.3, written out a second time

/// The two labels as 5.1 encodes them: one byte of length, then the ASCII bytes.
const TERM_LABEL: &[u8] = b"\x0bMC1 combine";
const BIND_LABEL: &[u8] = b"\x10MC1 combine bind";
const OUT_LABEL: &[u8] = b"\x0fMC1 combine out";

fn hmac512(k: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(k).unwrap();
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// `tag = kind u16 || id(16)`.
fn tag(kind: u16, id: &[u8; 16]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], id].concat()
}

/// `T = H(ctx) || u8(n) || tag_1 || ... || tag_n`.
fn t_of(ctx: &[u8], inputs: &[(u16, [u8; 16], [u8; 32])]) -> Vec<u8> {
    let mut t = Sha512::digest(ctx).to_vec();
    t.push(inputs.len() as u8);
    for (kind, id, _) in inputs {
        t.extend_from_slice(&tag(*kind, id));
    }
    t
}

/// The length of a term's message: the label, the tag and `B`, which is 65 + 82 n bytes.
fn message_len(n: usize) -> usize {
    TERM_LABEL.len() + 18 + 65 + 82 * n
}

/// Where the binding of input `j` begins in a term's message of a call with `n` inputs.
fn binding_at(n: usize, j: usize) -> usize {
    TERM_LABEL.len() + 18 + 65 + 18 * n + 64 * j
}

/// All that Draft 0.6 gave to HMAC for a term, `"MC1 combine" || tag_i || T`. It is the start
/// of what Draft 0.7 gives: the bindings follow it.
fn as_draft_0_6(message: &[u8], n: usize) -> &[u8] {
    &message[..binding_at(n, 0)]
}

/// One call to `Combine`: its output, and the message of each of its terms as the crate gave
/// it to HMAC.
fn call(ctx: &[u8], inputs: &[(u16, [u8; 16], [u8; 32])]) -> ([u8; 32], Vec<Vec<u8>>) {
    let given: Vec<Input> = inputs.iter().map(|(kind, id, key)| Input { kind: *kind, id: *id, key }).collect();
    audit::start();
    let out = *combine(ctx, &given).unwrap();
    let mut calls = audit::term_messages();
    assert_eq!((calls.len(), audit::report().0), (1, 1), "one call was recorded");
    (out, calls.pop().unwrap())
}

/// The messages of the terms of the one `Combine` call that `f` makes.
fn terms_of(f: impl FnOnce()) -> Vec<Vec<u8>> {
    audit::start();
    f();
    let mut calls = audit::term_messages();
    assert_eq!(calls.len(), 1, "one call was recorded");
    calls.pop().unwrap()
}

/// `n` inputs with different kinds, identifiers and keys, so that no two can change places
/// unseen.
fn inputs(n: usize) -> Vec<(u16, [u8; 16], [u8; 32])> {
    (0..n).map(|i| (1 + (i as u16 * 3) % 10, [0x30 + i as u8; 16], key(0x50 + i as u8))).collect()
}

/// The pair of calls that 5.3 names: one key differs, and nothing else does.
/// Under Draft 0.6 the two gave every term the same message. Now no message of one is a
/// message of the other.
fn share_no_term_message(what: &str, a: &[Vec<u8>], b: &[Vec<u8>]) {
    let n = a.len();
    assert_eq!(b.len(), n, "{what}: the two calls have as many terms");
    for i in 0..n {
        assert_eq!(as_draft_0_6(&a[i], n), as_draft_0_6(&b[i], n), "{what}: term {i} had one message in both calls under Draft 0.6");
    }
    for (i, x) in a.iter().enumerate() {
        for (j, y) in b.iter().enumerate() {
            assert_ne!(x, y, "{what}: term {i} of one call and term {j} of the other have the same message");
        }
    }
}

/// Every message `Combine` gives to HMAC for a term is `"MC1 combine" || tag_i || B`, with
/// `B = T || b_1 || ... || b_n` and `b_j = HMAC-SHA-512(k_j, "MC1 combine bind" || tag_j || T)`,
/// and the output is `Derive` of the XOR of the terms.
#[test]
fn every_term_covers_t_and_a_binding_of_every_input() {
    for n in 1..=8 {
        let ctx = [b"a context of " as &[u8], &[n as u8]].concat();
        let ins = inputs(n);
        let (out, terms) = call(&ctx, &ins);
        let t = t_of(&ctx, &ins);
        assert_eq!(t.len(), 65 + 18 * n);
        let mut b_all = t.clone();
        for (kind, id, k) in &ins {
            b_all.extend_from_slice(&hmac512(k, &[BIND_LABEL, &tag(*kind, id), &t]));
        }
        assert_eq!(b_all.len(), 65 + 82 * n, "5.3: B is 65 + 82 n bytes");

        assert_eq!(terms.len(), n, "one term for each input");
        let mut prk = [0u8; 64];
        for (i, (kind, id, k)) in ins.iter().enumerate() {
            let m = &terms[i];
            assert_eq!(m.len(), message_len(n), "n = {n}, term {i}: the length of its message");
            assert_eq!(m[..12], *TERM_LABEL, "n = {n}, term {i}: the label of a term");
            assert_eq!(m[12..30], tag(*kind, id)[..], "n = {n}, term {i}: its own tag");
            assert_eq!(m[30..30 + t.len()], t[..], "n = {n}, term {i}: T");
            for j in 0..n {
                let at = binding_at(n, j);
                assert_eq!(m[at..at + 64], b_all[t.len() + 64 * j..t.len() + 64 * j + 64], "n = {n}, term {i}: the binding of input {j}, whole and in its place");
            }
            assert_eq!(m[30..], b_all[..], "n = {n}, term {i}: B and nothing after it");
            for (p, x) in prk.iter_mut().zip(hmac512(k, &[m])) {
                *p ^= x;
            }
        }
        assert_eq!(out, hmac512(&prk, &[OUT_LABEL, &[0x01]])[..32], "n = {n}: out = Derive(prk, \"MC1 combine out\", 32)");
    }
}

/// The test 5.3 requires, for every number of inputs and every position of the key that
/// differs, by one bit and by every bit.
#[test]
fn two_calls_that_differ_in_one_key_share_no_term_message() {
    for n in 1..=8 {
        let ins = inputs(n);
        let (out, terms) = call(b"one context", &ins);
        let (again, same) = call(b"one context", &ins);
        assert_eq!((again, &same), (out, &terms), "the same call twice gives the same messages: a retry is not a second call");

        for j in 0..n {
            for other in [{ let mut k = ins[j].2; k[31] ^= 1; k }, ins[j].2.map(|b| !b)] {
                let mut changed = ins.clone();
                changed[j].2 = other;
                let (out_2, terms_2) = call(b"one context", &changed);
                share_no_term_message(&format!("n = {n}, key {j}"), &terms, &terms_2);
                assert_ne!(out, out_2, "n = {n}, key {j}: the outputs differ");
                // What keeps the messages apart is the binding of the key that differs, and
                // nothing else: every other byte of each term's message is the same.
                let at = binding_at(n, j);
                for i in 0..n {
                    assert_eq!(terms[i][..at], terms_2[i][..at], "n = {n}, key {j}, term {i}: up to the binding");
                    assert_ne!(terms[i][at..at + 64], terms_2[i][at..at + 64], "n = {n}, key {j}, term {i}: the binding");
                    assert_eq!(terms[i][at + 64..], terms_2[i][at + 64..], "n = {n}, key {j}, term {i}: after the binding");
                }
            }
        }
    }
}

// ------------------------------------------------------------------ the uses that broke the old condition

fn ticket(centre_id: u16, fill: u8) -> Ticket {
    Ticket { centre_id, site_id: Bytes([7; 16]), g: 1, e: 500_000, ticket_id: Bytes([fill; 16]), sealed: Bytes([fill; 108]) }
}

fn request(tickets: Vec<Ticket>) -> FirstContact {
    FirstContact {
        site_id: Bytes([7; 16]),
        bind: Bytes([9; 32]),
        profile: 1,
        mode: 2,
        hybrid_flag: 0,
        kex_bit: 255,
        tickets,
        device_nonce: Bytes([3; 32]),
        device_share: None,
        sealed: Bytes([0; 78]),
    }
}

/// What a site does with a request before it knows whether the request will commit, and what
/// a device does with the contributions its ticket responses hand it: each computes `K_c`.
/// `with_tickets` false is the context of Draft 0.3. Returns the messages of the terms.
fn computes_k_c(fc: &FirstContact, contributions: &[(u16, &[u8; 32])], with_tickets: bool) -> Vec<Vec<u8>> {
    let ids = fc.centre_ids();
    let tickets = fc.tickets_bytes();
    let mut ctx = PairContext {
        site_id: &fc.site_id.0,
        bind: &fc.bind.0,
        profile: fc.profile,
        mode: fc.mode,
        identity_hash: &[5; 32],
        centre_ids: &ids,
        tickets: &tickets,
        hybrid_flag: fc.hybrid_flag,
        kex_bit: fc.kex_bit,
    }
    .bytes();
    if !with_tickets {
        let n = ctx.len();
        ctx.drain(n - 66..n - 2); // remove H(tickets): what Draft 0.3 hashed
    }
    terms_of(|| drop(kdf::k_c(&ctx, contributions).unwrap()))
}

/// The fault the fourth review found in Draft 0.3 (section 7.4), on requests built by an
/// attacker. One of two centres sends a site two requests with the same `bind` and the same
/// honest ticket, each beside a different ticket of its own, and the site combines the honest
/// contribution beside each of the attacker's.
///
/// Until Draft 0.6 this test audited the condition of 5.3: no violation under the context of
/// 7.4, one under the context of Draft 0.3. There is no condition now. What it shows instead:
///
/// - Under the context of Draft 0.3 the two calls are the pair that 5.3 names: one key differs,
///   the attacker's, and nothing else does. The honest contribution's term had one message in both
///   under the function of Drafts 0.1 to 0.6, which was the breach. Under this function the two
///   calls share no term message, and the context has not been touched: the bindings do it.
/// - Under the context of 7.4, which names the tickets, the two calls already differ in `T`. The
///   combiner does not need that (5.3). It ties each root to the request as it was sent (7.4).
#[test]
fn an_attackers_two_requests_share_no_term_message_even_under_the_draft_0_3_context() {
    let honest = key(0x11);
    let (evil_a, evil_b) = (key(0xA0), key(0xB0));
    let fc_a = request(vec![ticket(1, 1), ticket(2, 0xA0)]);
    let fc_b = request(vec![ticket(1, 1), ticket(2, 0xB0)]);
    assert!(fc_a.encode().is_ok() && fc_b.encode().is_ok());
    // 7.5: both are new pairings in symmetric-only mode, which is mode 2 with no hybrid input
    assert_eq!((fc_a.mode, fc_a.hybrid_flag, fc_a.kex_bit), (2, 0, 255));

    // the context of Draft 0.3, which left the tickets out
    let a = computes_k_c(&fc_a, &[(1, &honest), (2, &evil_a)], false);
    let b = computes_k_c(&fc_b, &[(1, &honest), (2, &evil_b)], false);
    share_no_term_message("the site of Draft 0.3", &a, &b);

    // the context of 7.4
    let a = computes_k_c(&fc_a, &[(1, &honest), (2, &evil_a)], true);
    let b = computes_k_c(&fc_b, &[(1, &honest), (2, &evil_b)], true);
    for i in 0..2 {
        assert_ne!(as_draft_0_6(&a[i], 2), as_draft_0_6(&b[i], 2), "the context of 7.4 names the tickets, so T differs");
    }
    assert!(a.iter().all(|x| !b.contains(x)));
    // a plain replay of a request is the same call
    assert_eq!(computes_k_c(&fc_a, &[(1, &honest), (2, &evil_a)], true), a);
}

/// The three uses that broke the condition of Draft 0.6 (section 2.5), each as the pair of
/// calls an active attacker brings about. In each, the two calls differ in one key and in
/// nothing else, and the key that the attacker lacks sits beside both. Under Draft 0.6
/// every term had one message in both calls. Under this function they share none.
#[test]
fn the_three_schedules_of_2_5_share_no_term_message() {
    // 6.6, adding a component. A holder of the device's chain key makes the device and the
    // centre hold different chain keys at one counter, then carries an honest add between
    // them. Each combines the new seed beside its own chain key, under one `T_add`.
    let (account_id, enrol_id, seed) = ([1; 16], [2; 16], key(0x21));
    let t_add = kdf::t_add(1, &account_id, 7, &[0x61; 83], &[0x62; 106]);
    let (ck_device, ck_centre) = (key(0x22), key(0x23));
    let a = terms_of(|| drop(kdf::chain_after_add(&t_add, &account_id, &kdf::ratchet(&ck_device), &enrol_id, &seed).unwrap()));
    let b = terms_of(|| drop(kdf::chain_after_add(&t_add, &account_id, &kdf::ratchet(&ck_centre), &enrol_id, &seed).unwrap()));
    share_no_term_message("6.6, an add carried across a forked chain key", &a, &b);

    // 7.4, the first stage of the pair root. One centre of two seals one contribution in its
    // ticket and hands the device another. The request, and so the whole context of 7.4, is the
    // same at the site and the device, and the honest centre's contribution is combined beside
    // each of the two.
    let fc = request(vec![ticket(1, 1), ticket(2, 2)]);
    let (honest, sealed, handed) = (key(0x31), key(0x32), key(0x33));
    let a = computes_k_c(&fc, &[(1, &honest), (2, &sealed)], true);
    let b = computes_k_c(&fc, &[(1, &honest), (2, &handed)], true);
    share_no_term_message("7.4, a contribution sealed as one value and handed over as another", &a, &b);

    // 8.4, refresh. A holder of the pair key forks it, then carries an honest refresh across.
    // Each end combines the same refresh root beside its own pair key, under one context.
    let (pairing_id, root) = ([4; 16], kdf::refresh_root(&key(0x41)));
    let (first_contact, ar) = (fc.encode().unwrap(), [0x42; 60]);
    let (pk_device, pk_site) = (key(0x43), key(0x44));
    let a = terms_of(|| drop(kdf::refresh(&pairing_id, 3, &first_contact, &ar, &pk_device, &root).unwrap()));
    let b = terms_of(|| drop(kdf::refresh(&pairing_id, 3, &first_contact, &ar, &pk_site, &root).unwrap()));
    share_no_term_message("8.4, a refresh carried across a forked pair key", &a, &b);
}

#[test]
fn audit_sees_a_key_and_nonce_sealing_two_messages() {
    audit::start();
    let k = key(4);
    prim::seal(&k, &prim::Z12, b"aad", b"one");
    prim::seal(&k, &prim::Z12, b"aad", b"one"); // identical bytes: a retry
    assert_eq!(audit::report().1, 0);
    prim::seal(&k, &prim::Z12, b"aad", b"two");
    assert_eq!(audit::report().1, 1);
    prim::seal(&k, &kdf::record_nonce(1), b"aad", b"two"); // another nonce
    assert_eq!(audit::report().1, 1);
}

#[test]
fn kinds_are_the_table_of_5_3() {
    assert_eq!(
        [kind::DEVICE_CHAIN, kind::DEVICE_SEED, kind::SITE_COMPONENT, kind::CONTRIBUTION, kind::X25519],
        [1, 2, 3, 4, 5]
    );
    assert_eq!([kind::PAIR_KEY, kind::REFRESH_ROOT, kind::CONTRIBUTION_ROOT, kind::ML_KEM, kind::SITE_MIX], [6, 7, 8, 9, 10]);
    assert_eq!(centre_id16(0x0102), [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2]);
}
