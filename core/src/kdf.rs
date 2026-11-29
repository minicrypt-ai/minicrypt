//! The derivations of sections 6 to 8 and the identifiers of 12.9, one function per formula.
//!
//! Each function takes the exact bytes its formula names. Nothing here keeps state, checks a
//! policy or decides when a key is deleted: callers hold keys in `Key`, which erases on drop.

use zeroize::Zeroizing;

use crate::prim::{cat, centre_id16, combine, derive, h, kind, label, mac, Input, Key};
use crate::Error;

fn first<const N: usize>(x: &[u8]) -> [u8; N] {
    x[..N].try_into().unwrap()
}

// ------------------------------------------------------------------ 12.9 identifiers

/// `site_id = H("MC1 site" || service_name)[0..16]`. The name must already be canonical (6.9).
pub fn site_id(service_name: &str) -> [u8; 16] {
    site_id_of(service_name.as_bytes())
}

/// The same for the bytes of a name, as a `SiteRecord` carries it (12.10). A decoder checks a
/// record's `site_id` against its `name` whatever bytes the name holds.
pub fn site_id_of(name: &[u8]) -> [u8; 16] {
    first(&h(&cat(&[&label("MC1 site"), name])))
}

/// `introducer_id = H("MC1 introducer" || sig_alg || public_key)[0..16]`.
pub fn introducer_id(sig_alg: u8, public_key: &[u8]) -> [u8; 16] {
    first(&h(&cat(&[&label("MC1 introducer"), &[sig_alg], public_key])))
}

/// `cert_id = H("MC1 cert" || certificate bytes)[0..16]`. 12.9: the whole `OnlineKeyCert`,
/// signature included.
pub fn cert_id(certificate: &[u8]) -> [u8; 16] {
    first(&h(&cat(&[&label("MC1 cert"), certificate])))
}

/// `identity_hash = H("MC1 identity" || sig_alg || public_key)[0..32]`.
pub fn identity_hash(sig_alg: u8, public_key: &[u8]) -> [u8; 32] {
    first(&h(&cat(&[&label("MC1 identity"), &[sig_alg], public_key])))
}

// ------------------------------------------------------------------ 6.2 to 6.6: device components

/// `C = MAC(s, "MC1 commit" || centre_id || enrol_id)`.
pub fn commit(s: &[u8; 32], centre_id: u16, enrol_id: &[u8; 16]) -> [u8; 32] {
    mac(s, &cat(&[&label("MC1 commit"), &centre_id.to_be_bytes(), enrol_id]))
}

/// `AK = Derive(s, "MC1 activate" || centre_id || enrol_id, 32)`.
pub fn activation_key(s: &[u8; 32], centre_id: u16, enrol_id: &[u8; 16]) -> Key {
    derive(s, &cat(&[&label("MC1 activate"), &centre_id.to_be_bytes(), enrol_id]))
}

/// `tag1 = MAC(AK, "MC1 act1" || all preceding bytes)`, for a device's and a site's activation.
pub fn act1(ak: &[u8; 32], preceding: &[u8]) -> [u8; 32] {
    mac(ak, &cat(&[&label("MC1 act1"), preceding]))
}

/// `tag2 = MAC(AK, "MC1 act2" || T)`, where `T` is the request and the response without `tag2`.
pub fn act2(ak: &[u8; 32], t: &[u8]) -> [u8; 32] {
    mac(ak, &cat(&[&label("MC1 act2"), t]))
}

/// `CK_0 = Derive(s, "MC1 chain" || H(T), 32)`.
pub fn chain_0(s: &[u8; 32], t: &[u8]) -> Key {
    derive(s, &cat(&[&label("MC1 chain"), &h(t)]))
}

/// `revoke_commit = H("MC1 revoke" || r)[0..32]`.
pub fn revoke_commit(r: &[u8; 32]) -> [u8; 32] {
    first(&h(&cat(&[&label("MC1 revoke"), r])))
}

/// `tag1 = MAC(AK, "MC1 add1" || centre_id || account_id || n || AddRequest without tag1)` (6.6).
/// `preceding` is the 51 bytes of the request payload before `tag1`.
pub fn add1(ak: &[u8; 32], centre_id: u16, account_id: &[u8; 16], n: u64, preceding: &[u8]) -> [u8; 32] {
    mac(ak, &cat(&[&label("MC1 add1"), &centre_id.to_be_bytes(), account_id, &n.to_be_bytes(), preceding]))
}

/// `T_add = "MC1 add" || centre_id || account_id || n || AddRequest || AddResponse without tag2`.
/// `AddRequest` is the 83-byte payload of the request. The last part is the 106 bytes of the
/// response payload before `tag2`. Neither has `req_type`, a length prefix or padding (6.6).
pub fn t_add(centre_id: u16, account_id: &[u8; 16], n: u64, add_request: &[u8], add_response_without_tag2: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 add"), &centre_id.to_be_bytes(), account_id, &n.to_be_bytes(), add_request, add_response_without_tag2])
}

/// `tag2 = MAC(AK, "MC1 add2" || T_add)`.
pub fn add2(ak: &[u8; 32], t_add: &[u8]) -> [u8; 32] {
    mac(ak, &cat(&[&label("MC1 add2"), t_add]))
}

/// `CK_{n+1} = Combine(T_add, [(1, account_id, CK_r), (2, enrol_id, s)])`, where
/// `CK_r = Derive(CK_n, "MC1 ratchet", 32)` is the ratchet of 6.8 (`ratchet`). In an exchange
/// that adds a component this is the next chain key, and not `CK_r` alone (6.6).
pub fn chain_after_add(t_add: &[u8], account_id: &[u8; 16], ck_r: &[u8; 32], enrol_id: &[u8; 16], s: &[u8; 32]) -> Result<Key, Error> {
    combine(
        t_add,
        &[
            Input { kind: kind::DEVICE_CHAIN, id: *account_id, key: ck_r },
            Input { kind: kind::DEVICE_SEED, id: *enrol_id, key: s },
        ],
    )
}

// ------------------------------------------------------------------ 6.8: the centre channel

pub fn k_req(ck: &[u8; 32]) -> Key {
    derive(ck, &label("MC1 req"))
}
pub fn k_resp(ck: &[u8; 32]) -> Key {
    derive(ck, &label("MC1 resp"))
}
pub fn ratchet(ck: &[u8; 32]) -> Key {
    derive(ck, &label("MC1 ratchet"))
}

// ------------------------------------------------------------------ 6.10: site associations

/// `AK = Derive(sk, "MC1 site activate" || centre_id || site_id || component_id, 32)`.
pub fn site_activation_key(sk: &[u8; 32], centre_id: u16, site_id: &[u8; 16], component_id: &[u8; 16]) -> Key {
    derive(sk, &cat(&[&label("MC1 site activate"), &centre_id.to_be_bytes(), site_id, component_id]))
}

/// `site_auth = MAC(Derive(SC_E, "MC1 site auth", 32), every byte before site_auth)`.
pub fn site_auth(sc: &[u8; 32], preceding: &[u8]) -> [u8; 32] {
    let k: Key = derive(sc, &label("MC1 site auth"));
    mac(&k[..], preceding)
}

/// First component: `SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32)`.
pub fn site_chain_first(sk: &[u8; 32], t: &[u8]) -> Key {
    derive(sk, &cat(&[&label("MC1 site chain"), &h(t)]))
}

/// `SC_{E+1} = Derive(SC_E, "MC1 site epoch", 32)`.
pub fn site_epoch(sc: &[u8; 32]) -> Key {
    derive(sc, &label("MC1 site epoch"))
}

/// `TK_E = Derive(SC_E, "MC1 ticket" || g, 32)`.
pub fn ticket_key(sc: &[u8; 32], g: u32) -> Key {
    derive(sc, &cat(&[&label("MC1 ticket"), &g.to_be_bytes()]))
}

/// `m = Derive(SC_E, "MC1 site mix" || component_id, 32)`.
pub fn site_mix(sc: &[u8; 32], component_id: &[u8; 16]) -> Key {
    derive(sc, &cat(&[&label("MC1 site mix"), component_id]))
}

/// Later component: `SC at E_eff = Combine(T, [(10, site_id, m), (3, component_id, sk)])`.
pub fn site_chain_later(t: &[u8], site_id: &[u8; 16], m: &[u8; 32], component_id: &[u8; 16], sk: &[u8; 32]) -> Result<Key, Error> {
    combine(
        t,
        &[
            Input { kind: kind::SITE_MIX, id: *site_id, key: m },
            Input { kind: kind::SITE_COMPONENT, id: *component_id, key: sk },
        ],
    )
}

/// What an online key signs on a `SiteComponentRequest`: `"MC1 site comp" || preceding bytes`.
pub fn site_comp_message(preceding: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 site comp"), preceding])
}

// ------------------------------------------------------------------ 7.3 to 7.5: tickets, the pair root

/// `K_tkt = Derive(TK_E, "MC1 tkt" || ticket_id, 32)`.
pub fn k_tkt(tk: &[u8; 32], ticket_id: &[u8; 16]) -> Key {
    derive(tk, &cat(&[&label("MC1 tkt"), ticket_id]))
}

/// The inputs to `ctx_pair` (7.4).
pub struct PairContext<'a> {
    pub site_id: &'a [u8; 16],
    pub bind: &'a [u8; 32],
    pub profile: u8,
    pub mode: u8,
    pub identity_hash: &'a [u8; 32],
    /// In ascending order, one per ticket.
    pub centre_ids: &'a [u16],
    /// The `count * 156` ticket bytes exactly as `FcHead` carries them.
    pub tickets: &'a [u8],
    pub hybrid_flag: u8,
    pub kex_bit: u8,
}

impl PairContext<'_> {
    /// `"MC1 pair" || site_id || bind || profile || mode || identity_hash || count
    /// || centre_ids in ascending order || H(tickets) || hybrid_flag || kex_bit`.
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = label("MC1 pair");
        out.extend_from_slice(self.site_id);
        out.extend_from_slice(self.bind);
        out.push(self.profile);
        out.push(self.mode);
        out.extend_from_slice(self.identity_hash);
        out.push(self.centre_ids.len() as u8);
        for c in self.centre_ids {
            out.extend_from_slice(&c.to_be_bytes());
        }
        out.extend_from_slice(&h(self.tickets));
        out.push(self.hybrid_flag);
        out.push(self.kex_bit);
        out
    }
}

/// Stage 1: `K_c = Combine(ctx_pair, [(4, centre_id, k_c) for each centre, ascending])`.
/// The context names the tickets. The combiner does not need it to (5.3): it ties the root to
/// the request as it was sent (7.4).
/// Refuses contributions that are not in strictly ascending order of centre.
pub fn k_c(ctx_pair: &[u8], contributions: &[(u16, &[u8; 32])]) -> Result<Key, Error> {
    if contributions.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err(Error::Combine("contributions in ascending order of centre"));
    }
    let inputs: Vec<Input> = contributions
        .iter()
        .map(|(c, k)| Input { kind: kind::CONTRIBUTION, id: centre_id16(*c), key: k })
        .collect();
    combine(ctx_pair, &inputs)
}

pub fn k_fc_req(k_c: &[u8; 32]) -> Key {
    derive(k_c, &label("MC1 fc req"))
}

/// Stage 2, hybrid mode: `K_0 = Combine(ctx_pair || device_share || site_share,
/// [(8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m)])`.
/// In symmetric-only mode `K_0` is `K_c`.
pub fn k_0_hybrid(ctx_pair: &[u8], device_share: &[u8], site_share: &[u8], bind: &[u8; 32], k_c: &[u8; 32], y_x: &[u8; 32], y_m: &[u8; 32]) -> Result<Key, Error> {
    if y_x.iter().all(|b| *b == 0) {
        return Err(Error::Combine("all-zero X25519 output"));
    }
    combine(
        &cat(&[ctx_pair, device_share, site_share]),
        &[
            Input { kind: kind::CONTRIBUTION_ROOT, id: first(bind), key: k_c },
            Input { kind: kind::X25519, id: [0; 16], key: y_x },
            Input { kind: kind::ML_KEM, id: [0; 16], key: y_m },
        ],
    )
}

/// `K_fc_resp = Derive(K_0, "MC1 fc resp", 32)`.
pub fn k_fc_resp(k_0: &[u8; 32]) -> Key {
    derive(k_0, &label("MC1 fc resp"))
}

/// `PK_0 = Derive(K_0, "MC1 pair chain" || pairing_id || H(AR), 32)`.
pub fn pk_0(k_0: &[u8; 32], pairing_id: &[u8; 16], ar: &[u8]) -> Key {
    derive(k_0, &cat(&[&label("MC1 pair chain"), pairing_id, &h(ar)]))
}

/// What the online key signs: `"MC1 fc sig" || FcRespHead || H(AR)`.
pub fn fc_sig_message(fc_resp_head: &[u8], ar: &[u8]) -> Vec<u8> {
    cat(&[&label("MC1 fc sig"), fc_resp_head, &h(ar)])
}

// ------------------------------------------------------------------ 8.2: sessions

/// `sid_i = Derive(PK_i, "MC1 session id", 16)`.
pub fn sid(pk: &[u8; 32]) -> [u8; 16] {
    *derive::<16>(pk, &label("MC1 session id"))
}

/// The keys of one session.
pub struct SessionKeys {
    pub k_acc: Key,
    pub k_d2s: Key,
    pub k_s2d: Key,
    pub sess_id: [u8; 16],
    /// `cb = Derive(S, "MC1 channel binding", 32)` (8.7).
    pub cb: Key,
}

/// `S = Combine(SessionOpen || site_nonce, [(6, pairing_id, PK_i)])`.
pub fn session_secret(session_open: &[u8], site_nonce: &[u8; 32], pairing_id: &[u8; 16], pk: &[u8; 32]) -> Result<Key, Error> {
    combine(&cat(&[session_open, site_nonce]), &[Input { kind: kind::PAIR_KEY, id: *pairing_id, key: pk }])
}

/// What derives from the session secret `S`.
pub fn session_keys(s: &[u8; 32]) -> SessionKeys {
    SessionKeys {
        k_acc: derive(s, &label("MC1 accept key")),
        k_d2s: derive(s, &label("MC1 d2s")),
        k_s2d: derive(s, &label("MC1 s2d")),
        sess_id: *derive::<16>(s, &label("MC1 sess id")),
        cb: derive(s, &label("MC1 channel binding")),
    }
}

/// The keys of the session that `SessionOpen` and `site_nonce` make under `PK_i`.
pub fn session(session_open: &[u8], site_nonce: &[u8; 32], pairing_id: &[u8; 16], pk: &[u8; 32]) -> Result<SessionKeys, Error> {
    Ok(session_keys(&*session_secret(session_open, site_nonce, pairing_id, pk)?))
}

/// `MAC(K_acc, "MC1 accept" || SessionOpen || site_nonce)`.
pub fn accept_tag(k_acc: &[u8; 32], session_open: &[u8], site_nonce: &[u8; 32]) -> [u8; 32] {
    mac(k_acc, &cat(&[&label("MC1 accept"), session_open, site_nonce]))
}

/// The nonce of a session record: `0x00000000 || seq`.
pub fn record_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_be_bytes());
    n
}

// ------------------------------------------------------------------ 8.3, 8.4, 8.6

/// `PK_{i+1} = Derive(PK_i, "MC1 advance" || pairing_id || u64(i+1), 32)`. `next` is `i+1`.
pub fn advance(pk: &[u8; 32], pairing_id: &[u8; 16], next: u64) -> Key {
    derive(pk, &cat(&[&label("MC1 advance"), pairing_id, &next.to_be_bytes()]))
}

/// `R' = Derive(K_c', "MC1 refresh root", 32)`.
pub fn refresh_root(k_c: &[u8; 32]) -> Key {
    derive(k_c, &label("MC1 refresh root"))
}

/// `PK_{i+1} = Combine("MC1 refresh" || pairing_id || u64(i+1) || H(FirstContact') || H(AR'),
/// [(6, pairing_id, PK_i), (7, pairing_id, R')])`.
pub fn refresh(pairing_id: &[u8; 16], next: u64, first_contact: &[u8], ar: &[u8], pk: &[u8; 32], root: &[u8; 32]) -> Result<Key, Error> {
    let ctx = cat(&[&label("MC1 refresh"), pairing_id, &next.to_be_bytes(), &h(first_contact), &h(ar)]);
    combine(
        &ctx,
        &[
            Input { kind: kind::PAIR_KEY, id: *pairing_id, key: pk },
            Input { kind: kind::REFRESH_ROOT, id: *pairing_id, key: root },
        ],
    )
}

/// `ar_hash`, the first 32 bytes of `H(AR')` (8.4): the first half of `H`.
pub fn half_hash(x: &[u8]) -> [u8; 32] {
    first(&h(x))
}

/// `epsk = Derive(PK_i, "MC1 tls psk", 32)`.
pub fn tls_psk(pk: &[u8; 32]) -> Key {
    derive(pk, &label("MC1 tls psk"))
}

/// `Derive(PK_i, "MC1 wg psk", 32)` (informative).
pub fn wg_psk(pk: &[u8; 32]) -> Key {
    derive(pk, &label("MC1 wg psk"))
}

/// The plaintext a key opens, erased on drop.
pub type Plain = Zeroizing<Vec<u8>>;
