//! Layer 1, the device's side: activation (6.4), the centre channel (6.8), adding a component
//! (6.6), the revocation secret (6.5), moving to a new device (6.7) and asking for a ticket
//! (7.3).

use minicrypt_core::kdf;
use minicrypt_core::prim::{cat, ct_eq, open, seal, Key, Z12};
use minicrypt_core::structs::{
    channel, exchange_head, ActivateRequest, ActivateResponse, ComponentRecord, ExchangeRequest, ExchangeResponse, LegClaim, QrEntries, QrPayload, QrTransfer, Request, Response, RevokeRequest, TicketResponse, Wire, NO_KEX,
};
use minicrypt_core::wire::{ty, Blob, Bytes, Reader, Writer};
use zeroize::{Zeroize, Zeroizing};

use crate::policy::{supported, Component};
use crate::state::{Activation, AddContext, Association, Device, Replaced, Sent};
use crate::{Refused, Write};

/// The three values a device observed of how a component reached it (6.4, 12.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub channel: u8,
    pub subtype: u8,
    pub kex: u8,
}

impl Observed {
    /// An optical component shown just in time: the default of 6.2.
    pub const OPTICAL: Observed = Observed { channel: channel::OPTICAL, subtype: 1, kex: NO_KEX };
    /// A transfer from the owner's previous device (6.7).
    pub const TRANSFER: Observed = Observed { channel: channel::TRANSFER, subtype: 0, kex: NO_KEX };

    pub(crate) fn bytes(&self) -> [u8; 3] {
        [self.channel, self.subtype, self.kex]
    }
}

/// What a completed activation leaves (6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activated {
    pub centre_id: u16,
    pub account_id: [u8; 16],
    pub claim: LegClaim,
    pub record: ComponentRecord,
}

/// One centre's answer to a ticket request, with what was asked (7.3). It holds the
/// contribution `k_c`, which is erased when this is dropped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketGrant {
    /// The centre that was asked.
    pub centre_id: u16,
    /// The site that was asked for.
    pub site_id: [u8; 16],
    /// The `bind` that was sent.
    pub bind: [u8; 32],
    pub response: TicketResponse,
}

impl Drop for TicketGrant {
    fn drop(&mut self) {
        self.response.k_c.0.zeroize();
    }
}

impl TicketGrant {
    /// For a caller that must keep a grant across a restart, between the last ticket and the
    /// first contact. The bytes hold `k_c`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.u16(self.centre_id);
        w.put(self.site_id);
        w.put(self.bind);
        self.response.write(&mut w);
        w.0
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Refused> {
        let mut r = Reader::new(b);
        let read = |r: &mut Reader| -> Result<Self, minicrypt_core::Error> {
            let g = TicketGrant { centre_id: r.u16()?, site_id: r.arr::<16>()?.0, bind: r.arr::<32>()?.0, response: TicketResponse::read(r)? };
            r.end()?;
            Ok(g)
        };
        read(&mut r).map_err(|_| Refused::Stored("ticket grant"))
    }
}

/// 12.6: status 6, not served.
pub const NOT_SERVED: u8 = 6;
/// What `Completed::status` holds for a response that opened and was not as listed (6.8). It
/// is no status of 12.6.
pub const NOT_AS_LISTED: u8 = 255;
/// Where a status is expected and the centre was never asked: it is not active in the
/// manifest the device holds, or the device has stopped using it (7.5, check 6). No centre
/// sends this value: 12.6 defines statuses 0 to 6.
pub const NOT_IN_USE: u8 = 254;

const TRANSFER: u8 = 5;
const ROTATE: u8 = 6;
const RETIRE: u8 = 7;

/// 6.7: "The old device shows the payload for 10 minutes at most, counted from its first
/// request". In seconds.
pub const TRANSFER_SHOWN: u64 = 600;
/// 6.7: "A transfer names at most four centres, as a payload holds (section 12.4)."
pub const TRANSFER_CENTRES: usize = 4;

/// 6.7: whether a transfer whose first request was built at `first` is over at `now`.
fn over(first: u64, now: u64) -> bool {
    now.saturating_sub(first) >= TRANSFER_SHOWN
}

impl Association {
    /// 6.7: this centre is named in the transfer `enrol_id`: it has accepted it, or a request
    /// for it is outstanding here.
    fn in_transfer(&self, enrol_id: &[u8; 16]) -> bool {
        let asked = self.sent.as_ref().is_some_and(|s| matches!(Request::from_payload(s.req_type, &s.payload), Ok(Request::Transfer { enrol_id: e, .. }) if e.0 == *enrol_id));
        asked || self.transfer.as_ref().is_some_and(|(e, _)| e == enrol_id)
    }
}

/// What a response that opened says (6.8). The exchange is complete, whatever the response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completed {
    pub centre_id: u16,
    pub req_type: u8,
    /// 6.8: false for a response that opened and was not as listed. "The exchange is complete,
    /// and has failed", and nothing the response holds was applied.
    pub as_listed: bool,
    /// 12.6. A refusal status is a final answer. `NOT_AS_LISTED` if the response was not as
    /// listed.
    pub status: u8,
    /// The centre's claim for this account after the exchange. The claim held before, if the
    /// response was not as listed.
    pub claim: LegClaim,
    /// 6.8: the request was a retire request, and the account is deleted.
    pub closed: bool,
    /// The payload, when `status` is zero and the request was not for a ticket.
    pub response: Option<Response>,
    /// For a ticket request that succeeded: the answer with what was asked.
    pub ticket: Option<TicketGrant>,
}

impl Device {
    // ---------------------------------------------------------------- 6.4: activation

    /// Builds an `ActivateRequest` and stores it with the seed.
    ///
    /// `device_nonce` and `r` are each 32 fresh random bytes. `r` is the revocation secret of
    /// 6.5: only its commitment is sent.
    ///
    /// 5.10, store before send: the request, the seed and `r` are in the returned state, which
    /// the caller stores before it sends the request. 6.4: while the account is pending an
    /// identical request receives the identical response, so the stored bytes are what is sent
    /// again (`activation_request`).
    pub fn activate_begin(&mut self, centre_id: u16, enrol_id: [u8; 16], seed: [u8; 32], observed: Observed, device_nonce: [u8; 32], r: [u8; 32]) -> Result<Write<Vec<u8>>, Refused> {
        self.activate_begin_from(centre_id, enrol_id, seed, observed, None, device_nonce, r)
    }

    /// `activate_begin`, with what a transfer payload said its source supported at this centre:
    /// a level and its `kex_alts` (6.7, step 4). `None` for every other component, and for a
    /// transfer whose old device said nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn activate_begin_from(
        &mut self,
        centre_id: u16,
        enrol_id: [u8; 16],
        seed: [u8; 32],
        observed: Observed,
        source: Option<(u8, u16)>,
        device_nonce: [u8; 32],
        r: [u8; 32],
    ) -> Result<Write<Vec<u8>>, Refused> {
        let seed: Key = Zeroizing::new(seed);
        let r: Key = Zeroizing::new(r);
        // 6.1: a device keeps what the old device said "for a transfer component", and for no
        // other. 9.3: a level is 0 to 3.
        if source.is_some_and(|(level, _)| observed.channel != channel::TRANSFER || level > 3) {
            return Err(Refused::Input("a source for a component that is no transfer"));
        }
        // 3.2: a device holds one association per centre. 6.6: after an add whose response
        // was not as listed, "a new enrolment replaces the account".
        if self.centres.iter().any(|a| a.centre_id == centre_id && !a.account_in_doubt) {
            return Err(Refused::State("an association with that centre exists"));
        }
        if self.activations.iter().any(|a| a.centre_id == centre_id) {
            return Err(Refused::Outstanding);
        }
        let ak = kdf::activation_key(&seed, centre_id, &enrol_id);
        let mut request = ActivateRequest {
            centre_id,
            enrol_id: Bytes(enrol_id),
            device_nonce: Bytes(device_nonce),
            observed_channel: observed.channel,
            observed_subtype: observed.subtype,
            observed_kex: observed.kex,
            revoke_commit: Bytes(kdf::revoke_commit(&r)),
            tag1: Bytes([0; 32]),
        };
        request.tag1 = Bytes(kdf::act1(&ak, &request.before_tag()));
        // `encode` refuses observed values that 12.1 does not allow together.
        let bytes = request.encode().map_err(|_| Refused::Input("observed values"))?;
        self.transact(|d| {
            d.activations.push(Activation { centre_id, enrol_id, seed, observed: observed.bytes(), r, source, request: bytes.clone() });
            Ok(bytes)
        })
    }

    /// The stored bytes of an activation that is outstanding, to send again.
    pub fn activation_request(&self, centre_id: u16) -> Option<&[u8]> {
        self.activations.iter().find(|a| a.centre_id == centre_id).map(|a| a.request.as_slice())
    }

    /// Gives up an activation: the entry expired or was voided, and the owner has a new code.
    /// The seed and `r` are erased. Nothing tells a device that a centre did not accept its
    /// request, so this is the owner's decision.
    pub fn activate_abandon(&mut self, centre_id: u16) -> Result<Write<()>, Refused> {
        self.transact(|d| {
            let before = d.activations.len();
            d.activations.retain(|a| a.centre_id != centre_id);
            if d.activations.len() == before {
                return Err(Refused::State("no activation outstanding"));
            }
            Ok(())
        })
    }

    /// Reads an `ActivateResponse`. On success the association exists, with `CK_0` and the
    /// record `R`, and the seed and `AK` are gone (6.4: "Both delete `s` and `AK`").
    ///
    /// A response that fails a check changes nothing, and the device sends its request again
    /// (section 7 of the HTTP profile).
    pub fn activate_finish(&mut self, centre_id: u16, response: &[u8]) -> Result<Write<Activated>, Refused> {
        let act = self.activations.iter().find(|a| a.centre_id == centre_id).ok_or(Refused::State("no activation outstanding"))?;
        let resp = ActivateResponse::decode(response)?;
        let ak = kdf::activation_key(&act.seed, centre_id, &act.enrol_id);
        // T = ActivateRequest || ActivateResponse without tag2, as the exact bytes sent (5.1).
        let before_tag = response.len().checked_sub(32).and_then(|n| response.get(..n)).ok_or(Refused::Malformed("truncated"))?;
        let t = cat(&[&act.request, before_tag]);
        // 6.4: "The device MUST verify `tag2`". 5.10: in constant time.
        if !ct_eq(&resp.tag2.0, &kdf::act2(&ak, &t)) {
            return Err(Refused::ActivationTag);
        }
        // 6.4: "and check that `R` names the `enrol_id` it sent"
        if resp.r.enrol_id.0 != act.enrol_id {
            return Err(Refused::RecordEnrol);
        }
        // 6.4: "and shows the three values it observed."
        if [resp.r.channel, resp.r.subtype, resp.r.kex_bit] != act.observed {
            return Err(Refused::RecordObserved);
        }
        let ck = kdf::chain_0(&act.seed, &t);
        // 6.3: "Before deleting `s`, a device computes `C`."
        let commit = kdf::commit(&act.seed, centre_id, &act.enrol_id);
        let revocation = act.r.clone();
        let source = act.source;
        let out = Activated { centre_id, account_id: resp.account_id.0, claim: resp.claim.clone(), record: resp.r.clone() };
        self.transact(|d| {
            // Dropping the stored activation erases the seed and `r`'s first copy.
            d.activations.retain(|a| a.centre_id != centre_id);
            // 6.6: the new account takes the place of one that was in doubt. "The device then
            // closes the old one with a revoke request (section 6.5), which needs no channel."
            // What that request takes is kept (`revoke_requests`). The old chain key and the
            // old records go.
            if let Some(old) = d.centres.iter().find(|a| a.centre_id == centre_id) {
                let closing = Replaced { centre_id, account_id: old.account_id, r: old.revocation.clone() };
                d.replaced.push(closing);
            }
            d.centres.retain(|a| a.centre_id != centre_id);
            d.centres.push(Association {
                centre_id,
                account_id: resp.account_id.0,
                n: 0,
                ck,
                claim: resp.claim,
                revocation,
                revocation_shown: false,
                components: vec![Component { record: resp.r, commit, verified: false, source }],
                unserved: Vec::new(),
                secret_in_doubt: false,
                account_in_doubt: false,
                transfer: None,
                sent: None,
            });
            Ok(out)
        })
    }

    // ---------------------------------------------------------------- 6.6: a replaced account

    /// 6.6: "Where a new enrolment does replace the account, the device then closes the old
    /// one with a revoke request (section 6.5), which needs no channel." Each `RevokeRequest`
    /// that is still to be sent, with the centre it goes to, oldest first.
    ///
    /// The request holds `r`, and goes "over any transport". A centre "answers every revoke
    /// request alike, with nothing", so no answer shows that the account closed. The caller
    /// sends the request, and says so with `revoke_sent`. Until then it is here, and may be
    /// sent again.
    ///
    /// "It sends that request once the new account has completed its first exchange": while
    /// the account at that centre has completed none, its centre's requests are not handed
    /// out. They are stored all the same.
    pub fn revoke_requests(&self) -> Vec<(u16, Vec<u8>)> {
        let request = |x: &Replaced| RevokeRequest { centre_id: x.centre_id, account_id: Bytes(x.account_id), r: Bytes(*x.r) }.encode().ok().map(|b| (x.centre_id, b));
        let pending = |x: &&Replaced| self.centres.iter().any(|a| a.centre_id == x.centre_id && a.n == 0);
        self.replaced.iter().filter(|x| !pending(x)).filter_map(request).collect()
    }

    /// The caller has sent this revoke request, and the centre took it in. The device drops
    /// the old account's `r`, which is the last it held of that account.
    pub fn revoke_sent(&mut self, request: &[u8]) -> Result<Write<()>, Refused> {
        let sent = RevokeRequest::decode(request)?;
        self.transact(|d| {
            let before = d.replaced.len();
            d.replaced.retain(|x| !(x.centre_id == sent.centre_id && x.account_id == sent.account_id.0 && ct_eq(&x.r[..], &sent.r.0)));
            if d.replaced.len() == before {
                return Err(Refused::State("no such revoke request"));
            }
            Ok(())
        })
    }

    // ---------------------------------------------------------------- 6.8: the centre channel

    /// Seals `request` as exchange `n` and stores it.
    ///
    /// 6.8: "A device MUST NOT build a second request while one is outstanding", so this
    /// refuses then. 5.10, store before send: the returned state holds the exact request bytes
    /// and any seed the request depends on, and is stored before the bytes are sent.
    fn begin(&mut self, centre_id: u16, request: &Request, add: Option<AddContext>, rotate: Option<Key>) -> Result<Write<Vec<u8>>, Refused> {
        let a = self.centre(centre_id)?;
        // 6.8: "A device that has stored a retire request treats the account as closed from
        // then on, whether or not the response ever arrives, and builds nothing more on it."
        if a.sent.as_ref().is_some_and(|s| s.req_type == RETIRE) {
            return Err(Refused::Retired);
        }
        if a.sent.is_some() {
            return Err(Refused::Outstanding);
        }
        // 6.8: "The device sends that centre no further request of that type."
        if a.unserved.contains(&request.req_type()) {
            return Err(Refused::NotServed);
        }
        let payload = Zeroizing::new(request.to_payload().map_err(|_| Refused::Input("request"))?);
        let body = Zeroizing::new(request.to_body().map_err(|_| Refused::Input("request"))?);
        let head = exchange_head(ty::EXCHANGE_REQUEST, centre_id, &Bytes(a.account_id), a.n);
        let sealed = seal(&kdf::k_req(&a.ck), &Z12, &head, &body);
        let bytes = ExchangeRequest { centre_id, account_id: Bytes(a.account_id), n: a.n, sealed: Blob(sealed) }.encode()?;
        let req_type = request.req_type();
        self.transact(|d| {
            d.centre_mut(centre_id)?.sent = Some(Sent { req_type, payload, add, rotate, request: bytes.clone() });
            Ok(bytes)
        })
    }

    /// A ping: an exchange that asks for nothing. 6.4: an account is pending until the device
    /// completes one exchange, and this is the smallest.
    pub fn ping_begin(&mut self, centre_id: u16) -> Result<Write<Vec<u8>>, Refused> {
        self.begin(centre_id, &Request::Ping, None, None)
    }

    /// 7.3: a ticket request, holding `site_id` and `bind`.
    ///
    /// 7.5, check 6: "Every ticket is from a centre that is active in the manifest the device
    /// holds, and that the device has not stopped using (section 10.3). It asks no other
    /// centre for a ticket." What the device holds of the manifest is what `set_operators`
    /// was given, and a centre its reader stopped using is not active there
    /// (`layer5::Reader::operators`). A device that holds no manifest asks no centre.
    pub fn ticket_begin(&mut self, centre_id: u16, site_id: [u8; 16], bind: [u8; 32]) -> Result<Write<Vec<u8>>, Refused> {
        self.centre(centre_id)?;
        if !self.operators.active(centre_id) {
            return Err(Refused::CentreNotInUse);
        }
        self.begin(centre_id, &Request::Ticket { site_id: Bytes(site_id), bind: Bytes(bind) }, None, None)
    }

    /// 6.6: a request that adds a component to the association. `device_nonce` is 32 fresh
    /// random bytes. The seed is stored with the request until the response is checked.
    pub fn add_component_begin(&mut self, centre_id: u16, enrol_id: [u8; 16], seed: [u8; 32], observed: Observed, device_nonce: [u8; 32]) -> Result<Write<Vec<u8>>, Refused> {
        let seed: Key = Zeroizing::new(seed);
        let a = self.centre(centre_id)?;
        let ak = kdf::activation_key(&seed, centre_id, &enrol_id);
        // 6.6: `tag1` covers the 51 bytes of the request payload before it.
        let before = cat(&[&enrol_id, &device_nonce, &observed.bytes()]);
        let tag1 = kdf::add1(&ak, centre_id, &a.account_id, a.n, &before);
        let request = Request::AddComponent {
            enrol_id: Bytes(enrol_id),
            device_nonce: Bytes(device_nonce),
            observed_channel: observed.channel,
            observed_subtype: observed.subtype,
            observed_kex: observed.kex,
            tag1: Bytes(tag1),
        };
        self.begin(centre_id, &request, Some(AddContext { enrol_id, seed, observed: observed.bytes() }), None)
    }

    /// 6.5: a rotate request, which replaces the revocation commitment. `r` is 32 fresh random
    /// bytes, the new secret. "The device shows the new `r` when the response opens, and the
    /// old one stands until then": the new one is held with the request, and takes the old
    /// one's place when a response that is as listed says the centre has it.
    pub fn rotate_begin(&mut self, centre_id: u16, r: [u8; 32]) -> Result<Write<Vec<u8>>, Refused> {
        let r: Key = Zeroizing::new(r);
        self.begin(centre_id, &Request::RotateRevocation { revoke_commit: Bytes(kdf::revoke_commit(&r)) }, None, Some(r))
    }

    /// 6.8: a retire request. "A device that has stored a retire request treats the account as
    /// closed from then on, whether or not the response ever arrives, and builds nothing more
    /// on it." The request can still be sent again (`outstanding`), and any response that opens
    /// deletes the account.
    pub fn retire_begin(&mut self, centre_id: u16) -> Result<Write<Vec<u8>>, Refused> {
        self.begin(centre_id, &Request::Retire, None, None)
    }

    /// 6.8: a retire request is stored for this centre, so the account is closed to the device.
    pub fn retiring(&self, centre_id: u16) -> bool {
        self.centres.iter().any(|a| a.centre_id == centre_id && a.sent.as_ref().is_some_and(|s| s.req_type == RETIRE))
    }

    /// 6.7, step 1: a transfer request, holding the transfer's `enrol_id` and this centre's
    /// `t`, 32 fresh random bytes. `close_old` asks that this account close when the new one
    /// completes its first exchange. `now` is the time, in seconds.
    ///
    /// - "A transfer names at most four centres, as a payload holds (section 12.4). A device
    ///   with more makes another transfer, under another `enrol_id`." A fifth centre under one
    ///   `enrol_id` is refused here. A centre counts once it has been asked.
    /// - "The old device shows the payload for 10 minutes at most, counted from its first
    ///   request". The first request under an `enrol_id` sets that time. A transfer that is
    ///   over is ended first (`transfer_expire`), so the same `enrol_id` then begins another.
    pub fn transfer_begin(&mut self, centre_id: u16, enrol_id: [u8; 16], t: [u8; 32], close_old: bool, now: u64) -> Result<Write<Vec<u8>>, Refused> {
        self.transact(|d| {
            let _ = d.end_transfers(now);
            if d.centres.iter().filter(|a| a.centre_id != centre_id && a.in_transfer(&enrol_id)).count() >= TRANSFER_CENTRES {
                return Err(Refused::State("a transfer names at most four centres"));
            }
            let request = d.begin(centre_id, &Request::Transfer { enrol_id: Bytes(enrol_id), t: Bytes(t), close_old: u8::from(close_old) }, None, None)?.out;
            if !d.transfers.iter().any(|(e, _)| *e == enrol_id) {
                d.transfers.push((enrol_id, now));
            }
            Ok(request)
        })
    }

    /// 6.7, step 3: "The old device shows a QR payload that names the centres that have
    /// accepted, with the transfer flag set, that `enrol_id`, a zero `introducer_id`, and for
    /// each centre its `t` and what the old device's own records support there: a level and
    /// its `kex_alts`". The entries are written in ascending order of centre.
    ///
    /// A centre has accepted when it answered the transfer request with status 0, as listed.
    /// The `t` in the payload is the one that centre accepted, which the device stored then.
    /// "A centre that has not accepted is left out of the payload", one that has not answered
    /// yet among them. "With no centre accepted there is no payload."
    ///
    /// "The old device shows the payload for 10 minutes at most, counted from its first
    /// request": `now` is the time, in seconds, and past that there is no payload.
    pub fn transfer_payload(&self, enrol_id: [u8; 16], now: u64) -> Result<QrPayload, Refused> {
        const NONE: Refused = Refused::State("no centre has accepted the transfer");
        let (_, first) = self.transfers.iter().find(|(e, _)| *e == enrol_id).ok_or(NONE)?;
        if over(*first, now) {
            return Err(Refused::State("the transfer is over"));
        }
        let mut entries = Vec::new();
        for a in &self.centres {
            // "A centre whose account has closed since it accepted is left out too: the
            // transfer there died with the account." 6.8: an account with a retire request
            // stored is closed to the device.
            if a.sent.as_ref().is_some_and(|s| s.req_type == RETIRE) {
                continue;
            }
            let Some((accepted, t)) = &a.transfer else { continue };
            if *accepted != enrol_id {
                continue;
            }
            let (level, kex_alts) = supported(&a.components);
            entries.push(QrTransfer { centre_id: a.centre_id, t: Bytes(**t), level, kex_alts });
        }
        if entries.is_empty() {
            return Err(NONE);
        }
        entries.sort_by_key(|e| e.centre_id);
        let payload = QrPayload { flags: 1, introducer_id: Bytes([0; 16]), enrol_id: Bytes(enrol_id), entries: QrEntries::Transfer(entries) };
        payload.encode().map_err(|_| Refused::Input("transfer payload"))?;
        Ok(payload)
    }

    /// 6.7: the old device "then deletes each `t`". Ends every transfer whose first request
    /// is 10 minutes old at `now`: each `t` a centre accepted for it is erased. Returns how
    /// many were. The caller, who has the clock, calls this when a payload's time is up.
    pub fn transfer_expire(&mut self, now: u64) -> Result<Write<usize>, Refused> {
        self.transact(|d| Ok(d.end_transfers(now)))
    }

    fn end_transfers(&mut self, now: u64) -> usize {
        let ended: Vec<[u8; 16]> = self.transfers.iter().filter(|(_, first)| over(*first, now)).map(|(e, _)| *e).collect();
        let mut erased = 0;
        for a in &mut self.centres {
            if a.transfer.as_ref().is_some_and(|(e, _)| ended.contains(e)) {
                a.transfer = None;
                erased += 1;
            }
        }
        self.transfers.retain(|(e, _)| !ended.contains(e));
        erased
    }

    /// The stored bytes of the request that is outstanding at a centre, to send again (6.8:
    /// "Resend the identical bytes later").
    pub fn outstanding(&self, centre_id: u16) -> Option<&[u8]> {
        self.centres.iter().find(|a| a.centre_id == centre_id).and_then(|a| a.sent.as_ref()).map(|s| s.request.as_slice())
    }

    /// Reads an `ExchangeResponse`.
    ///
    /// 6.8: a response that opens completes the exchange: `CK_{n+1}` is stored, and `CK_n` and
    /// the request are deleted. If it is as listed its effects are applied, with any status.
    /// If it is not, nothing it holds is applied. Anything else changes nothing, and the device
    /// resends the identical bytes later.
    pub fn exchange_finish(&mut self, centre_id: u16, response: &[u8]) -> Result<Write<Completed>, Refused> {
        let a = self.centre(centre_id)?;
        let sent = a.sent.as_ref().ok_or(Refused::State("nothing outstanding"))?;
        let resp = ExchangeResponse::decode(response)?;
        // 6.8: "The device opens a response with the head it expects as associated data: its
        // own centre, account and counter. A response to anything else does not open."
        let head = exchange_head(ty::EXCHANGE_RESPONSE, a.centre_id, &Bytes(a.account_id), a.n);
        let body = open(&kdf::k_resp(&a.ck), &Z12, &head, &resp.sealed.0)?;
        // 6.8, as listed: "a `status` this draft defines, a claim, and the payload which that
        // status and the request's type carry". "A device reads a success only by the row of
        // the request it sent." `Response::from_body` reads a body by that row and refuses
        // every other.
        let listed = Response::from_body(sent.req_type, &body).ok();
        let n_next = a.n.checked_add(1).ok_or(Refused::State("the counter is spent"))?;

        let mut next = kdf::ratchet(&a.ck);
        let mut added = None;
        // 6.8: "One response is checked further before it completes an exchange: a successful
        // answer to an add request (section 6.6)."
        if let Some((frame, Some(Response::AddComponent { r, claim, tag2, .. }))) = &listed {
            let add = sent.add.as_ref().ok_or(Refused::Stored("an add request without its seed"))?;
            let ak = kdf::activation_key(&add.seed, centre_id, &add.enrol_id);
            // 6.6: `T_add` ends with the 106 bytes of the response payload before `tag2`.
            let before_tag2 = frame.payload.0.get(..106).ok_or(Refused::Malformed("truncated"))?;
            let t_add = kdf::t_add(centre_id, &a.account_id, a.n, &sent.payload, before_tag2);
            // 6.6, check 1: `tag2`.
            if !ct_eq(&tag2.0, &kdf::add2(&ak, &t_add)) {
                return Err(Refused::AddTag);
            }
            // 6.6, check 2: `R` names the `enrol_id` it sent
            if r.enrol_id.0 != add.enrol_id {
                return Err(Refused::RecordEnrol);
            }
            // and shows the three values it observed.
            if [r.channel, r.subtype, r.kex_bit] != add.observed {
                return Err(Refused::RecordObserved);
            }
            // 6.6, check 3: the two claims are equal.
            if *claim != frame.claim {
                return Err(Refused::AddClaims);
            }
            // 6.6: the next chain key is the combination, and not `CK_r` alone.
            next = kdf::chain_after_add(&t_add, &a.account_id, &next, &add.enrol_id, &add.seed)?;
            added = Some(Component { record: r.clone(), commit: kdf::commit(&add.seed, centre_id, &add.enrol_id), verified: false, source: None });
        }

        let (req_type, retire) = (sent.req_type, sent.req_type == RETIRE);
        let rotated = sent.rotate.clone();
        let asked = Request::from_payload(sent.req_type, &sent.payload);
        let held = a.claim.clone();
        // 6.5: "A response that opens and is not as listed leaves the device with the old `r`
        // (section 6.8), and the centre may hold the new commitment. Only a centre at fault
        // answers so, and the device tells its owner that this account may not close on its
        // secret, until a later rotate is answered as listed." The account says so from here
        // on (`revocation_in_doubt`).
        let doubt = req_type == ROTATE && listed.is_none();
        // 6.6: "A response that opens and is not as listed is not applied (section 6.8): if
        // the centre mixed the seed all the same, no later request opens there. Only a centre
        // at fault answers so. The device tells its owner, and a new enrolment replaces the
        // account." A later response that opens shows that the centre did not mix.
        let add_in_doubt = sent.add.is_some() && listed.is_none();
        self.transact(|d| {
            // 6.7: a transfer that has ended takes no `t`: its time ran out while this request
            // was outstanding.
            let shown: Vec<[u8; 16]> = d.transfers.iter().map(|(e, _)| *e).collect();
            let a = d.centre_mut(centre_id)?;
            // Replacing `ck` erases `CK_n`. Dropping `sent` erases the request's seed.
            a.ck = next;
            a.n = n_next;
            a.sent = None;
            let mut out = Completed { centre_id, req_type, as_listed: false, status: NOT_AS_LISTED, claim: held, closed: retire, response: None, ticket: None };
            if doubt {
                a.secret_in_doubt = true;
            }
            a.account_in_doubt = add_in_doubt;
            // 6.8: "Of any other response it applies nothing: not the claim, not an added
            // component, not a new revocation secret."
            if let Some((frame, payload)) = listed {
                a.claim = frame.claim.clone();
                a.components.extend(added);
                // 6.5: "The new commitment takes the place of the old in the exchange that
                // carries it." A refusal carried none.
                // "The device shows the new `r` when the response opens".
                if let (ROTATE, 0, Some(r)) = (req_type, frame.status, rotated) {
                    a.revocation = r;
                    a.revocation_shown = false;
                    a.secret_in_doubt = false;
                }
                // 6.7, step 3: the payload "names the centres that have accepted". A centre
                // that refuses keeps what it held (step 2), and so does the device.
                if let (TRANSFER, 0, Ok(Request::Transfer { enrol_id, t, .. })) = (req_type, frame.status, &asked) {
                    if shown.contains(&enrol_id.0) {
                        a.transfer = Some((enrol_id.0, Zeroizing::new(t.0)));
                    }
                }
                // 6.8: "The device sends that centre no further request of that type."
                if frame.status == NOT_SERVED && !a.unserved.contains(&req_type) {
                    a.unserved.push(req_type);
                    a.unserved.sort_unstable();
                }
                // A ticket's payload is handed over once, inside the grant, which erases `k_c`
                // on drop.
                match (payload, asked) {
                    (Some(Response::Ticket(t)), Ok(Request::Ticket { site_id, bind })) => out.ticket = Some(TicketGrant { centre_id, site_id: site_id.0, bind: bind.0, response: t }),
                    (payload, _) => out.response = payload,
                }
                (out.as_listed, out.status, out.claim) = (true, frame.status, frame.claim);
            }
            // 6.8: "A device that has stored a retire request deletes the account at any
            // response that opens, a refusal and one that is not as listed included."
            if retire {
                d.centres.retain(|a| a.centre_id != centre_id);
            }
            Ok(out)
        })
    }
}
