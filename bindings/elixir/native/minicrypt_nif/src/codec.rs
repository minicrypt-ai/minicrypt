//! The codec of `structs.rs`, `layer5.rs` and `wire.rs`: every structure to and from a map, and
//! the byte strings a state machine has to MAC, sign or seal over.
//!
//! A structure is named by an atom, its name in the draft in lower case with underscores. The
//! four enumerations of the core have no serde form, so they get one here: a pair of an atom
//! and the fields, such as `{:ticket, %{site_id: ..., bind: ...}}`.

use minicrypt_core::layer5::{
    GovSignatures, Leaf, Leaves, Manifest, ManifestMessage, OnlineKeyCert, OperatorGrant, PolicyMessage, PolicyTable, Proof, ProofLeaf, SealMore,
    ShownSnapshot, SignedRecord, SiteAnswer, SiteEntry, SiteRecord, SiteRegistration, Snapshot, SnapshotMessage, Withdrawal, WitnessRequest,
    WitnessSeal, WitnessSignature, WitnessStart, WitnessWithdrawal,
};
use minicrypt_core::structs::*;
use minicrypt_core::wire::{self, ty, Blob, B16, B32};
use minicrypt_core::Error;
use rustler::types::tuple::make_tuple;
use rustler::{Encoder, Env, Term};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::arg::{self, arr, boolean, bytes, take, tuple, uint};
use crate::term::{atom, binary, from_term, to_term};
use crate::{Fail, Reply, R};

pub fn bin<'a>(env: Env<'a>, b: &[u8]) -> R<'a> {
    Ok(Reply::Value(binary(env, b)))
}

pub fn value<'a, T: Serialize>(env: Env<'a>, x: &T) -> R<'a> {
    Ok(Reply::Value(to_term(env, x)?))
}

pub fn unknown<T>(what: &str, name: &str) -> Result<T, Fail> {
    Err(Fail::Arg(format!("{name} is not {what}")))
}

// ------------------------------------------------------------------ 12.2: the types of a header

const HEADER_TYPES: &[(&str, u8)] = &[
    ("qr_payload", ty::QR_PAYLOAD),
    ("issue_record", ty::ISSUE_RECORD),
    ("activate_request", ty::ACTIVATE_REQUEST),
    ("activate_response", ty::ACTIVATE_RESPONSE),
    ("component_record", ty::COMPONENT_RECORD),
    ("site_activate_request", ty::SITE_ACTIVATE_REQUEST),
    ("site_activate_response", ty::SITE_ACTIVATE_RESPONSE),
    ("site_component_record", ty::SITE_COMPONENT_RECORD),
    ("site_component_request", ty::SITE_COMPONENT_REQUEST),
    ("revoke_request", ty::REVOKE_REQUEST),
    ("site_component_reply", ty::SITE_COMPONENT_REPLY),
    ("component_request", ty::COMPONENT_REQUEST),
    ("component_reply", ty::COMPONENT_REPLY),
    ("refused", ty::REFUSED),
    ("exchange_request", ty::EXCHANGE_REQUEST),
    ("exchange_response", ty::EXCHANGE_RESPONSE),
    ("ticket", ty::TICKET),
    ("first_contact", ty::FIRST_CONTACT),
    ("first_contact_response", ty::FIRST_CONTACT_RESPONSE),
    ("assurance_record", ty::ASSURANCE_RECORD),
    ("session_open", ty::SESSION_OPEN),
    ("session_accept", ty::SESSION_ACCEPT),
    ("record", ty::RECORD),
    ("psk_identity", ty::PSK_IDENTITY),
    ("manifest", ty::MANIFEST),
    ("policy_table", ty::POLICY_TABLE),
    ("snapshot", ty::SNAPSHOT),
    ("site_record", ty::SITE_RECORD),
    ("online_key_cert", ty::ONLINE_KEY_CERT),
    ("operator_grant", ty::OPERATOR_GRANT),
    ("withdrawal", ty::WITHDRAWAL),
    ("witness_signature", ty::WITNESS_SIGNATURE),
    ("witness_seal", ty::WITNESS_SEAL),
    ("proof", ty::PROOF),
    ("snapshot_message", ty::SNAPSHOT_MESSAGE),
    ("witness_request", ty::WITNESS_REQUEST),
    ("witness_start", ty::WITNESS_START),
    ("signed_record", ty::SIGNED_RECORD),
    ("site_registration", ty::SITE_REGISTRATION),
    ("manifest_message", ty::MANIFEST_MESSAGE),
    ("policy_message", ty::POLICY_MESSAGE),
    ("site_answer", ty::SITE_ANSWER),
    ("witness_withdrawal", ty::WITNESS_WITHDRAWAL),
];

fn header_type(name: &str) -> Result<u8, Fail> {
    match HEADER_TYPES.iter().find(|(n, _)| *n == name) {
        Some((_, t)) => Ok(*t),
        None => unknown("a structure with a header", name),
    }
}

// ------------------------------------------------------------------ structures with one layout

fn decode_as<'a, T: Wire + Serialize>(env: Env<'a>, b: &[u8]) -> R<'a> {
    value(env, &T::decode(b)?)
}

fn encode_as<'a, T: Wire + DeserializeOwned>(env: Env<'a>, fields: Term<'a>) -> R<'a> {
    bin(env, &from_term::<T>(fields)?.encode()?)
}

macro_rules! structures {
    ($($name:literal => $t:ty,)*) => {
        fn decode<'a>(env: Env<'a>, name: &str, b: &[u8]) -> R<'a> {
            match name {
                $($name => decode_as::<$t>(env, b),)*
                "qr_payload" => decode_as::<QrPayload>(env, b),
                "record_content" => content_to_term(env, RecordContent::decode(b)?),
                "first_contact_response" => Err(Fail::Arg("first_contact_response is read with the hybrid flag of its request".into())),
                _ => unknown("a structure", name),
            }
        }

        fn encode<'a>(env: Env<'a>, name: &str, fields: Term<'a>) -> R<'a> {
            match name {
                $($name => encode_as::<$t>(env, fields),)*
                "qr_payload" => bin(env, &qr_payload_from_term(fields)?.encode()?),
                "record_content" => bin(env, &content_from_term(fields)?.encode()?),
                "first_contact_response" => bin(env, &from_term::<FirstContactResponse>(fields)?.encode()?),
                _ => unknown("a structure", name),
            }
        }
    };
}

structures! {
    "leg_claim" => LegClaim,
    "component_record" => ComponentRecord,
    "site_component_record" => SiteComponentRecord,
    "issue_record" => IssueRecord,
    "refused" => Refused,
    "component_request" => ComponentRequest,
    "component_reply" => ComponentReply,
    "activate_request" => ActivateRequest,
    "activate_response" => ActivateResponse,
    "revoke_request" => RevokeRequest,
    "site_component_request" => SiteComponentRequest,
    "site_component_reply" => SiteComponentReply,
    "site_activate_request" => SiteActivateRequest,
    "site_activate_response" => SiteActivateResponse,
    "exchange_request" => ExchangeRequest,
    "exchange_response" => ExchangeResponse,
    "request_body" => RequestBody,
    "response_body" => ResponseBody,
    "ticket" => Ticket,
    "ticket_body" => TicketBody,
    "ticket_response" => TicketResponse,
    "first_contact" => FirstContact,
    "fc_inner" => FcInner,
    "assurance_record" => AssuranceRecord,
    "session_open" => SessionOpen,
    "session_accept" => SessionAccept,
    "record" => Record,
    "psk_identity" => PskIdentity,
    "fetched_issue" => FetchedIssue,
    // 12.10
    "manifest" => Manifest,
    "policy_table" => PolicyTable,
    "snapshot" => Snapshot,
    "site_record" => SiteRecord,
    "online_key_cert" => OnlineKeyCert,
    "operator_grant" => OperatorGrant,
    "withdrawal" => Withdrawal,
    "witness_signature" => WitnessSignature,
    "witness_seal" => WitnessSeal,
    "seal_more" => SealMore,
    "site_entry" => SiteEntry,
    // 12.11
    "leaf" => Leaf,
    "leaves" => Leaves,
    "proof_leaf" => ProofLeaf,
    "proof" => Proof,
    "shown_snapshot" => ShownSnapshot,
    "snapshot_message" => SnapshotMessage,
    "witness_request" => WitnessRequest,
    "witness_start" => WitnessStart,
    "gov_signatures" => GovSignatures,
    "manifest_message" => ManifestMessage,
    "policy_message" => PolicyMessage,
    "signed_record" => SignedRecord,
    "site_registration" => SiteRegistration,
    "site_answer" => SiteAnswer,
    "witness_withdrawal" => WitnessWithdrawal,
}

// ------------------------------------------------------------------ 12.4: the two layouts of a QrPayload

/// A `QrPayload` with its entries in one layout.
///
/// The core reads the entries as whichever of its two layouts fits, which serde does only in a
/// format that describes itself, and there it takes bytes as hex. A term is read by the type
/// asked for. So the layout is chosen here before the term is read: entries whose first has a
/// `t` are those of a transfer. `encode` then refuses entries that are not of the layout the
/// `flags` name.
#[derive(Deserialize)]
struct QrPayloadOf<T> {
    flags: u8,
    introducer_id: B16,
    enrol_id: B16,
    centres: Vec<T>,
}

fn qr_payload_from_term(fields: Term) -> Result<QrPayload, Fail> {
    let env = fields.get_env();
    let first = fields.map_get(atom(env, "centres")?).ok().and_then(|entries| entries.list_get_cell().ok());
    let transfer = match first {
        Some((entry, _)) => entry.map_get(atom(env, "t")?).is_ok(),
        None => false,
    };
    Ok(if transfer {
        let QrPayloadOf { flags, introducer_id, enrol_id, centres } = from_term::<QrPayloadOf<QrTransfer>>(fields)?;
        QrPayload { flags, introducer_id, enrol_id, entries: QrEntries::Transfer(centres) }
    } else {
        let QrPayloadOf { flags, introducer_id, enrol_id, centres } = from_term::<QrPayloadOf<QrSeed>>(fields)?;
        QrPayload { flags, introducer_id, enrol_id, entries: QrEntries::Seeds(centres) }
    })
}

// ------------------------------------------------------------------ 12.6 and 12.8: the enumerations

#[derive(Serialize, Deserialize)]
struct Empty {}

#[derive(Serialize, Deserialize)]
struct AddComponentRequest {
    enrol_id: B16,
    device_nonce: B32,
    observed_channel: u8,
    observed_subtype: u8,
    observed_kex: u8,
    tag1: B32,
}

#[derive(Serialize, Deserialize)]
struct IssueRequest {
    #[serde(rename = "IssueRecord")]
    record: IssueRecord,
    issue_sig: Blob,
    seeds: Vec<B32>,
}

#[derive(Serialize, Deserialize)]
struct TicketRequest {
    site_id: B16,
    bind: B32,
}

#[derive(Serialize, Deserialize)]
struct RelaySiteComponentRequest {
    site_id: B16,
}

#[derive(Serialize, Deserialize)]
struct TransferRequest {
    enrol_id: B16,
    t: B32,
    close_old: u8,
}

#[derive(Serialize, Deserialize)]
struct RotateRevocationRequest {
    revoke_commit: B32,
}

#[derive(Serialize, Deserialize)]
struct FetchRequest {
    kind: u8,
    key: Blob,
}

#[derive(Serialize, Deserialize)]
struct AddComponentResponse {
    centre_nonce: B32,
    #[serde(rename = "R")]
    r: ComponentRecord,
    claim: LegClaim,
    tag2: B32,
}

#[derive(Serialize, Deserialize)]
struct IssueResponse {
    accepted: u8,
}

#[derive(Serialize, Deserialize)]
struct RelaySiteComponentResponse {
    component_id: B16,
    sk: B32,
}

#[derive(Serialize, Deserialize)]
struct FetchResponse {
    data: Blob,
}

#[derive(Serialize, Deserialize)]
struct AdvanceContent {
    base: u64,
}

#[derive(Serialize, Deserialize)]
struct StateContent {
    generation: u64,
    sid: B16,
}

/// `{name, fields}`.
fn tagged<'a, T: Serialize>(env: Env<'a>, name: &str, fields: &T) -> R<'a> {
    Ok(Reply::Value(make_tuple(env, &[atom(env, name)?, to_term(env, fields)?])))
}

/// The name and the fields of a `{name, fields}` pair.
fn untag<'a>(t: Term<'a>, what: &str) -> Result<(String, Term<'a>), Fail> {
    let [name, fields] = tuple(t, what)?;
    Ok((arg::atom(name, what)?, fields))
}

fn request_to_term<'a>(env: Env<'a>, r: Request) -> R<'a> {
    match r {
        Request::Ping => tagged(env, "ping", &Empty {}),
        Request::AddComponent { enrol_id, device_nonce, observed_channel, observed_subtype, observed_kex, tag1 } => {
            tagged(env, "add_component", &AddComponentRequest { enrol_id, device_nonce, observed_channel, observed_subtype, observed_kex, tag1 })
        }
        Request::Issue { record, issue_sig, seeds } => tagged(env, "issue", &IssueRequest { record, issue_sig, seeds }),
        Request::Ticket { site_id, bind } => tagged(env, "ticket", &TicketRequest { site_id, bind }),
        Request::RelaySiteComponent { site_id } => tagged(env, "relay_site_component", &RelaySiteComponentRequest { site_id }),
        Request::Transfer { enrol_id, t, close_old } => tagged(env, "transfer", &TransferRequest { enrol_id, t, close_old }),
        Request::RotateRevocation { revoke_commit } => tagged(env, "rotate_revocation", &RotateRevocationRequest { revoke_commit }),
        Request::Retire => tagged(env, "retire", &Empty {}),
        Request::Fetch { kind, key } => tagged(env, "fetch", &FetchRequest { kind, key }),
        Request::PresentGrant(grant) => tagged(env, "present_grant", &*grant),
    }
}

fn request_from_term(t: Term) -> Result<Request, Fail> {
    let (name, fields) = untag(t, "a request")?;
    Ok(match name.as_str() {
        "ping" => {
            let Empty {} = from_term(fields)?;
            Request::Ping
        }
        "add_component" => {
            let AddComponentRequest { enrol_id, device_nonce, observed_channel, observed_subtype, observed_kex, tag1 } = from_term(fields)?;
            Request::AddComponent { enrol_id, device_nonce, observed_channel, observed_subtype, observed_kex, tag1 }
        }
        "issue" => {
            let IssueRequest { record, issue_sig, seeds } = from_term(fields)?;
            Request::Issue { record, issue_sig, seeds }
        }
        "ticket" => {
            let TicketRequest { site_id, bind } = from_term(fields)?;
            Request::Ticket { site_id, bind }
        }
        "relay_site_component" => {
            let RelaySiteComponentRequest { site_id } = from_term(fields)?;
            Request::RelaySiteComponent { site_id }
        }
        "transfer" => {
            let TransferRequest { enrol_id, t, close_old } = from_term(fields)?;
            Request::Transfer { enrol_id, t, close_old }
        }
        "rotate_revocation" => {
            let RotateRevocationRequest { revoke_commit } = from_term(fields)?;
            Request::RotateRevocation { revoke_commit }
        }
        "retire" => {
            let Empty {} = from_term(fields)?;
            Request::Retire
        }
        "fetch" => {
            let FetchRequest { kind, key } = from_term(fields)?;
            Request::Fetch { kind, key }
        }
        "present_grant" => Request::PresentGrant(Box::new(from_term(fields)?)),
        other => return unknown("a request", other),
    })
}

fn response_to_term<'a>(env: Env<'a>, r: Response) -> R<'a> {
    match r {
        Response::Empty => tagged(env, "empty", &Empty {}),
        Response::AddComponent { centre_nonce, r, claim, tag2 } => tagged(env, "add_component", &AddComponentResponse { centre_nonce, r, claim, tag2 }),
        Response::Issue { accepted } => tagged(env, "issue", &IssueResponse { accepted }),
        Response::Ticket(ticket_response) => tagged(env, "ticket", &ticket_response),
        Response::RelaySiteComponent { component_id, sk } => tagged(env, "relay_site_component", &RelaySiteComponentResponse { component_id, sk }),
        Response::Fetch { data } => tagged(env, "fetch", &FetchResponse { data }),
    }
}

fn response_from_term(t: Term) -> Result<Response, Fail> {
    let (name, fields) = untag(t, "a response")?;
    Ok(match name.as_str() {
        "empty" => {
            let Empty {} = from_term(fields)?;
            Response::Empty
        }
        "add_component" => {
            let AddComponentResponse { centre_nonce, r, claim, tag2 } = from_term(fields)?;
            Response::AddComponent { centre_nonce, r, claim, tag2 }
        }
        "issue" => {
            let IssueResponse { accepted } = from_term(fields)?;
            Response::Issue { accepted }
        }
        "ticket" => Response::Ticket(from_term(fields)?),
        "relay_site_component" => {
            let RelaySiteComponentResponse { component_id, sk } = from_term(fields)?;
            Response::RelaySiteComponent { component_id, sk }
        }
        "fetch" => {
            let FetchResponse { data } = from_term(fields)?;
            Response::Fetch { data }
        }
        other => return unknown("a response", other),
    })
}

/// `nil` for the response of a status that is not zero, which has no payload.
fn optional_response<'a>(env: Env<'a>, r: Option<Response>) -> Result<Term<'a>, Fail> {
    match r {
        Some(r) => match response_to_term(env, r)? {
            Reply::Value(t) => Ok(t),
            Reply::Done => Err(Fail::Arg("a response with no term".into())),
        },
        None => Ok(atom(env, "nil")?),
    }
}

fn content_to_term<'a>(env: Env<'a>, c: RecordContent) -> R<'a> {
    match c {
        RecordContent::Data(data) => Ok(Reply::Value(make_tuple(env, &[atom(env, "data")?, binary(env, &data.0)]))),
        RecordContent::Advance { base } => tagged(env, "advance", &AdvanceContent { base }),
        RecordContent::Refresh(first_contact) => tagged(env, "refresh", &*first_contact),
        RecordContent::State { generation, sid } => tagged(env, "state", &StateContent { generation, sid }),
        RecordContent::Close => tagged(env, "close", &Empty {}),
    }
}

fn content_from_term(t: Term) -> Result<RecordContent, Fail> {
    let (name, fields) = untag(t, "a record content")?;
    Ok(match name.as_str() {
        "data" => RecordContent::Data(Blob(bytes(fields, "data")?.to_vec())),
        "advance" => {
            let AdvanceContent { base } = from_term(fields)?;
            RecordContent::Advance { base }
        }
        "refresh" => RecordContent::Refresh(Box::new(from_term(fields)?)),
        "state" => {
            let StateContent { generation, sid } = from_term(fields)?;
            RecordContent::State { generation, sid }
        }
        "close" => {
            let Empty {} = from_term(fields)?;
            RecordContent::Close
        }
        other => return unknown("a record content", other),
    })
}

/// 12.6: what a fetch returned, as the name of its structure and the fields. `encode` takes the
/// same two back.
fn fetched_to_term<'a>(env: Env<'a>, f: Fetched) -> R<'a> {
    match f {
        Fetched::Issue(x) => tagged(env, "fetched_issue", &x),
        Fetched::OnlineKeyCert(x) => tagged(env, "online_key_cert", &*x),
        Fetched::SiteAnswer(x) => tagged(env, "site_answer", &*x),
        Fetched::Policy(x) => tagged(env, "policy_message", &*x),
        Fetched::Snapshot(x) => tagged(env, "snapshot_message", &*x),
        Fetched::Manifest(x) => tagged(env, "manifest_message", &*x),
    }
}

// ------------------------------------------------------------------ the calls

pub fn call<'a>(env: Env<'a>, f: &str, a: &[Term<'a>]) -> R<'a> {
    match f {
        "decode" => {
            let [name, b] = take(a)?;
            decode(env, &arg::atom(name, "the structure")?, bytes(b, "bytes")?)
        }
        "encode" => {
            let [name, fields] = take(a)?;
            encode(env, &arg::atom(name, "the structure")?, fields)
        }
        "decode_first_contact_response" => {
            let [b, hybrid] = take(a)?;
            value(env, &FirstContactResponse::decode(bytes(b, "bytes")?, boolean(hybrid, "hybrid")?)?)
        }

        // 12.4: a QrPayload as text
        "qr_payload_to_text" => {
            let [fields] = take(a)?;
            bin(env, qr_payload_from_term(fields)?.to_text()?.as_bytes())
        }
        "qr_payload_from_text" => {
            let [text] = take(a)?;
            // 12.4: a reader refuses any character that is not of the alphabet. The core takes
            // a `str`. Bytes that are no `str` hold such a character, and are refused here as
            // the core refuses one.
            match std::str::from_utf8(bytes(text, "text")?) {
                Ok(text) => value(env, &QrPayload::from_text(text)?),
                Err(_) => Err(Fail::Core(Error::Malformed("text that is not base64url without padding"))),
            }
        }

        // 12.6: requests and responses
        "req_type" => {
            let [request] = take(a)?;
            Ok(Reply::Value(u64::from(request_from_term(request)?.req_type()).encode(env)))
        }
        "request_to_payload" => {
            let [request] = take(a)?;
            bin(env, &request_from_term(request)?.to_payload()?)
        }
        "request_from_payload" => {
            let [req_type, payload] = take(a)?;
            request_to_term(env, Request::from_payload(uint(req_type, "req_type")?, bytes(payload, "payload")?)?)
        }
        "request_to_body" => {
            let [request] = take(a)?;
            bin(env, &request_from_term(request)?.to_body()?)
        }
        "request_from_body" => {
            let [body] = take(a)?;
            request_to_term(env, Request::from_body(bytes(body, "body")?)?)
        }
        "response_to_payload" => {
            let [req_type, response] = take(a)?;
            bin(env, &response_from_term(response)?.to_payload(uint(req_type, "req_type")?)?)
        }
        "response_from_payload" => {
            let [req_type, payload] = take(a)?;
            response_to_term(env, Response::from_payload(uint(req_type, "req_type")?, bytes(payload, "payload")?)?)
        }
        "response_from_body" => {
            let [req_type, body] = take(a)?;
            let (frame, response) = Response::from_body(uint(req_type, "req_type")?, bytes(body, "body")?)?;
            Ok(Reply::Value(make_tuple(env, &[to_term(env, &frame)?, optional_response(env, response)?])))
        }
        "response" => {
            let [response_body, req_type] = take(a)?;
            let frame: ResponseBody = from_term(response_body)?;
            Ok(Reply::Value(optional_response(env, frame.response(uint(req_type, "req_type")?)?)?))
        }

        "fetched" => {
            let [kind, data] = take(a)?;
            fetched_to_term(env, Fetched::read(uint(kind, "kind")?, bytes(data, "data")?)?)
        }

        // what is MACed, signed or sealed over
        "before_tag" => {
            let [name, fields] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "activate_request" => bin(env, &from_term::<ActivateRequest>(fields)?.before_tag()),
                "activate_response" => bin(env, &from_term::<ActivateResponse>(fields)?.before_tag()),
                "site_activate_request" => bin(env, &from_term::<SiteActivateRequest>(fields)?.before_tag()),
                "site_activate_response" => bin(env, &from_term::<SiteActivateResponse>(fields)?.before_tag()),
                other => unknown("a structure with a tag", other),
            }
        }
        "before_signature" => {
            let [fields] = take(a)?;
            bin(env, &from_term::<SiteComponentRequest>(fields)?.before_signature())
        }
        "before_site_auth" => {
            let [fields] = take(a)?;
            bin(env, &from_term::<SiteActivateRequest>(fields)?.before_site_auth())
        }
        "head" => {
            let [name, fields] = take(a)?;
            match arg::atom(name, "the structure")?.as_str() {
                "ticket" => bin(env, &from_term::<Ticket>(fields)?.head()),
                "first_contact" => bin(env, &from_term::<FirstContact>(fields)?.head()),
                "first_contact_response" => bin(env, &from_term::<FirstContactResponse>(fields)?.head()),
                "record" => bin(env, &from_term::<Record>(fields)?.head()),
                other => unknown("a structure with a head", other),
            }
        }
        "tickets_bytes" => {
            let [fields] = take(a)?;
            bin(env, &from_term::<FirstContact>(fields)?.tickets_bytes())
        }
        "centre_ids" => {
            let [fields] = take(a)?;
            let ids: Vec<u64> = from_term::<FirstContact>(fields)?.centre_ids().into_iter().map(u64::from).collect();
            Ok(Reply::Value(ids.encode(env)))
        }
        "exchange_head" => {
            let [name, centre_id, account_id, n] = take(a)?;
            let t = match arg::atom(name, "the structure")?.as_str() {
                "exchange_request" => ty::EXCHANGE_REQUEST,
                "exchange_response" => ty::EXCHANGE_RESPONSE,
                other => return unknown("an exchange", other),
            };
            bin(env, &exchange_head(t, uint(centre_id, "centre_id")?, &wire::Bytes(*arr(account_id, "account_id")?), uint(n, "n")?))
        }

        // 12.2 and 5.5
        "header" => {
            let [name] = take(a)?;
            bin(env, &wire::header(header_type(&arg::atom(name, "the structure")?)?))
        }
        "message_type" => {
            let [b] = take(a)?;
            let t = wire::message_type(bytes(b, "bytes")?)?;
            match HEADER_TYPES.iter().find(|(_, code)| *code == t) {
                Some((name, _)) => Ok(Reply::Value(atom(env, name)?)),
                None => Err(Fail::Arg(format!("type {t} has no name in this binding"))),
            }
        }
        "sig_len" => {
            let [sig_alg] = take(a)?;
            Ok(Reply::Value((wire::sig_len(uint(sig_alg, "sig_alg")?)? as u64).encode(env)))
        }
        "sig_pk_len" => {
            let [sig_alg] = take(a)?;
            Ok(Reply::Value((wire::sig_pk_len(uint(sig_alg, "sig_alg")?)? as u64).encode(env)))
        }

        // which scheduler this call is running on. The argument is not read: a large one sends
        // the call to the dirty entry point, which is what a test wants to see.
        "scheduler" => {
            let [_unread] = take(a)?;
            Ok(Reply::Value(atom(env, scheduler())?))
        }

        other => Err(Fail::Arg(format!("{other} is not a function of this binding"))),
    }
}

/// The kind of thread this call runs on. It is here so that a test can see that `call_dirty`
/// leaves the normal schedulers. Rustler has no safe wrapper for it.
#[allow(unsafe_code)]
fn scheduler() -> &'static str {
    // SAFETY: `enif_thread_type` takes no argument and reads only which thread is calling.
    match unsafe { rustler::sys::enif_thread_type() } {
        1 => "normal",
        2 => "dirty_cpu",
        3 => "dirty_io",
        _ => "undefined",
    }
}
