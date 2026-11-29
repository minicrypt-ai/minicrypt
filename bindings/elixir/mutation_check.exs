# Put one fault at a time back into the binding and confirm that a test fails.
#
# A test that passes proves little until a broken variant fails it. Each mutation below replaces
# one piece of source text, which must occur exactly once, runs the tests, and restores the
# file. A mutation that survives means a test is weaker than it looks: fix the test first.
#
#     elixir mutation_check.exs            # all
#     elixir mutation_check.exs swapped    # only mutations whose name contains "swapped"
#     elixir mutation_check.exs --stale    # only check that every mutation still applies
#
# The faults are faults of the binding: arguments in the wrong order, one function wired to
# another, a name changed or a field lost between a structure and its term, a check of the
# binding removed, a call sent to the wrong scheduler. Faults of the formulas and the layouts
# themselves belong to ../../core/mutation_check.py.
#
# Every fault is run against the whole suite. What differs is how the mutant is built:
#
#   - A fault in the Rust crate is built with Cargo directly, with the command Rustler uses,
#     and the library is copied to priv/native/. The tests then run with `--no-compile`. This
#     is a few seconds a fault. Going through `mix compile` costs far more, because Rustler
#     lists every file under ../../core, its `target` directory included, each time it
#     compiles the module that loads the NIF.
#   - A fault in the Elixir sources runs plain `mix test`. Those in native.ex pay that cost.
#
# The Rust faults run first. The clean library is then built again, and the script checks that
# it is the library it started with. The last step is a plain `mix test` on the restored tree.
# It needs macOS or Linux.

defmodule MutationCheck do
  @root __DIR__
  @funcs "native/minicrypt_nif/src/funcs.rs"
  @codec "native/minicrypt_nif/src/codec.rs"
  @term "native/minicrypt_nif/src/term.rs"
  @arg "native/minicrypt_nif/src/arg.rs"
  @lib "native/minicrypt_nif/src/lib.rs"
  @layer5 "native/minicrypt_nif/src/layer5.rs"
  @core "lib/minicrypt/core.ex"
  @wire "lib/minicrypt/core/wire.ex"
  @layer5_ex "lib/minicrypt/core/layer5.ex"
  @native "lib/minicrypt/core/native.ex"

  @crate Path.join(@root, "native/minicrypt_nif")
  @library Path.join(@root, "priv/native/minicrypt_nif.so")
  @loaded Path.join(@root, "_build/test/lib/minicrypt/priv/native/minicrypt_nif.so")

  def mutations do
    [
      # ---- two arguments swapped in the NIF
      {"seal: the associated data and the plaintext are swapped", @funcs,
       ~S/bin(env, &prim::seal(arr(k, "k")?, arr(nonce, "nonce")?, aad, pt))/,
       ~S/bin(env, &prim::seal(arr(k, "k")?, arr(nonce, "nonce")?, pt, aad))/},
      {"open: the associated data and the ciphertext are swapped", @funcs,
       ~S/bytes(aad, "aad")?, bytes(ct, "ct")?)?)/, ~S/bytes(ct, "ct")?, bytes(aad, "aad")?)?)/},
      {"mac: the key and the message are swapped", @funcs, ~S/prim::mac(bytes(k, "k")?, bytes(x, "x")?)/,
       ~S/prim::mac(bytes(x, "x")?, bytes(k, "k")?)/},
      {"add1: centre_id and n are swapped", @funcs,
       ~S/uint(centre_id, "centre_id")?, arr(account_id, "account_id")?, uint(n, "n")?, bytes(preceding, "preceding")?);/,
       ~S/uint(n, "n")?, arr(account_id, "account_id")?, uint(centre_id, "centre_id")?, bytes(preceding, "preceding")?);/},
      {"t_add: the request and the response are swapped", @funcs, ~S/bytes(add_request, "add_request")?,
                bytes(add_response_without_tag2, "add_response_without_tag2")?,/,
       ~S/bytes(add_response_without_tag2, "add_response_without_tag2")?,
                bytes(add_request, "add_request")?,/},
      {"chain_after_add: account_id and enrol_id are swapped", @funcs,
       ~S/arr(account_id, "account_id")?, arr(ck_r, "ck_r")?, arr(enrol_id, "enrol_id")?, arr(s, "s")?)?;/,
       ~S/arr(enrol_id, "enrol_id")?, arr(ck_r, "ck_r")?, arr(account_id, "account_id")?, arr(s, "s")?)?;/},
      {"chain_after_add: CK_r and s are swapped", @funcs,
       ~S/arr(account_id, "account_id")?, arr(ck_r, "ck_r")?, arr(enrol_id, "enrol_id")?, arr(s, "s")?)?;/,
       ~S/arr(account_id, "account_id")?, arr(s, "s")?, arr(enrol_id, "enrol_id")?, arr(ck_r, "ck_r")?)?;/},
      {"site_activation_key: site_id and component_id are swapped", @funcs,
       ~S/uint(centre_id, "centre_id")?, arr(site_id, "site_id")?, arr(component_id, "component_id")?);/,
       ~S/uint(centre_id, "centre_id")?, arr(component_id, "component_id")?, arr(site_id, "site_id")?);/},
      {"site_chain_later: m and sk are swapped", @funcs,
       ~S/arr(site_id, "site_id")?, arr(m, "m")?, arr(component_id, "component_id")?, arr(sk, "sk")?)?;/,
       ~S/arr(site_id, "site_id")?, arr(sk, "sk")?, arr(component_id, "component_id")?, arr(m, "m")?)?;/},
      {"k_0_hybrid: the two shares are swapped", @funcs, ~S/bytes(device_share, "device_share")?,
                bytes(site_share, "site_share")?,
                arr(bind, "bind")?,/, ~S/bytes(site_share, "site_share")?,
                bytes(device_share, "device_share")?,
                arr(bind, "bind")?,/},
      {"k_0_hybrid: y_x and y_m are swapped", @funcs, ~S/arr(y_x, "y_x")?,
                arr(y_m, "y_m")?,/, ~S/arr(y_m, "y_m")?,
                arr(y_x, "y_x")?,/},
      {"k_0_hybrid: K_c and y_m are swapped", @funcs, ~S/arr(k_c, "k_c")?,
                arr(y_x, "y_x")?,
                arr(y_m, "y_m")?,/, ~S/arr(y_m, "y_m")?,
                arr(y_x, "y_x")?,
                arr(k_c, "k_c")?,/},
      {"fc_sig_message: the head and the record are swapped", @funcs,
       ~S/kdf::fc_sig_message(bytes(fc_resp_head, "fc_resp_head")?, bytes(ar, "ar")?)/,
       ~S/kdf::fc_sig_message(bytes(ar, "ar")?, bytes(fc_resp_head, "fc_resp_head")?)/},
      {"session: site_nonce and PK are swapped", @funcs,
       ~S/let keys = kdf::session(bytes(session_open, "session_open")?, arr(site_nonce, "site_nonce")?, arr(pairing_id, "pairing_id")?, arr(pk, "pk")?)?;/,
       ~S/let keys = kdf::session(bytes(session_open, "session_open")?, arr(pk, "pk")?, arr(pairing_id, "pairing_id")?, arr(site_nonce, "site_nonce")?)?;/},
      {"session_secret: site_nonce and PK are swapped", @funcs,
       ~S/let s = kdf::session_secret(bytes(session_open, "session_open")?, arr(site_nonce, "site_nonce")?, arr(pairing_id, "pairing_id")?, arr(pk, "pk")?)?;/,
       ~S/let s = kdf::session_secret(bytes(session_open, "session_open")?, arr(pk, "pk")?, arr(pairing_id, "pairing_id")?, arr(site_nonce, "site_nonce")?)?;/},
      {"accept_tag: K_acc and site_nonce are swapped", @funcs,
       ~S/kdf::accept_tag(arr(k_acc, "k_acc")?, bytes(session_open, "session_open")?, arr(site_nonce, "site_nonce")?)/,
       ~S/kdf::accept_tag(arr(site_nonce, "site_nonce")?, bytes(session_open, "session_open")?, arr(k_acc, "k_acc")?)/},
      {"refresh: the first contact and the record are swapped", @funcs,
       ~S/bytes(first_contact, "first_contact")?,
                bytes(ar, "ar")?,/, ~S/bytes(ar, "ar")?,
                bytes(first_contact, "first_contact")?,/},
      {"refresh: PK and the refresh root are swapped", @funcs, ~S/arr(pk, "pk")?,
                arr(root, "root")?,/, ~S/arr(root, "root")?,
                arr(pk, "pk")?,/},
      {"site_respond: x_secret and m are swapped", @funcs, ~S/*arr(x_secret, "x_secret")?, *arr(m, "m")?)?;/,
       ~S/*arr(m, "m")?, *arr(x_secret, "x_secret")?)?;/},
      {"verify: the message and the signature are swapped", @funcs,
       ~S/bytes(pk, "pk")?, bytes(msg, "msg")?, bytes(sig, "sig")?)/,
       ~S/bytes(pk, "pk")?, bytes(sig, "sig")?, bytes(msg, "msg")?)/},
      {"sign: the key and the message are swapped", @funcs,
       ~S/bytes(sk, "sk")?, bytes(msg, "msg")?, opt_bytes/,
       ~S/bytes(msg, "msg")?, bytes(sk, "sk")?, opt_bytes/},

      # ---- one function wired to another, or to the wrong part of a result
      {"k_req is k_resp", @funcs, ~S/bin(env, &kdf::k_req(arr(ck, "ck")?)[..])/,
       ~S/bin(env, &kdf::k_resp(arr(ck, "ck")?)[..])/},
      {"ratchet is k_req", @funcs, ~S/bin(env, &kdf::ratchet(arr(ck, "ck")?)[..])/,
       ~S/bin(env, &kdf::k_req(arr(ck, "ck")?)[..])/},
      {"act1 is act2", @funcs, ~S/bin(env, &kdf::act1(arr(ak, "ak")?, bytes(preceding, "preceding")?))/,
       ~S/bin(env, &kdf::act2(arr(ak, "ak")?, bytes(preceding, "preceding")?))/},
      {"add2 is act2", @funcs, ~S/bin(env, &kdf::add2(arr(ak, "ak")?, bytes(t_add, "t_add")?))/,
       ~S/bin(env, &kdf::act2(arr(ak, "ak")?, bytes(t_add, "t_add")?))/},
      {"chain_0 is site_chain_first", @funcs, ~S/bin(env, &kdf::chain_0(arr(s, "s")?, bytes(t, "t")?)[..])/,
       ~S/bin(env, &kdf::site_chain_first(arr(s, "s")?, bytes(t, "t")?)[..])/},
      {"site_epoch is ratchet", @funcs, ~S/bin(env, &kdf::site_epoch(arr(sc, "sc")?)[..])/,
       ~S/bin(env, &kdf::ratchet(arr(sc, "sc")?)[..])/},
      {"site_mix is k_tkt", @funcs,
       ~S/bin(env, &kdf::site_mix(arr(sc, "sc")?, arr(component_id, "component_id")?)[..])/,
       ~S/bin(env, &kdf::k_tkt(arr(sc, "sc")?, arr(component_id, "component_id")?)[..])/},
      {"k_fc_resp is k_fc_req", @funcs, ~S/bin(env, &kdf::k_fc_resp(arr(k_0, "k_0")?)[..])/,
       ~S/bin(env, &kdf::k_fc_req(arr(k_0, "k_0")?)[..])/},
      {"refresh_root is k_fc_req", @funcs, ~S/bin(env, &kdf::refresh_root(arr(k_c, "k_c")?)[..])/,
       ~S/bin(env, &kdf::k_fc_req(arr(k_c, "k_c")?)[..])/},
      {"tls_psk is wg_psk", @funcs, ~S/bin(env, &kdf::tls_psk(arr(pk, "pk")?)[..])/,
       ~S/bin(env, &kdf::wg_psk(arr(pk, "pk")?)[..])/},
      {"cert_id is the first 16 bytes of H", @funcs,
       ~S/bin(env, &kdf::cert_id(bytes(certificate, "certificate")?))/,
       ~S/bin(env, &prim::h(bytes(certificate, "certificate")?)[..16])/},
      {"identity_hash is introducer_id", @funcs,
       ~S/bin(env, &kdf::identity_hash(uint(sig_alg, "sig_alg")?, bytes(public_key, "public_key")?))/,
       ~S/bin(env, &kdf::introducer_id(uint(sig_alg, "sig_alg")?, bytes(public_key, "public_key")?))/},
      {"half_hash is the second half of H", @funcs, ~S/bin(env, &kdf::half_hash(bytes(x, "x")?))/,
       ~S/bin(env, &prim::h(bytes(x, "x")?)[32..])/},
      {"session keys: k_d2s and k_s2d are exchanged", @funcs,
       ~S/("k_d2s", &s.k_d2s[..]), ("k_s2d", &s.k_s2d[..])/,
       ~S/("k_d2s", &s.k_s2d[..]), ("k_s2d", &s.k_d2s[..])/},
      {"session keys: cb is k_acc", @funcs, ~S/("cb", &s.cb[..])/, ~S/("cb", &s.k_acc[..])/},
      {"sig_keygen: the two keys are exchanged", @funcs,
       ~S/("signing_key", &signing_key[..]), ("public_key", &public_key)/,
       ~S/("signing_key", &public_key), ("public_key", &signing_key[..])/},
      {"site_respond: y_x and y_m are exchanged", @funcs,
       ~S/("site_share", &site_share), ("y_x", &out.y_x[..]), ("y_m", &out.y_m[..])/,
       ~S/("site_share", &site_share), ("y_x", &out.y_m[..]), ("y_m", &out.y_x[..])/},
      {"device_finish: y_m is y_x", @funcs,
       ~S/return bin_map(env, &[("y_x", &out.y_x[..]), ("y_m", &out.y_m[..])]);/,
       ~S/return bin_map(env, &[("y_x", &out.y_x[..]), ("y_m", &out.y_x[..])]);/},
      {"combine: the inputs are taken in reverse", @funcs,
       ~S/bin(env, &prim::combine(bytes(ctx, "ctx")?, &read)?[..])/,
       ~S/bin(env, &prim::combine(bytes(ctx, "ctx")?, &read.into_iter().rev().collect::<Vec<_>>())?[..])/},
      {"pair_context: hybrid_flag and kex_bit are exchanged", @funcs, ~S/hybrid_flag: c.hybrid_flag,
                kex_bit: c.kex_bit,/, ~S/hybrid_flag: c.kex_bit,
                kex_bit: c.hybrid_flag,/},
      {"pair_context: profile and mode are exchanged", @funcs, ~S/profile: c.profile,
                mode: c.mode,/, ~S/profile: c.mode,
                mode: c.profile,/},

      # ---- a check of the binding removed
      {"derive returns 32 bytes whatever the length", @funcs, ~S/bin(env, &full[..len])/,
       ~S/bin(env, &full[..32])/},
      {"derive takes a length of 0", @funcs, ~S/if !(1..=64).contains(&len) {/,
       ~S/if !(0..=64).contains(&len) {/},
      {"derive takes a length of 65", @funcs, ~S/if !(1..=64).contains(&len) {/,
       ~S/if !(1..=65).contains(&len) {/},
      {"label takes an empty string", @funcs, ~S/text.is_ascii() && !text.is_empty() && text.len() <= 255/,
       ~S/text.is_ascii() && text.len() <= 255/},
      {"label takes 256 bytes", @funcs, ~S/text.is_ascii() && !text.is_empty() && text.len() <= 255/,
       ~S/text.is_ascii() && !text.is_empty() && text.len() <= 256/},
      {"label takes bytes that are not ASCII", @funcs,
       ~S/text.is_ascii() && !text.is_empty() && text.len() <= 255/,
       ~S/!text.is_empty() && text.len() <= 255/},
      {"pair_context takes more centres than its count can hold", @funcs, ~S/if c.centre_ids.len() > 255 {/,
       ~S/if false {/},
      {"sign leaves out the randomness it was given", @funcs, ~S/opt_bytes(opt_rand, "opt_rand")?)?)/,
       ~S/opt_bytes(opt_rand, "opt_rand")?.and(None))?)/},
      {"verify does not look at the result", @funcs, ~S/bytes(sig, "sig")?)?;
            Reply::Done/, ~S/bytes(sig, "sig")?).ok();
            Reply::Done/},
      {"ct_eq compares the lengths alone", @funcs,
       ~S/prim::ct_eq(bytes(x, "a")?, bytes(y, "b")?).encode(env)/,
       ~S/(bytes(x, "a")?.len() == bytes(y, "b")?.len()).encode(env)/},
      {"a call takes more arguments than it has", @arg, ~S/<[Term; N]>::try_from(args).map_err(/,
       ~S/<[Term; N]>::try_from(args.get(..N).unwrap_or(args)).map_err(/},
      {"randomness that is not a binary is taken as none", @arg, ~S/Err(_) => bad(what, "a binary or nil"),/,
       ~S/Err(_) => Ok(None),/},
      {"anything that is not true is false", @arg, ~S/Ok("false") => Ok(false),
        _ => bad(what, "true or false"),/, ~S/_ => Ok(false),/},
      {"an integer wider than its field is cut to fit", @arg,
       ~S/t.decode::<u64>().ok().and_then(|v| T::try_from(v).ok())/,
       ~S/t.decode::<u64>().ok().and_then(|v| T::try_from(v & 0xFFFF).ok())/},
      {"a map may hold keys its structure does not have", @term, ~S/        if self.found != self.size {
            return Err(self.stray_key());
        }
/, ""},
      {"an improper list is read as its proper part", @term, ~S/let (head, tail) = t.list_get_cell().ok()?;/,
       ~S/let Ok((head, tail)) = t.list_get_cell() else { return Some(out) };/},
      {"a u8 that does not fit is cut to fit", @term,
       ~S/fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u64(self.uint()?)/,
       ~S/fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u8(self.uint()? as u8)/},
      {"a first contact response is read as hybrid whatever was asked", @codec,
       ~S/FirstContactResponse::decode(bytes(b, "bytes")?, boolean(hybrid, "hybrid")?)?/,
       ~S/FirstContactResponse::decode(bytes(b, "bytes")?, boolean(hybrid, "hybrid").is_ok())?/},

      # ---- a name changed or a field lost between a structure and its term
      {"bytes are written as hex", @term, ~S/type SerializeStructVariant = Impossible<Term<'a>, Error>;

    fn is_human_readable(&self) -> bool {
        false/, ~S/type SerializeStructVariant = Impossible<Term<'a>, Error>;

    fn is_human_readable(&self) -> bool {
        true/},
      {"bytes are read as hex", @term, ~S|    type Error = Error;

    fn is_human_readable(&self) -> bool {
        false
    }

    // serde's own visitors|, ~S|    type Error = Error;

    fn is_human_readable(&self) -> bool {
        true
    }

    // serde's own visitors|},
      {"a name is written as a binary and not as an atom", @term,
       ~S/    Atom::from_str(env, name).map(|a| a.to_term(env)).map_err(|_| Error(format!("{name} is not an atom")))/,
       ~S/    Ok(binary(env, name.as_bytes()))/},
      {"tag2 is left out of every term", @term, ~S/        self.keys.push(atom(self.ser.env, key)?);/,
       ~S/        if key == "tag2" {
            return Ok(());
        }
        self.keys.push(atom(self.ser.env, key)?);/},
      {"sealed is not looked for in a map", @term, ~S/            let name = self.fields[self.next];
            self.next += 1;/, ~S/            let name = self.fields[self.next];
            self.next += 1;
            if name == "sealed" {
                continue;
            }/},
      {"the issue record of a request is named record", @codec, ~S/    #[serde(rename = "IssueRecord")]
    record: IssueRecord,
    issue_sig: Blob,
    seeds: Vec<B32>,/, ~S/    record: IssueRecord,
    issue_sig: Blob,
    seeds: Vec<B32>,/},
      {"the R of an add response is named r", @codec, ~S/    #[serde(rename = "R")]
/, ""},
      {"the tag1 of an add request is named tag", @codec, ~S/    observed_kex: u8,
    tag1: B32,
}/, ~S/    observed_kex: u8,
    #[serde(rename = "tag")]
    tag1: B32,
}/},
      {"the centre_ids of a pair context are named centres", @funcs, ~S/    centre_ids: Vec<u16>,
    tickets: Blob,/, ~S/    #[serde(rename = "centres")]
    centre_ids: Vec<u16>,
    tickets: Blob,/},
      {"a ticket request is written as tickets", @codec,
       ~S/tagged(env, "ticket", &TicketRequest { site_id, bind })/,
       ~S/tagged(env, "tickets", &TicketRequest { site_id, bind })/},
      {"a retire request is read as a ping", @codec, ~S/let Empty {} = from_term(fields)?;
            Request::Retire/, ~S/let Empty {} = from_term(fields)?;
            Request::Ping/},
      {"an issue response is written as a fetch", @codec,
       ~S/tagged(env, "issue", &IssueResponse { accepted })/,
       ~S/tagged(env, "fetch", &IssueResponse { accepted })/},
      {"a relay response is read with its two fields exchanged", @codec,
       ~S/let RelaySiteComponentResponse { component_id, sk } = from_term(fields)?;
            Response::RelaySiteComponent { component_id, sk }/,
       ~S/let RelaySiteComponentResponse { component_id, sk } = from_term::<RelaySiteComponentResponse>(fields)?;
            Response::RelaySiteComponent { component_id: wire::Bytes(sk.0[..16].try_into().unwrap()), sk: wire::Bytes([component_id.0, component_id.0].concat().try_into().unwrap()) }/},
      {"a close record is written as data", @codec,
       ~S/RecordContent::Close => tagged(env, "close", &Empty {}),/,
       ~S/RecordContent::Close => tagged(env, "data", &Empty {}),/},
      {"a state record is read as an advance", @codec,
       ~S/let StateContent { generation, sid } = from_term(fields)?;
            RecordContent::State { generation, sid }/,
       ~S/let StateContent { generation, sid: _ } = from_term(fields)?;
            RecordContent::Advance { base: generation }/},
      {"the response of a status that is not zero is an empty one and not nil", @codec,
       ~S/        None => Ok(atom(env, "nil")?),/,
       ~S/        None => optional_response(env, Some(Response::Empty)),/},
      {"session_open is the structure SessionAccept", @codec, ~S/"session_open" => SessionOpen,/,
       ~S/"session_open" => SessionAccept,/},
      {"ticket_response is the structure TicketBody", @codec, ~S/"ticket_response" => TicketResponse,/,
       ~S/"ticket_response" => TicketBody,/},
      {"request_body is the structure ResponseBody", @codec, ~S/"request_body" => RequestBody,/,
       ~S/"request_body" => ResponseBody,/},
      {"the types of the two exchange messages are exchanged in the table of headers", @codec,
       ~S/("exchange_request", ty::EXCHANGE_REQUEST),
    ("exchange_response", ty::EXCHANGE_RESPONSE),/, ~S/("exchange_request", ty::EXCHANGE_RESPONSE),
    ("exchange_response", ty::EXCHANGE_REQUEST),/},
      {"a psk identity has the header of a record", @codec, ~S/("psk_identity", ty::PSK_IDENTITY),/,
       ~S/("psk_identity", ty::RECORD),/},
      {"exchange_head: the two types are exchanged", @codec, ~S/"exchange_request" => ty::EXCHANGE_REQUEST,
                "exchange_response" => ty::EXCHANGE_RESPONSE,/,
       ~S/"exchange_request" => ty::EXCHANGE_RESPONSE,
                "exchange_response" => ty::EXCHANGE_REQUEST,/},
      {"before_tag of a site activate request stops at site_auth", @codec,
       ~S/"site_activate_request" => bin(env, &from_term::<SiteActivateRequest>(fields)?.before_tag()),/,
       ~S/"site_activate_request" => bin(env, &from_term::<SiteActivateRequest>(fields)?.before_site_auth()),/},
      {"before_site_auth runs on to tag1", @codec,
       ~S/bin(env, &from_term::<SiteActivateRequest>(fields)?.before_site_auth())/,
       ~S/bin(env, &from_term::<SiteActivateRequest>(fields)?.before_tag())/},
      {"before_tag of an activate response is the whole response", @codec,
       ~S/"activate_response" => bin(env, &from_term::<ActivateResponse>(fields)?.before_tag()),/,
       ~S/"activate_response" => bin(env, &from_term::<ActivateResponse>(fields)?.to_bytes_unchecked()),/},
      {"before_signature is the whole request", @codec,
       ~S/bin(env, &from_term::<SiteComponentRequest>(fields)?.before_signature())/,
       ~S/bin(env, &from_term::<SiteComponentRequest>(fields)?.to_bytes_unchecked())/},
      {"tickets_bytes is the head", @codec, ~S/bin(env, &from_term::<FirstContact>(fields)?.tickets_bytes())/,
       ~S/bin(env, &from_term::<FirstContact>(fields)?.head())/},
      {"the head of a first contact is the whole message", @codec,
       ~S/"first_contact" => bin(env, &from_term::<FirstContact>(fields)?.head()),/,
       ~S/"first_contact" => bin(env, &from_term::<FirstContact>(fields)?.to_bytes_unchecked()),/},
      {"centre_ids are in reverse", @codec, ~S/.centre_ids().into_iter().map(u64::from).collect();/,
       ~S/.centre_ids().into_iter().rev().map(u64::from).collect();/},
      {"sig_len is sig_pk_len", @codec, ~S/(wire::sig_len(uint(sig_alg, "sig_alg")?)? as u64)/,
       ~S/(wire::sig_pk_len(uint(sig_alg, "sig_alg")?)? as u64)/},
      {"req_type is one too many", @codec, ~S/u64::from(request_from_term(request)?.req_type()).encode(env)/,
       ~S/(u64::from(request_from_term(request)?.req_type()) + 1).encode(env)/},

      # ---- layer 5: the tree
      {"node_hash: left and right are swapped", @layer5,
       ~S/l5::node_hash(arr(left, "left")?, arr(right, "right")?)/,
       ~S/l5::node_hash(arr(right, "right")?, arr(left, "left")?)/},
      {"root: the hashes are taken in reverse", @layer5,
       ~S/bin(env, &l5::root(&hashes(leaf_hashes, "hashes")?)?)/,
       ~S/bin(env, &l5::root(&hashes(leaf_hashes, "hashes")?.into_iter().rev().collect::<Vec<_>>())?)/},
      {"path: the path is given highest first", @layer5,
       ~S/hash_list(env, &l5::path(&hashes(leaf_hashes, "hashes")?, uint(index, "index")?)?)/,
       ~S/hash_list(env, &l5::path(&hashes(leaf_hashes, "hashes")?, uint(index, "index")?)?.into_iter().rev().collect::<Vec<_>>())/},
      {"path_len: index and n are swapped", @layer5, ~S/l5::path_len(uint(index, "index")?, uint(n, "n")?)?/,
       ~S/l5::path_len(uint(n, "n")?, uint(index, "index")?)?/},
      {"root_from_path: index and n are swapped", @layer5,
       ~S/l5::root_from_path(arr(leaf, "leaf")?, uint(index, "index")?, uint(n, "n")?, &hashes(path, "path")?)?/,
       ~S/l5::root_from_path(arr(leaf, "leaf")?, uint(n, "n")?, uint(index, "index")?, &hashes(path, "path")?)?/},
      {"root_from_path: the path is taken highest first", @layer5,
       ~S/l5::root_from_path(arr(leaf, "leaf")?, uint(index, "index")?, uint(n, "n")?, &hashes(path, "path")?)?/,
       ~S/l5::root_from_path(arr(leaf, "leaf")?, uint(index, "index")?, uint(n, "n")?, &hashes(path, "path")?.into_iter().rev().collect::<Vec<_>>())?/},
      {"first_leaf is the last leaf", @layer5, ~S/value(env, &Leaf::first())/, ~S/value(env, &Leaf::last())/},
      {"last_leaf is the first leaf", @layer5, ~S/value(env, &Leaf::last())/, ~S/value(env, &Leaf::first())/},
      {"leaves_hashes are in reverse", @layer5, ~S/hash_list(env, &from_term::<Leaves>(leaves)?.hashes())/,
       ~S/hash_list(env, &from_term::<Leaves>(leaves)?.hashes().into_iter().rev().collect::<Vec<_>>())/},
      {"leaves_root is the root of the leaves without the last", @layer5,
       ~S/bin(env, &from_term::<Leaves>(leaves)?.root()?)/,
       ~S/bin(env, &l5::root(from_term::<Leaves>(leaves)?.hashes().split_last().map(|x| x.1).unwrap_or(&[]))?)/},
      {"proof_leaf_root takes the leaf's index for n", @layer5, ~S/let [proof_leaf, n] = take(a)?;
            bin(env, &from_term::<ProofLeaf>(proof_leaf)?.root(uint(n, "n")?)?)/,
       ~S/let [proof_leaf, n] = take(a)?;
            let shown = from_term::<ProofLeaf>(proof_leaf)?;
            bin(env, &shown.root(uint::<u32>(n, "n")?.min(shown.index + 1))?)/},

      # ---- layer 5: one function or method wired to another
      {"manifest_signed is policy_signed", @layer5, ~S/l5::manifest_signed(bytes(manifest, "manifest")?)/,
       ~S/l5::policy_signed(bytes(manifest, "manifest")?)/},
      {"policy_signed is manifest_signed", @layer5, ~S/l5::policy_signed(bytes(table, "table")?)/,
       ~S/l5::manifest_signed(bytes(table, "table")?)/},
      {"snapshot_signed is site_record_signed", @layer5,
       ~S/l5::snapshot_signed(bytes(snapshot, "snapshot")?)/,
       ~S/l5::site_record_signed(bytes(snapshot, "snapshot")?)/},
      {"site_record_signed is snapshot_signed", @layer5, ~S/l5::site_record_signed(bytes(record, "record")?)/,
       ~S/l5::snapshot_signed(bytes(record, "record")?)/},
      {"online_cert_signed is operator_signed", @layer5,
       ~S/l5::online_cert_signed(bytes(first_71, "first_71")?)/,
       ~S/l5::operator_signed(bytes(first_71, "first_71")?)/},
      {"operator_signed is withdraw_signed", @layer5, ~S/l5::operator_signed(bytes(first_56, "first_56")?)/,
       ~S/l5::withdraw_signed(bytes(first_56, "first_56")?)/},
      {"withdraw_signed is online_cert_signed", @layer5,
       ~S/l5::withdraw_signed(bytes(first_126, "first_126")?)/,
       ~S/l5::online_cert_signed(bytes(first_126, "first_126")?)/},
      {"witness_signed is snapshot_signed, with no manifest", @layer5,
       ~S/l5::witness_signed(arr(manifest_hash, "manifest_hash")?, bytes(snapshot, "snapshot")?)/,
       ~S/l5::snapshot_signed(bytes(snapshot, "snapshot")?)/},
      {"seal_signed: the manifest hash and the head are swapped", @layer5,
       ~S/l5::seal_signed(arr(manifest_hash, "manifest_hash")?, uint(centre_id, "centre_id")?, uint(seq, "seq")?, arr(head, "head")?, bytes(more, "more")?);/,
       ~S/l5::seal_signed(arr(head, "head")?, uint(centre_id, "centre_id")?, uint(seq, "seq")?, arr(manifest_hash, "manifest_hash")?, bytes(more, "more")?);/},
      {"seal_signed: centre_id and seq are swapped", @layer5,
       ~S/l5::seal_signed(arr(manifest_hash, "manifest_hash")?, uint(centre_id, "centre_id")?, uint(seq, "seq")?, arr(head, "head")?, bytes(more, "more")?);/,
       ~S/l5::seal_signed(arr(manifest_hash, "manifest_hash")?, uint(seq, "seq")?, uint(centre_id, "centre_id")?, arr(head, "head")?, bytes(more, "more")?);/},
      {"the hash of a manifest is its signed message", @layer5,
       ~S/"manifest" => bin(env, &from_term::<Manifest>(fields)?.hash()),/,
       ~S/"manifest" => bin(env, &from_term::<Manifest>(fields)?.signed_message()),/},
      {"the hash of a site record is its identity_hash", @layer5,
       ~S/"site_record" => bin(env, &from_term::<SiteRecord>(fields)?.hash()),/,
       ~S/"site_record" => bin(env, &from_term::<SiteRecord>(fields)?.identity_hash()),/},
      {"the hash of a snapshot is taken after its header", @layer5,
       ~S/"snapshot" => bin(env, &from_term::<Snapshot>(fields)?.hash()),/,
       ~S/"snapshot" => bin(env, &minicrypt_core::prim::h(&minicrypt_core::structs::Wire::to_bytes_unchecked(&from_term::<Snapshot>(fields)?)[6..])),/},
      {"the signed message of a snapshot is its hash", @layer5,
       ~S/"snapshot" => bin(env, &from_term::<Snapshot>(fields)?.signed_message()),/,
       ~S/"snapshot" => bin(env, &from_term::<Snapshot>(fields)?.hash()),/},
      {"the signed message of a policy table has the label of a manifest", @layer5,
       ~S/"policy_table" => bin(env, &from_term::<PolicyTable>(fields)?.signed_message()),/,
       ~S/"policy_table" => bin(env, &l5::manifest_signed(&minicrypt_core::structs::Wire::to_bytes_unchecked(&from_term::<PolicyTable>(fields)?))),/},
      {"the signed message of a grant is the bytes before its signature", @layer5,
       ~S/"operator_grant" => bin(env, &from_term::<OperatorGrant>(fields)?.signed_message()),/,
       ~S/"operator_grant" => bin(env, &from_term::<OperatorGrant>(fields)?.before_signature()),/},
      {"the signed message of a certificate covers its signature", @layer5,
       ~S/"online_key_cert" => bin(env, &from_term::<OnlineKeyCert>(fields)?.signed_message()),/,
       ~S/"online_key_cert" => bin(env, &l5::online_cert_signed(&minicrypt_core::structs::Wire::to_bytes_unchecked(&from_term::<OnlineKeyCert>(fields)?))),/},
      {"the signed message of a seal is under the seal's own head", @layer5,
       ~S/"witness_seal" => bin(env, &from_term::<WitnessSeal>(fields)?.signed_message(arr(manifest_hash, "manifest_hash")?)),/,
       ~S/"witness_seal" => {
                    let seal = from_term::<WitnessSeal>(fields)?;
                    arr::<64>(manifest_hash, "manifest_hash")?;
                    bin(env, &seal.signed_message(&seal.head.0))
                }/},
      {"witness_message is the snapshot's own signed message", @layer5,
       ~S/bin(env, &from_term::<Snapshot>(snapshot)?.witness_message(arr(manifest_hash, "manifest_hash")?))/,
       ~S/bin(env, &from_term::<Snapshot>(snapshot)?.signed_message())/},
      {"before_signature of a certificate is all of its bytes", @layer5,
       ~S/"online_key_cert" => bin(env, &from_term::<OnlineKeyCert>(fields)?.before_signature()),/,
       ~S/"online_key_cert" => bin(env, &minicrypt_core::structs::Wire::to_bytes_unchecked(&from_term::<OnlineKeyCert>(fields)?)),/},
      {"before_signature of a grant is all of its bytes", @layer5,
       ~S/"operator_grant" => bin(env, &from_term::<OperatorGrant>(fields)?.before_signature()),/,
       ~S/"operator_grant" => bin(env, &minicrypt_core::structs::Wire::to_bytes_unchecked(&from_term::<OperatorGrant>(fields)?)),/},
      {"before_signature of a withdrawal is its signed message", @layer5,
       ~S/"withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.before_signature()),/,
       ~S/"withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.signed_message()),/},
      {"the cert_id of a certificate leaves its signature out", @layer5,
       ~S/bin(env, &from_term::<OnlineKeyCert>(fields)?.cert_id())/,
       ~S/bin(env, &minicrypt_core::kdf::cert_id(&from_term::<OnlineKeyCert>(fields)?.before_signature()))/},
      {"the identity_hash of a withdrawal is its pending", @layer5,
       ~S/"withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.identity_hash()),/,
       ~S/"withdrawal" => bin(env, &from_term::<Withdrawal>(fields)?.pending.0),/},
      {"the identity_hash of a site record is taken with sig_alg 1 whatever the record says", @layer5,
       ~S/"site_record" => bin(env, &from_term::<SiteRecord>(fields)?.identity_hash()),/,
       ~S/"site_record" => bin(env, &minicrypt_core::kdf::identity_hash(1, &from_term::<SiteRecord>(fields)?.identity.0)),/},
      {"site_id_of is the first 16 bytes of H", @funcs, ~S/bin(env, &kdf::site_id_of(bytes(name, "name")?))/,
       ~S/bin(env, &prim::h(bytes(name, "name")?)[..16])/},
      {"the functions of layer 5 are not reached", @funcs, ~S/_ => return layer5::call(env, f, a),/,
       ~S/_ => return crate::codec::call(env, f, a),/},

      # ---- layer 5: signing and verifying
      {"layer 5's sign: the key and the message are swapped", @layer5,
       ~S/l5::sign(bytes(sk, "sk")?, bytes(message, "message")?, opt_bytes/,
       ~S/l5::sign(bytes(message, "message")?, bytes(sk, "sk")?, opt_bytes/},
      {"layer 5's sign leaves out the randomness it was given", @layer5,
       ~S/opt_bytes(opt_rand, "opt_rand")?)?.0)/, ~S/opt_bytes(opt_rand, "opt_rand")?.and(None))?.0)/},
      {"layer 5's verify: the message and the signature are swapped", @layer5,
       ~S/l5::verify(arr(key, "key")?, bytes(message, "message")?, bytes(signature, "signature")?)?;/,
       ~S/l5::verify(arr(key, "key")?, bytes(signature, "signature")?, bytes(message, "message")?)?;/},
      {"layer 5's verify does not look at the result", @layer5, ~S/bytes(signature, "signature")?)?;
            Ok(Reply::Done)/, ~S/bytes(signature, "signature")?).ok();
            Ok(Reply::Done)/},
      {"what makes no tree is reported as malformed", @lib,
       ~S/Fail::Core(Error::Tree(why)) => (atoms::tree(), *why).encode(env),/,
       ~S/Fail::Core(Error::Tree(why)) => (atoms::malformed(), *why).encode(env),/},

      # ---- layer 5 and Draft 0.8 in the codec
      {"the types of a manifest and a policy table are exchanged in the table of headers", @codec,
       ~S/("manifest", ty::MANIFEST),
    ("policy_table", ty::POLICY_TABLE),/, ~S/("manifest", ty::POLICY_TABLE),
    ("policy_table", ty::MANIFEST),/},
      {"a witness seal has the header of a witness signature", @codec,
       ~S/("witness_seal", ty::WITNESS_SEAL),/, ~S/("witness_seal", ty::WITNESS_SIGNATURE),/},
      {"the types of the two governance messages are exchanged in the table of headers", @codec,
       ~S/("manifest_message", ty::MANIFEST_MESSAGE),
    ("policy_message", ty::POLICY_MESSAGE),/, ~S/("manifest_message", ty::POLICY_MESSAGE),
    ("policy_message", ty::MANIFEST_MESSAGE),/},
      {"a site answer has the header of a signed record", @codec, ~S/("site_answer", ty::SITE_ANSWER),/,
       ~S/("site_answer", ty::SIGNED_RECORD),/},
      {"online_key_cert is the structure OperatorGrant", @codec, ~S/"online_key_cert" => OnlineKeyCert,/,
       ~S/"online_key_cert" => OperatorGrant,/},
      {"snapshot_message is the structure WitnessRequest", @codec, ~S/"snapshot_message" => SnapshotMessage,/,
       ~S/"snapshot_message" => WitnessRequest,/},
      {"proof_leaf is the structure Leaf", @codec, ~S/"proof_leaf" => ProofLeaf,/, ~S/"proof_leaf" => Leaf,/},
      {"seal_more is the structure SiteEntry", @codec, ~S/"seal_more" => SealMore,/,
       ~S/"seal_more" => SiteEntry,/},
      {"site_registration is the structure SignedRecord", @codec,
       ~S/"site_registration" => SiteRegistration,/, ~S/"site_registration" => SignedRecord,/},
      {"policy_message is the structure ManifestMessage", @codec, ~S/"policy_message" => PolicyMessage,/,
       ~S/"policy_message" => ManifestMessage,/},
      {"a present grant request is written as a fetch", @codec,
       ~S/Request::PresentGrant(grant) => tagged(env, "present_grant", &*grant),/,
       ~S/Request::PresentGrant(grant) => tagged(env, "fetch", &*grant),/},
      {"a present grant request is read as a retire", @codec,
       ~S/"present_grant" => Request::PresentGrant(Box::new(from_term(fields)?)),/, ~S/"present_grant" => {
            from_term::<OperatorGrant>(fields)?;
            Request::Retire
        }/},
      {"a fetched policy table is named a manifest message", @codec,
       ~S/Fetched::Policy(x) => tagged(env, "policy_message", &*x),/,
       ~S/Fetched::Policy(x) => tagged(env, "manifest_message", &*x),/},
      {"a fetched snapshot is named a shown snapshot", @codec,
       ~S/Fetched::Snapshot(x) => tagged(env, "snapshot_message", &*x),/,
       ~S/Fetched::Snapshot(x) => tagged(env, "shown_snapshot", &*x),/},
      {"a fetched certificate is given without its name", @codec,
       ~S/Fetched::OnlineKeyCert(x) => tagged(env, "online_key_cert", &*x),/,
       ~S/Fetched::OnlineKeyCert(x) => value(env, &*x),/},
      {"fetched reads kind 3 whatever was asked", @codec,
       ~S/Fetched::read(uint(kind, "kind")?, bytes(data, "data")?)?/,
       ~S/Fetched::read(uint::<u8>(kind, "kind")?.clamp(3, 3), bytes(data, "data")?)?/},
      {"the entries of a QR payload are taken as seeds where the first has a t", @codec,
       ~S/Some((entry, _)) => entry.map_get(atom(env, "t")?).is_ok(),/,
       ~S/Some((entry, _)) => entry.map_get(atom(env, "t")?).is_err(),/},
      {"the entries of a QR payload are always taken as seeds", @codec,
       ~S/Some((entry, _)) => entry.map_get(atom(env, "t")?).is_ok(),/, ~S/Some((_, _)) => false,/},
      {"the entries of a QR payload are looked for under entries", @codec, ~S/    centres: Vec<T>,
}/, ~S/    #[serde(rename = "entries")]
    centres: Vec<T>,
}/},
      {"qr_payload_to_text gives the bytes", @codec,
       ~S/bin(env, qr_payload_from_term(fields)?.to_text()?.as_bytes())/,
       ~S/bin(env, &qr_payload_from_term(fields)?.encode()?)/},
      {"qr_payload_from_text reads the text as the bytes", @codec,
       ~S/Ok(text) => value(env, &QrPayload::from_text(text)?),/,
       ~S/Ok(text) => decode_as::<QrPayload>(env, text.as_bytes()),/},
      {"text that is not UTF-8 is reported as a bad argument", @codec,
       ~S/Err(_) => Err(Fail::Core(Error::Malformed("text that is not base64url without padding"))),/,
       ~S/Err(_) => Err(Fail::Arg("text: expected UTF-8".into())),/},

      # ---- errors
      {"a signature that fails is reported as :kex", @lib,
       ~S/Fail::Core(Error::Signature) => atoms::signature().encode(env),/,
       ~S/Fail::Core(Error::Signature) => atoms::kex().encode(env),/},
      {"an object that does not open is reported as :kex", @lib,
       ~S/Fail::Core(Error::Open) => atoms::open().encode(env),/,
       ~S/Fail::Core(Error::Open) => atoms::kex().encode(env),/},
      {"a refusal of the key exchange is reported as :open", @lib,
       ~S/Fail::Core(Error::Kex) => atoms::kex().encode(env),/,
       ~S/Fail::Core(Error::Kex) => atoms::open().encode(env),/},
      {"what a decoder refuses is reported as a bad argument", @lib,
       ~S/Fail::Core(Error::Malformed(why)) => (atoms::malformed(), *why).encode(env),/,
       ~S/Fail::Core(Error::Malformed(why)) => (atoms::bad_arg(), *why).encode(env),/},
      {"what the combiner refuses is reported as malformed", @lib,
       ~S/Fail::Core(Error::Combine(why)) => (atoms::combine(), *why).encode(env),/,
       ~S/Fail::Core(Error::Combine(why)) => (atoms::malformed(), *why).encode(env),/},
      {"a bad argument is reported as malformed", @lib,
       ~S/Fail::Arg(why) => (atoms::bad_arg(), why.as_str()).encode(env),/,
       ~S/Fail::Arg(why) => (atoms::malformed(), why.as_str()).encode(env),/},

      # ---- schedulers
      {"call_dirty runs on a normal scheduler", @lib, ~S/#[rustler::nif(schedule = "DirtyCpu")]/,
       ~S/#[rustler::nif]/},
      {"signing is not sent to a dirty scheduler", @native,
       ~S/[:device_start, :site_respond, :device_finish, :sig_keygen, :sign, :verify]/,
       ~S/[:device_start, :site_respond, :device_finish, :sig_keygen, :verify]/},
      {"the key exchange is not sent to a dirty scheduler", @native,
       ~S/[:device_start, :site_respond, :device_finish, :sig_keygen, :sign, :verify]/,
       ~S/[:sig_keygen, :sign, :verify]/},
      {"layer 5's signing is not sent to a dirty scheduler", @native, ~S/[:layer5_sign, :layer5_verify]/,
       ~S/[:layer5_verify]/},
      {"layer 5's verifying is not sent to a dirty scheduler", @native, ~S/[:layer5_sign, :layer5_verify]/,
       ~S/[:layer5_sign]/},
      {"a large call is not sent to a dirty scheduler", @native,
       ~S/fun in @always_dirty or weight(args) > @dirty_over/, ~S/fun in @always_dirty/},
      {"run always takes the normal entry point", @native,
       ~S/if dirty?(fun, args), do: call_dirty(fun, args), else: call(fun, args)/, ~S/call(fun, args)/},
      {"the size that sends a call to a dirty scheduler is 1 GiB", @native, ~S/@dirty_over 65_536/,
       ~S/@dirty_over 1_073_741_824/},
      {"the bytes inside a map are not counted", @native,
       ~S/  defp weight(m) when is_map(m), do: :maps.fold(fn _, v, sum -> sum + weight(v) end, 0, m)
/, ""},
      {"the bytes inside a tuple are not counted", @native,
       ~S/  defp weight(t) when is_tuple(t), do: weight(Tuple.to_list(t))
/, ""},

      # ---- the Elixir side
      {"Core.k_resp calls k_req", @core, ~S/def k_resp(ck), do: Native.run(:k_resp, [ck])/,
       ~S/def k_resp(ck), do: Native.run(:k_req, [ck])/},
      {"Core.tls_psk calls wg_psk", @core, ~S/def tls_psk(pk), do: Native.run(:tls_psk, [pk])/,
       ~S/def tls_psk(pk), do: Native.run(:wg_psk, [pk])/},
      {"Core.site_epoch calls ratchet", @core, ~S/def site_epoch(sc), do: Native.run(:site_epoch, [sc])/,
       ~S/def site_epoch(sc), do: Native.run(:ratchet, [sc])/},
      {"Core.act1 passes its arguments swapped", @core, ~S/Native.run(:act1, [ak, preceding])/,
       ~S/Native.run(:act1, [preceding, ak])/},
      {"Core.open passes the associated data and the ciphertext swapped", @core,
       ~S/Native.run(:open, [k, nonce, aad, ct])/, ~S/Native.run(:open, [k, nonce, ct, aad])/},
      {"Core.advance passes PK and pairing_id swapped", @core,
       ~S/Native.run(:advance, [pk, pairing_id, next])/, ~S/Native.run(:advance, [pairing_id, pk, next])/},
      {"Core.session_secret calls session", @core,
       ~S/Native.run(:session_secret, [session_open, site_nonce, pairing_id, pk])/,
       ~S/Native.run(:session, [session_open, site_nonce, pairing_id, pk])/},
      {"Wire.response_from_body reads a payload", @wire,
       ~S/Native.run(:response_from_body, [req_type, body])/,
       ~S/Native.run(:response_from_payload, [req_type, body])/},
      {"Wire.request_to_body writes a payload", @wire, ~S/Native.run(:request_to_body, [request])/,
       ~S/Native.run(:request_to_payload, [request])/},
      {"Wire.before_site_auth calls before_signature", @wire,
       ~S/Native.run(:before_site_auth, [site_activate_request])/,
       ~S/Native.run(:before_signature, [site_activate_request])/},

      # ---- the Elixir side of layer 5 and of Draft 0.8
      {"Core.site_id_of calls site_id", @core, ~S/Native.run(:site_id_of, [name])/,
       ~S/Native.run(:site_id, [name])/},
      {"Wire.qr_payload_to_text encodes", @wire, ~S/Native.run(:qr_payload_to_text, [qr_payload])/,
       ~S/Native.run(:encode, [:qr_payload, qr_payload])/},
      {"Wire.qr_payload_from_text decodes its text as bytes", @wire,
       ~S/Native.run(:qr_payload_from_text, [text])/, ~S/Native.run(:decode, [:qr_payload, text])/},
      {"Wire.fetched reads a structure by a name", @wire, ~S/Native.run(:fetched, [kind, data])/,
       ~S/Native.run(:decode, [elem({nil, :fetched_issue, :online_key_cert, :site_answer, :policy_message, :snapshot_message, :manifest_message}, kind), data])/},
      {"Layer5.node_hash passes its arguments swapped", @layer5_ex, ~S/Native.run(:node_hash, [left, right])/,
       ~S/Native.run(:node_hash, [right, left])/},
      {"Layer5.path_len passes its arguments swapped", @layer5_ex, ~S/Native.run(:path_len, [index, n])/,
       ~S/Native.run(:path_len, [n, index])/},
      {"Layer5.root_from_path passes index and n swapped", @layer5_ex,
       ~S/Native.run(:root_from_path, [leaf, index, n, path])/,
       ~S/Native.run(:root_from_path, [leaf, n, index, path])/},
      {"Layer5.first_leaf calls last_leaf", @layer5_ex, ~S/Native.run(:first_leaf, [])/,
       ~S/Native.run(:last_leaf, [])/},
      {"Layer5.leaves_root calls root", @layer5_ex, ~S/Native.run(:leaves_root, [leaves])/,
       ~S/Native.run(:root, [leaves])/},
      {"Layer5.proof_leaf_root passes 2 for n", @layer5_ex, ~S/Native.run(:proof_leaf_root, [proof_leaf, n])/,
       ~S/Native.run(:proof_leaf_root, [proof_leaf, min(n, 2)])/},
      {"Layer5.hash calls signed_message", @layer5_ex, ~S/Native.run(:hash, [structure, fields])/,
       ~S/Native.run(:signed_message, [structure, fields])/},
      {"Layer5.identity_hash calls hash", @layer5_ex,
       ~S/Native.run(:layer5_identity_hash, [structure, fields])/,
       ~S/Native.run(:hash, [structure, fields])/},
      {"Layer5.cert_id calls the cert_id that takes bytes", @layer5_ex,
       ~S/Native.run(:layer5_cert_id, [online_key_cert])/, ~S/Native.run(:cert_id, [online_key_cert])/},
      {"Layer5.policy_signed calls manifest_signed", @layer5_ex, ~S/Native.run(:policy_signed, [table])/,
       ~S/Native.run(:manifest_signed, [table])/},
      {"Layer5.withdraw_signed calls operator_signed", @layer5_ex,
       ~S/Native.run(:withdraw_signed, [first_126])/, ~S/Native.run(:operator_signed, [first_126])/},
      {"Layer5.seal_signed passes the manifest hash and the head swapped", @layer5_ex,
       ~S/Native.run(:seal_signed, [manifest_hash, centre_id, seq, head, more])/,
       ~S/Native.run(:seal_signed, [head, centre_id, seq, manifest_hash, more])/},
      {"Layer5.signed_message of a seal is under its own head", @layer5_ex,
       ~S/Native.run(:signed_message, [structure, fields, manifest_hash])/,
       ~S/Native.run(:signed_message, [structure, fields, Map.get(fields, :head, manifest_hash)])/},
      {"Layer5.witness_message calls signed_message", @layer5_ex,
       ~S/Native.run(:witness_message, [snapshot, manifest_hash])/,
       ~S/Native.run(:signed_message, [:snapshot, snapshot])/},
      {"Layer5.before_signature calls signed_message", @layer5_ex,
       ~S/Native.run(:layer5_before_signature, [structure, fields])/,
       ~S/Native.run(:signed_message, [structure, fields])/},
      {"Layer5.sign passes no randomness", @layer5_ex, ~S/Native.run(:layer5_sign, [sk, message, opt_rand])/,
       ~S/Native.run(:layer5_sign, [sk, message, nil])/},
      {"Layer5.sign signs with any algorithm's key", @layer5_ex,
       ~S/Native.run(:layer5_sign, [sk, message, opt_rand])/,
       ~S/Native.run(:sign, [if(byte_size(sk) == 64, do: 3, else: 1), sk, message, opt_rand])/},
      {"Layer5.verify passes the message and the signature swapped", @layer5_ex,
       ~S/Native.run(:layer5_verify, [key, message, signature])/,
       ~S/Native.run(:layer5_verify, [key, signature, message])/}
    ]
  end

  defp mix_test(args) do
    {out, status} =
      System.cmd("mix", ["test" | args], cd: @root, stderr_to_stdout: true, env: [{"MIX_ENV", "test"}])

    ran = Regex.match?(~r/^Result: \d+\/\d+ passed|^\d+ tests?, \d+ failures?/m, out)

    cond do
      status == 0 -> {:passed, out}
      ran -> {:failed, out}
      true -> {:broken, out}
    end
  end

  defp hash(path), do: :crypto.hash(:sha256, File.read!(path))

  # Builds the crate with the command Rustler uses and puts the library where the VM loads it
  # from. Returns the hash of the library.
  defp build do
    {out, status} =
      System.cmd("cargo", ~w(rustc --quiet -p minicrypt_nif --release), cd: @crate, stderr_to_stdout: true)

    built =
      ~w(libminicrypt_nif.dylib libminicrypt_nif.so)
      |> Enum.map(&Path.join([@crate, "target/release", &1]))
      |> Enum.find(&File.exists?/1)

    cond do
      status != 0 ->
        {:error, out}

      built == nil ->
        {:error, "no library under target/release"}

      true ->
        # a new file, not new contents in the old one
        File.rm(@library)
        File.cp!(built, @library)
        {:ok, hash(@library)}
    end
  end

  defp rust?({_, file, _, _}), do: String.ends_with?(file, ".rs")

  # The tests against one mutant. `clean` is the hash of the library of the clean sources.
  defp run({_, file, _, _} = mutation, clean) do
    if rust?(mutation) do
      case build() do
        {:error, out} ->
          {:broken, "the mutant does not build, so it tested nothing", out}

        {:ok, ^clean} ->
          {:broken, "the mutant builds the library of the clean sources, so it tested nothing", file}

        {:ok, built} ->
          if hash(@loaded) != built, do: raise("#{@loaded} is not the library that was just built")

          with {:broken, out} <- mix_test(["--no-compile"]),
               do: {:broken, "the tests did not run to the end", out}
      end
    else
      with {:broken, out} <- mix_test([]),
           do: {:broken, "the mutant does not compile, so it tested nothing", out}
    end
  end

  defp occurrences(file, old), do: length(String.split(File.read!(Path.join(@root, file)), old)) - 1

  defp check({name, file, old, new} = mutation, clean) do
    path = Path.join(@root, file)
    source = File.read!(path)

    case occurrences(file, old) do
      1 ->
        File.write!(path, String.replace(source, old, new))

        try do
          case run(mutation, clean) do
            {:failed, _} ->
              IO.puts("caught    #{name}")
              :caught

            {:passed, _} ->
              IO.puts("SURVIVED  #{name}")
              :survived

            {:broken, why, out} ->
              IO.puts("BROKEN    #{name}: #{why}")
              IO.puts(out |> String.split("\n") |> Enum.take(-12) |> Enum.join("\n"))
              :broken
          end
        after
          File.write!(path, source)
        end

      n ->
        IO.puts("STALE     #{name}: its text occurs #{n} times in #{file}, not once")
        :stale
    end
  end

  defp stale do
    for {name, file, old, _} <- mutations(), n = occurrences(file, old), n != 1 do
      IO.puts("STALE     #{name}: its text occurs #{n} times in #{file}, not once")
    end
  end

  # `--stale` only checks that the text of every mutation still occurs exactly once.
  def main(["--stale"]) do
    stale = stale()
    IO.puts("#{length(mutations()) - length(stale)} of #{length(mutations())} mutations apply")
    if stale != [], do: System.halt(1)
  end

  def main(args) do
    started = System.monotonic_time(:second)
    chosen = for {name, _, _, _} = m <- mutations(), Enum.all?(args, &String.contains?(name, &1)), do: m
    {rust, elixir} = Enum.split_with(chosen, &rust?/1)

    # the tests pass before any mutation, and the library in priv/ is the one of these sources
    with {:passed, _} <- mix_test([]), {:ok, clean} <- build(), {:passed, _} <- mix_test(["--no-compile"]) do
      in_rust = Enum.map(rust, &check(&1, clean))

      # the clean library again, before anything is compiled against it
      rebuilt = build()

      if rebuilt != {:ok, clean},
        do: IO.puts("the library built after the Rust faults is not the one built before")

      in_elixir = Enum.map(elixir, &check(&1, clean))

      # leave what is built the thing the sources describe
      {final, _} = mix_test([])
      if final != :passed, do: IO.puts("the tests do not pass after the last file was restored")
      restored = stale() == []

      results = in_rust ++ in_elixir
      caught = Enum.count(results, &(&1 == :caught))
      IO.puts("#{caught} of #{length(chosen)} caught, in #{System.monotonic_time(:second) - started} s")

      if caught != length(chosen) or final != :passed or rebuilt != {:ok, clean} or not restored do
        System.halt(1)
      end
    else
      {:error, out} ->
        IO.puts(out)
        IO.puts("the crate does not build before any mutation")
        System.halt(1)

      {_, out} ->
        IO.puts(String.slice(out, -3000..-1//1))
        IO.puts("the tests do not pass before any mutation")
        System.halt(1)
    end
  end
end

MutationCheck.main(System.argv())
