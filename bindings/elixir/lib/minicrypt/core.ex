defmodule Minicrypt.Core do
  @moduledoc """
  The primitives, derivations, key exchange and signatures of `minicrypt-core`.

  Each function is the function of the same name in the Rust core, with its arguments in the
  same order. `prim.rs` holds the primitives of section 5, `kdf.rs` one function for each
  derivation of sections 6 to 8, and `pq.rs` the hybrid key exchange and SLH-DSA.

  Bytes are binaries. Numbers are non-negative integers. Every function returns `{:ok, value}`
  or `{:error, reason}`, and none raises on bad input. A reason is one of:

    * `{:bad_arg, text}`: an argument had the wrong type, length or range
    * `{:combine, text}`: `Combine` was given inputs that section 5.3 forbids
    * `:open`: a sealed object did not open
    * `:kex`: the key exchange refused a share or an output
    * `:signature`: a signature did not verify, or a key was not usable

  Nothing here draws randomness. The caller supplies it. The structures of section 12 are in
  `Minicrypt.Core.Wire`, and the tree and the signed messages of layer 5 in
  `Minicrypt.Core.Layer5`.
  """

  alias Minicrypt.Core.Native

  @type reason ::
          {:bad_arg, String.t()}
          | {:malformed, String.t()}
          | {:combine, String.t()}
          | {:tree, String.t()}
          | :open
          | :kex
          | :signature
  @type result(value) :: {:ok, value} | {:error, reason}
  @typedoc "A 32-byte secret."
  @type key :: <<_::256>>
  @typedoc "A 16-byte identifier."
  @type id :: <<_::128>>
  @typedoc "A 32-byte tag or hash."
  @type tag :: <<_::256>>

  # ------------------------------------------------------------------ prim.rs: section 5

  @doc "The all-zero nonce of 12 bytes, which seals everything but a session record."
  @spec z12() :: <<_::96>>
  def z12, do: <<0::96>>

  @doc "`H(x) = SHA-512(x)`, 64 bytes."
  @spec h(binary) :: result(<<_::512>>)
  def h(x), do: Native.run(:h, [x])

  @doc "A quoted label: one byte of length, then 1 to 255 ASCII bytes (5.1)."
  @spec label(binary) :: result(binary)
  def label(s), do: Native.run(:label, [s])

  @doc "`MAC(k, x) = HMAC-SHA-512(k, x)[0..32]`."
  @spec mac(binary, binary) :: result(tag)
  def mac(k, x), do: Native.run(:mac, [k, x])

  @doc "`Derive(k, info, L) = HMAC-SHA-512(k, info || 0x01)[0..L]`, with `L` from 1 to 64."
  @spec derive(binary, binary, 1..64) :: result(binary)
  def derive(k, info, length), do: Native.run(:derive, [k, info, length])

  @doc "Whether two binaries are equal, in constant time for binaries of one length (5.10)."
  @spec ct_eq(binary, binary) :: result(boolean)
  def ct_eq(a, b), do: Native.run(:ct_eq, [a, b])

  @doc "`Seal(k, n, aad, pt)`: AES-256-GCM-SIV with a 12-byte nonce. The 16-byte tag is appended."
  @spec seal(key, <<_::96>>, binary, binary) :: result(binary)
  def seal(k, nonce, aad, pt), do: Native.run(:seal, [k, nonce, aad, pt])

  @doc "`Open(k, n, aad, ct)`: the plaintext, or `{:error, :open}`."
  @spec open(key, <<_::96>>, binary, binary) :: result(binary)
  def open(k, nonce, aad, ct), do: Native.run(:open, [k, nonce, aad, ct])

  @doc """
  `Combine(ctx, inputs)` of section 5.3. Each input is `{kind, id, key}`: a kind from 1 to 10,
  a 16-byte id and a 32-byte key. Refuses fewer than 1 or more than 8 inputs, an unknown kind
  and a repeated `{kind, id}`.
  """
  @spec combine(binary, [{1..10, id, key}]) :: result(key)
  def combine(ctx, inputs), do: Native.run(:combine, [ctx, inputs])

  @doc "A `centre_id` right-aligned in 16 bytes: the id of a kind 4 input."
  @spec centre_id16(0..0xFFFF) :: result(id)
  def centre_id16(centre_id), do: Native.run(:centre_id16, [centre_id])

  # ------------------------------------------------------------------ kdf.rs, 12.9: identifiers

  @doc "`site_id = H(\"MC1 site\" || service_name)[0..16]`. The name must already be canonical (6.9)."
  @spec site_id(String.t()) :: result(id)
  def site_id(service_name), do: Native.run(:site_id, [service_name])

  @doc """
  The same for the bytes of a name, as a `:site_record` carries it (12.10). A decoder checks a
  record's `site_id` against its `name` whatever bytes the name holds.
  """
  @spec site_id_of(binary) :: result(id)
  def site_id_of(name), do: Native.run(:site_id_of, [name])

  @doc "`introducer_id = H(\"MC1 introducer\" || sig_alg || public_key)[0..16]`."
  @spec introducer_id(0..255, binary) :: result(id)
  def introducer_id(sig_alg, public_key), do: Native.run(:introducer_id, [sig_alg, public_key])

  @doc "`cert_id = H(\"MC1 cert\" || certificate)[0..16]`."
  @spec cert_id(binary) :: result(id)
  def cert_id(certificate), do: Native.run(:cert_id, [certificate])

  @doc "`identity_hash = H(\"MC1 identity\" || sig_alg || public_key)[0..32]`."
  @spec identity_hash(0..255, binary) :: result(tag)
  def identity_hash(sig_alg, public_key), do: Native.run(:identity_hash, [sig_alg, public_key])

  # ------------------------------------------------------------------ 6.2 to 6.6: device components

  @doc "`C = MAC(s, \"MC1 commit\" || centre_id || enrol_id)`."
  @spec commit(key, 0..0xFFFF, id) :: result(tag)
  def commit(s, centre_id, enrol_id), do: Native.run(:commit, [s, centre_id, enrol_id])

  @doc "`AK = Derive(s, \"MC1 activate\" || centre_id || enrol_id, 32)`."
  @spec activation_key(key, 0..0xFFFF, id) :: result(key)
  def activation_key(s, centre_id, enrol_id), do: Native.run(:activation_key, [s, centre_id, enrol_id])

  @doc "`tag1 = MAC(AK, \"MC1 act1\" || all preceding bytes)`, for a device's and a site's activation."
  @spec act1(key, binary) :: result(tag)
  def act1(ak, preceding), do: Native.run(:act1, [ak, preceding])

  @doc "`tag2 = MAC(AK, \"MC1 act2\" || T)`, where `T` is the request and the response without `tag2`."
  @spec act2(key, binary) :: result(tag)
  def act2(ak, t), do: Native.run(:act2, [ak, t])

  @doc "`CK_0 = Derive(s, \"MC1 chain\" || H(T), 32)`."
  @spec chain_0(key, binary) :: result(key)
  def chain_0(s, t), do: Native.run(:chain_0, [s, t])

  @doc "`revoke_commit = H(\"MC1 revoke\" || r)[0..32]`."
  @spec revoke_commit(key) :: result(tag)
  def revoke_commit(r), do: Native.run(:revoke_commit, [r])

  @doc """
  `tag1 = MAC(AK, "MC1 add1" || centre_id || account_id || n || AddRequest without tag1)` (6.6).
  `preceding` is the 51 bytes of the request payload before `tag1`.
  """
  @spec add1(key, 0..0xFFFF, id, non_neg_integer, binary) :: result(tag)
  def add1(ak, centre_id, account_id, n, preceding),
    do: Native.run(:add1, [ak, centre_id, account_id, n, preceding])

  @doc """
  `T_add = "MC1 add" || centre_id || account_id || n || AddRequest || AddResponse without tag2`.
  `add_request` is the 83-byte payload of the request. The last part is the 106 bytes of the
  response payload before `tag2` (6.6).
  """
  @spec t_add(0..0xFFFF, id, non_neg_integer, binary, binary) :: result(binary)
  def t_add(centre_id, account_id, n, add_request, add_response_without_tag2),
    do: Native.run(:t_add, [centre_id, account_id, n, add_request, add_response_without_tag2])

  @doc "`tag2 = MAC(AK, \"MC1 add2\" || T_add)`."
  @spec add2(key, binary) :: result(tag)
  def add2(ak, t_add), do: Native.run(:add2, [ak, t_add])

  @doc """
  `CK_{n+1} = Combine(T_add, [(1, account_id, CK_r), (2, enrol_id, s)])`, where `CK_r` is
  `ratchet(CK_n)` (6.6).
  """
  @spec chain_after_add(binary, id, key, id, key) :: result(key)
  def chain_after_add(t_add, account_id, ck_r, enrol_id, s),
    do: Native.run(:chain_after_add, [t_add, account_id, ck_r, enrol_id, s])

  # ------------------------------------------------------------------ 6.8: the centre channel

  @doc "`K_req = Derive(CK_n, \"MC1 req\", 32)`."
  @spec k_req(key) :: result(key)
  def k_req(ck), do: Native.run(:k_req, [ck])

  @doc "`K_resp = Derive(CK_n, \"MC1 resp\", 32)`."
  @spec k_resp(key) :: result(key)
  def k_resp(ck), do: Native.run(:k_resp, [ck])

  @doc "`CK_{n+1} = Derive(CK_n, \"MC1 ratchet\", 32)`."
  @spec ratchet(key) :: result(key)
  def ratchet(ck), do: Native.run(:ratchet, [ck])

  # ------------------------------------------------------------------ 6.10: site associations

  @doc "`AK = Derive(sk, \"MC1 site activate\" || centre_id || site_id || component_id, 32)`."
  @spec site_activation_key(key, 0..0xFFFF, id, id) :: result(key)
  def site_activation_key(sk, centre_id, site_id, component_id),
    do: Native.run(:site_activation_key, [sk, centre_id, site_id, component_id])

  @doc "`site_auth = MAC(Derive(SC_E, \"MC1 site auth\", 32), every byte before site_auth)`."
  @spec site_auth(key, binary) :: result(tag)
  def site_auth(sc, preceding), do: Native.run(:site_auth, [sc, preceding])

  @doc "First component: `SC = Derive(sk, \"MC1 site chain\" || H(T), 32)`."
  @spec site_chain_first(key, binary) :: result(key)
  def site_chain_first(sk, t), do: Native.run(:site_chain_first, [sk, t])

  @doc "`SC_{E+1} = Derive(SC_E, \"MC1 site epoch\", 32)`."
  @spec site_epoch(key) :: result(key)
  def site_epoch(sc), do: Native.run(:site_epoch, [sc])

  @doc "`TK_E = Derive(SC_E, \"MC1 ticket\" || g, 32)`."
  @spec ticket_key(key, 0..0xFFFFFFFF) :: result(key)
  def ticket_key(sc, g), do: Native.run(:ticket_key, [sc, g])

  @doc "`m = Derive(SC_E, \"MC1 site mix\" || component_id, 32)`."
  @spec site_mix(key, id) :: result(key)
  def site_mix(sc, component_id), do: Native.run(:site_mix, [sc, component_id])

  @doc "Later component: `SC = Combine(T, [(10, site_id, m), (3, component_id, sk)])`."
  @spec site_chain_later(binary, id, key, id, key) :: result(key)
  def site_chain_later(t, site_id, m, component_id, sk),
    do: Native.run(:site_chain_later, [t, site_id, m, component_id, sk])

  @doc "What an online key signs on a `SiteComponentRequest`: `\"MC1 site comp\" || preceding`."
  @spec site_comp_message(binary) :: result(binary)
  def site_comp_message(preceding), do: Native.run(:site_comp_message, [preceding])

  # ------------------------------------------------------------------ 7.3 to 7.5: tickets, the pair root

  @doc "`K_tkt = Derive(TK_E, \"MC1 tkt\" || ticket_id, 32)`."
  @spec k_tkt(key, id) :: result(key)
  def k_tkt(tk, ticket_id), do: Native.run(:k_tkt, [tk, ticket_id])

  @doc """
  `ctx_pair` of section 7.4, from a map with exactly these keys: `site_id`, `bind`, `profile`,
  `mode`, `identity_hash`, `centre_ids` (a list, ascending, one for each ticket), `tickets` (the
  ticket bytes as `FcHead` carries them), `hybrid_flag` and `kex_bit`.
  """
  @spec pair_context(map) :: result(binary)
  def pair_context(fields), do: Native.run(:pair_context, [fields])

  @doc """
  Stage 1: `K_c = Combine(ctx_pair, [(4, centre_id, k_c) for each centre])`. Each contribution
  is `{centre_id, k_c}`. Refuses contributions that are not in strictly ascending order of centre.
  """
  @spec k_c(binary, [{0..0xFFFF, key}]) :: result(key)
  def k_c(ctx_pair, contributions), do: Native.run(:k_c, [ctx_pair, contributions])

  @doc "`K_fc_req = Derive(K_c, \"MC1 fc req\", 32)`."
  @spec k_fc_req(key) :: result(key)
  def k_fc_req(k_c), do: Native.run(:k_fc_req, [k_c])

  @doc """
  Stage 2, hybrid mode: `K_0 = Combine(ctx_pair || device_share || site_share,
  [(8, bind[0..16], K_c), (5, 0, y_x), (9, 0, y_m)])`. In symmetric-only mode `K_0` is `K_c`.
  """
  @spec k_0_hybrid(binary, binary, binary, tag, key, key, key) :: result(key)
  def k_0_hybrid(ctx_pair, device_share, site_share, bind, k_c, y_x, y_m),
    do: Native.run(:k_0_hybrid, [ctx_pair, device_share, site_share, bind, k_c, y_x, y_m])

  @doc "`K_fc_resp = Derive(K_0, \"MC1 fc resp\", 32)`."
  @spec k_fc_resp(key) :: result(key)
  def k_fc_resp(k_0), do: Native.run(:k_fc_resp, [k_0])

  @doc "`PK_0 = Derive(K_0, \"MC1 pair chain\" || pairing_id || H(AR), 32)`."
  @spec pk_0(key, id, binary) :: result(key)
  def pk_0(k_0, pairing_id, ar), do: Native.run(:pk_0, [k_0, pairing_id, ar])

  @doc "What the online key signs: `\"MC1 fc sig\" || FcRespHead || H(AR)`."
  @spec fc_sig_message(binary, binary) :: result(binary)
  def fc_sig_message(fc_resp_head, ar), do: Native.run(:fc_sig_message, [fc_resp_head, ar])

  # ------------------------------------------------------------------ 8.2: sessions

  @doc "`sid_i = Derive(PK_i, \"MC1 session id\", 16)`."
  @spec sid(key) :: result(id)
  def sid(pk), do: Native.run(:sid, [pk])

  @doc "`S = Combine(SessionOpen || site_nonce, [(6, pairing_id, PK_i)])`."
  @spec session_secret(binary, tag, id, key) :: result(key)
  def session_secret(session_open, site_nonce, pairing_id, pk),
    do: Native.run(:session_secret, [session_open, site_nonce, pairing_id, pk])

  @doc "What derives from the session secret `S`: a map of `k_acc`, `k_d2s`, `k_s2d`, `sess_id` and `cb`."
  @spec session_keys(key) :: result(%{k_acc: key, k_d2s: key, k_s2d: key, sess_id: id, cb: key})
  def session_keys(s), do: Native.run(:session_keys, [s])

  @doc "The keys of the session that `SessionOpen` and `site_nonce` make under `PK_i`, as `session_keys/1` gives them."
  @spec session(binary, tag, id, key) :: result(%{k_acc: key, k_d2s: key, k_s2d: key, sess_id: id, cb: key})
  def session(session_open, site_nonce, pairing_id, pk),
    do: Native.run(:session, [session_open, site_nonce, pairing_id, pk])

  @doc "`MAC(K_acc, \"MC1 accept\" || SessionOpen || site_nonce)`."
  @spec accept_tag(key, binary, tag) :: result(tag)
  def accept_tag(k_acc, session_open, site_nonce),
    do: Native.run(:accept_tag, [k_acc, session_open, site_nonce])

  @doc "The nonce of a session record: `0x00000000 || seq`."
  @spec record_nonce(non_neg_integer) :: result(<<_::96>>)
  def record_nonce(seq), do: Native.run(:record_nonce, [seq])

  # ------------------------------------------------------------------ 8.3, 8.4, 8.6

  @doc "`PK_{i+1} = Derive(PK_i, \"MC1 advance\" || pairing_id || u64(i+1), 32)`. `next` is `i+1`."
  @spec advance(key, id, non_neg_integer) :: result(key)
  def advance(pk, pairing_id, next), do: Native.run(:advance, [pk, pairing_id, next])

  @doc "`R' = Derive(K_c', \"MC1 refresh root\", 32)`."
  @spec refresh_root(key) :: result(key)
  def refresh_root(k_c), do: Native.run(:refresh_root, [k_c])

  @doc """
  `PK_{i+1} = Combine("MC1 refresh" || pairing_id || u64(i+1) || H(FirstContact') || H(AR'),
  [(6, pairing_id, PK_i), (7, pairing_id, R')])`. `next` is `i+1`.
  """
  @spec refresh(id, non_neg_integer, binary, binary, key, key) :: result(key)
  def refresh(pairing_id, next, first_contact, ar, pk, root),
    do: Native.run(:refresh, [pairing_id, next, first_contact, ar, pk, root])

  @doc "The first 32 bytes of `H(x)`: `ar_hash` is this of `AR'` (8.4)."
  @spec half_hash(binary) :: result(tag)
  def half_hash(x), do: Native.run(:half_hash, [x])

  @doc "`epsk = Derive(PK_i, \"MC1 tls psk\", 32)`."
  @spec tls_psk(key) :: result(key)
  def tls_psk(pk), do: Native.run(:tls_psk, [pk])

  @doc "`Derive(PK_i, \"MC1 wg psk\", 32)` (informative)."
  @spec wg_psk(key) :: result(key)
  def wg_psk(pk), do: Native.run(:wg_psk, [pk])

  # ------------------------------------------------------------------ pq.rs, 5.6: the hybrid key exchange

  @doc """
  The device's share: an X25519 public key, then an ML-KEM-768 encapsulation key, 1,216 bytes.
  `x_secret` and `kem_seed` are 32 and 64 fresh random bytes, which the device keeps for
  `device_finish/3`.
  """
  @spec device_start(key, <<_::512>>) :: result(binary)
  def device_start(x_secret, kem_seed), do: Native.run(:device_start, [x_secret, kem_seed])

  @doc """
  The site's half. `x_secret` and `m` are each 32 fresh random bytes. Returns a map of
  `site_share` (1,120 bytes), `y_x` and `y_m`. Refuses a share of the wrong length, an
  encapsulation key that fails the check of FIPS 203, and an all-zero X25519 output.
  """
  @spec site_respond(binary, key, key) :: result(%{site_share: binary, y_x: key, y_m: key})
  def site_respond(device_share, x_secret, m), do: Native.run(:site_respond, [device_share, x_secret, m])

  @doc """
  The device's second half, run only after the site's signature has been checked (7.5). Takes
  the two secrets that were given to `device_start/2`. Returns a map of `y_x` and `y_m`.
  """
  @spec device_finish(key, <<_::512>>, binary) :: result(%{y_x: key, y_m: key})
  def device_finish(x_secret, kem_seed, site_share),
    do: Native.run(:device_finish, [x_secret, kem_seed, site_share])

  # ------------------------------------------------------------------ 5.5: signatures

  @doc """
  An SLH-DSA key pair for `sig_alg`, from 3n random bytes: 96 for `sig_alg` 1, 48 for 2 and 3.
  Returns a map of `signing_key` and `public_key`.
  """
  @spec sig_keygen(1..3, binary) :: result(%{signing_key: binary, public_key: binary})
  def sig_keygen(sig_alg, seed), do: Native.run(:sig_keygen, [sig_alg, seed])

  @doc """
  `Sign(sk, m)`: SLH-DSA, pure mode, context string `MC1`. The signature is verified before it
  is returned.

  Signers use the hedged variant (5.5): `opt_rand` is n fresh random bytes, 32 for `sig_alg` 1
  and 16 for 2 and 3. `nil` gives the deterministic variant, which is for test vectors.
  """
  @spec sign(1..3, binary, binary, binary | nil) :: result(binary)
  def sign(sig_alg, sk, msg, opt_rand), do: Native.run(:sign, [sig_alg, sk, msg, opt_rand])

  @doc "`Verify(pk, sig, m)`: `:ok`, or `{:error, :signature}`."
  @spec verify(1..3, binary, binary, binary) :: :ok | {:error, reason}
  def verify(sig_alg, pk, msg, sig), do: Native.run(:verify, [sig_alg, pk, msg, sig])
end
