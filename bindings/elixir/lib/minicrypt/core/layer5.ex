defmodule Minicrypt.Core.Layer5 do
  @moduledoc """
  Layer 5 of `minicrypt-core`: the tree a snapshot commits to, the message each signature
  covers, and signing and verifying (sections 12.10 and 12.11).

  Each function is the function or the method of the same name in the core's `layer5.rs`, with
  its arguments in the same order. The structures themselves are encoded and decoded by
  `Minicrypt.Core.Wire`.

  ## Hashes

  A hash is a binary of 64 bytes. A list of hashes is a list of them. A path is the sibling
  hashes from a leaf to the root, lowest first.

  ## Structures

  A method of a structure takes the structure as `Minicrypt.Core.Wire` holds it: a map, and
  for `:leaves` a list of leaves. Where several structures have the method, the structure is
  named first, as in `hash(:manifest, manifest)`.

  These functions read the map. They do not ask whether the structure would encode, and the
  core's methods do not either. `Minicrypt.Core.Wire.encode/2` asks.

  ## Signatures

  Every signature of layer 5 is made by a `sig_alg` 1 key. A key is 64 bytes and a signature
  29,792. The message is `label || bytes`, and the functions below give it. Sign it with
  `sign/3` and check it with `verify/3`.

  A structure that ends with its signature is signed over the bytes before it. To make one,
  give the map a `signature` of any bytes, such as `<<>>`. `before_signature/2` and
  `signed_message/2` do not read it.

  ## Results

  Every function returns `{:ok, value}` or `{:error, reason}`, and none raises on bad input.
  `verify/3` returns `:ok` in place of `{:ok, value}`. The reasons are those of
  `Minicrypt.Core`, and one more: `{:tree, text}`, for a list of hashes, an index or a path
  that does not make a tree.
  """

  alias Minicrypt.Core
  alias Minicrypt.Core.Native

  @typedoc "A hash of 64 bytes."
  @type hash :: <<_::512>>
  @typedoc "A leaf: `%{registry: _, key: _, value: _}`."
  @type leaf :: map
  @typedoc "A leaf with its index and its path: `%{index: _, Leaf: _, siblings: [_]}`."
  @type proof_leaf :: map

  # ------------------------------------------------------------------ 12.11: the tree

  @doc "`leaf hash = H(\"MC1 leaf\" || registry || key || value)`."
  @spec leaf_hash(0..255, Core.id(), binary) :: Core.result(hash)
  def leaf_hash(registry, key, value), do: Native.run(:leaf_hash, [registry, key, value])

  @doc "`node hash = H(\"MC1 node\" || left || right)`."
  @spec node_hash(hash, hash) :: Core.result(hash)
  def node_hash(left, right), do: Native.run(:node_hash, [left, right])

  @doc """
  The root of the tree over these leaf hashes, in order. The root of one hash is that hash.
  No hashes are `{:error, {:tree, _}}`.
  """
  @spec root([hash]) :: Core.result(hash)
  def root(hashes), do: Native.run(:root, [hashes])

  @doc "The path of the leaf at `index`, counted from 0, in the tree over these leaf hashes."
  @spec path([hash], non_neg_integer) :: Core.result([hash])
  def path(hashes, index), do: Native.run(:path, [hashes, index])

  @doc "The length of the path of the leaf at `index` in a tree of `n` leaves."
  @spec path_len(non_neg_integer, non_neg_integer) :: Core.result(0..32)
  def path_len(index, n), do: Native.run(:path_len, [index, n])

  @doc """
  The root that one leaf hash gives with its index, the number of leaves `n` and its path.
  Refuses an index that is not below `n`, and a path that is not of the length `n` gives that
  leaf. Whoever holds a snapshot compares the result with its `root` (10.4).
  """
  @spec root_from_path(hash, non_neg_integer, non_neg_integer, [hash]) :: Core.result(hash)
  def root_from_path(leaf, index, n, path), do: Native.run(:root_from_path, [leaf, index, n, path])

  # ------------------------------------------------------------------ 12.11: leaves

  @doc "The first leaf of every tree: registry 0, a key of 16 zero bytes and an empty value."
  @spec first_leaf() :: Core.result(leaf)
  def first_leaf, do: Native.run(:first_leaf, [])

  @doc "The last leaf of every tree: registry 255, a key of 16 bytes of `0xFF` and an empty value."
  @spec last_leaf() :: Core.result(leaf)
  def last_leaf, do: Native.run(:last_leaf, [])

  @doc "The hash of each leaf of a list of leaves, in order."
  @spec leaves_hashes([leaf]) :: Core.result([hash])
  def leaves_hashes(leaves), do: Native.run(:leaves_hashes, [leaves])

  @doc "The root a list of leaves makes: the `root` of a snapshot whose `n` is their number."
  @spec leaves_root([leaf]) :: Core.result(hash)
  def leaves_root(leaves), do: Native.run(:leaves_root, [leaves])

  @doc "The leaf at `index` of a list of leaves, with its path, as a `:proof` carries it."
  @spec proof_leaf([leaf], non_neg_integer) :: Core.result(proof_leaf)
  def proof_leaf(leaves, index), do: Native.run(:proof_leaf, [leaves, index])

  @doc """
  The root a `:proof_leaf` gives in a tree of `n` leaves. `n` is that of the snapshot the proof
  is under.
  """
  @spec proof_leaf_root(proof_leaf, non_neg_integer) :: Core.result(hash)
  def proof_leaf_root(proof_leaf, n), do: Native.run(:proof_leaf_root, [proof_leaf, n])

  # ------------------------------------------------------------------ 12.10: hashes and identifiers

  @doc """
  `H` over all the bytes of a `:manifest`, a `:policy_table`, a `:snapshot` or a `:site_record`,
  header included: what `prev`, `head`, `manifest_hash`, `policy_hash` and `record_hash` hold.
  For a `:leaf` it is the leaf hash.
  """
  @spec hash(Core.Wire.structure(), map) :: Core.result(hash)
  def hash(structure, fields), do: Native.run(:hash, [structure, fields])

  @doc """
  The `identity_hash` of 12.9 of the identity key that a `:site_record` carries or that signs a
  `:withdrawal`.
  """
  @spec identity_hash(:site_record | :withdrawal, map) :: Core.result(Core.tag())
  def identity_hash(structure, fields), do: Native.run(:layer5_identity_hash, [structure, fields])

  @doc "The `cert_id` of an `:online_key_cert`, over all of its bytes, signature included."
  @spec cert_id(map) :: Core.result(Core.id())
  def cert_id(online_key_cert), do: Native.run(:layer5_cert_id, [online_key_cert])

  # ------------------------------------------------------------------ 12.10: what is signed, from bytes

  @doc "What governance keys sign: `\"MC1 manifest\"`, then the whole `Manifest`."
  @spec manifest_signed(binary) :: Core.result(binary)
  def manifest_signed(manifest), do: Native.run(:manifest_signed, [manifest])

  @doc "What governance keys sign: `\"MC1 policy\"`, then the whole `PolicyTable`."
  @spec policy_signed(binary) :: Core.result(binary)
  def policy_signed(table), do: Native.run(:policy_signed, [table])

  @doc "What a centre's snapshot key signs: `\"MC1 snapshot\"`, then the whole `Snapshot`."
  @spec snapshot_signed(binary) :: Core.result(binary)
  def snapshot_signed(snapshot), do: Native.run(:snapshot_signed, [snapshot])

  @doc "What a site's identity key signs: `\"MC1 site record\"`, then the whole `SiteRecord`."
  @spec site_record_signed(binary) :: Core.result(binary)
  def site_record_signed(record), do: Native.run(:site_record_signed, [record])

  @doc "`\"MC1 online cert\"`, then the first 71 bytes of an `OnlineKeyCert`."
  @spec online_cert_signed(binary) :: Core.result(binary)
  def online_cert_signed(first_71), do: Native.run(:online_cert_signed, [first_71])

  @doc "`\"MC1 operator\"`, then the first 56 bytes of an `OperatorGrant`."
  @spec operator_signed(binary) :: Core.result(binary)
  def operator_signed(first_56), do: Native.run(:operator_signed, [first_56])

  @doc "`\"MC1 withdraw\"`, then the first 126 bytes of a `Withdrawal`."
  @spec withdraw_signed(binary) :: Core.result(binary)
  def withdraw_signed(first_126), do: Native.run(:withdraw_signed, [first_126])

  @doc """
  What a witness signs: `"MC1 witness"`, then `H(Manifest)` of the manifest it holds, then the
  `Snapshot`.
  """
  @spec witness_signed(hash, binary) :: Core.result(binary)
  def witness_signed(manifest_hash, snapshot), do: Native.run(:witness_signed, [manifest_hash, snapshot])

  @doc """
  What a witness signs on a `WitnessSeal`:
  `"MC1 seal" || H(Manifest it is addressed to) || centre_id || seq || head || H(more)`.
  `more` is the bytes of the `SealMore`, without the length before them.
  """
  @spec seal_signed(hash, 0..0xFFFF, non_neg_integer, hash, binary) :: Core.result(binary)
  def seal_signed(manifest_hash, centre_id, seq, head, more),
    do: Native.run(:seal_signed, [manifest_hash, centre_id, seq, head, more])

  # ------------------------------------------------------------------ 12.10: what is signed, from a structure

  @doc """
  The message the signature of a structure covers: for a `:manifest`, a `:policy_table`, a
  `:snapshot` and a `:site_record` the label and all of its bytes, and for an
  `:online_key_cert`, an `:operator_grant` and a `:withdrawal` the label and the bytes before
  the signature.
  """
  @spec signed_message(Core.Wire.structure(), map) :: Core.result(binary)
  def signed_message(structure, fields), do: Native.run(:signed_message, [structure, fields])

  @doc """
  The message the signature of a `:witness_seal` covers, for the manifest the seal is addressed
  to. Neither its `witness_id` nor its `signature` is under it.
  """
  @spec signed_message(:witness_seal, map, hash) :: Core.result(binary)
  def signed_message(structure, fields, manifest_hash),
    do: Native.run(:signed_message, [structure, fields, manifest_hash])

  @doc "What a witness signs on a `:snapshot`, under the manifest it holds."
  @spec witness_message(map, hash) :: Core.result(binary)
  def witness_message(snapshot, manifest_hash), do: Native.run(:witness_message, [snapshot, manifest_hash])

  @doc """
  The bytes before the signature of an `:online_key_cert` (71), an `:operator_grant` (56) or a
  `:withdrawal` (126).
  """
  @spec before_signature(:online_key_cert | :operator_grant | :withdrawal, map) :: Core.result(binary)
  def before_signature(structure, fields), do: Native.run(:layer5_before_signature, [structure, fields])

  # ------------------------------------------------------------------ 12.10: signing and verifying

  @doc """
  A signature of layer 5, 29,792 bytes. `sk` is the signing key of a governance key, a snapshot
  key, a witness's key or a site's identity key, as `Minicrypt.Core.sig_keygen/2` gives it for
  `sig_alg` 1. `message` is one of the messages above.

  Signers use the hedged variant (5.5): `opt_rand` is 32 fresh random bytes. `nil` gives the
  deterministic variant, which is for test vectors.
  """
  @spec sign(binary, binary, binary | nil) :: Core.result(binary)
  def sign(sk, message, opt_rand), do: Native.run(:layer5_sign, [sk, message, opt_rand])

  @doc "Verifies a signature of layer 5 under a 64-byte key: `:ok`, or `{:error, :signature}`."
  @spec verify(<<_::512>>, binary, binary) :: :ok | {:error, Core.reason()}
  def verify(key, message, signature), do: Native.run(:layer5_verify, [key, message, signature])
end
