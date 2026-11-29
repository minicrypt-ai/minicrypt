defmodule Minicrypt.Core.Wire do
  @moduledoc """
  The codec of `minicrypt-core` for the structures of section 12, and the byte strings a state
  machine has to MAC, sign or seal over.

  ## Structures

  A structure is named by an atom and held in a map. The keys are atoms: the field names of
  the specification, as the core's `serde` feature gives them, such as `:centre_id`, `:E_eff`
  and `:sealed_AR`. A byte field is a binary, a number is a non-negative integer, a repeated
  group is a list, and a structure inside another is a map. An optional field, the
  `device_share` of a first contact or the `site_share` of its response, is a key that is there
  or is not.

  `decode/2` and `encode/2` take these names:

      :leg_claim  :component_record  :site_component_record  :qr_payload  :issue_record
      :refused  :component_request  :component_reply  :activate_request  :activate_response
      :revoke_request  :site_component_request  :site_component_reply  :site_activate_request
      :site_activate_response  :exchange_request  :exchange_response  :request_body
      :response_body  :ticket  :ticket_body  :ticket_response  :first_contact  :fc_inner
      :assurance_record  :session_open  :session_accept  :record  :psk_identity
      :fetched_issue  :record_content

  and for layer 5 (12.10 and 12.11):

      :manifest  :policy_table  :snapshot  :site_record  :online_key_cert  :operator_grant
      :withdrawal  :witness_signature  :witness_seal  :seal_more  :site_entry
      :leaf  :leaves  :proof_leaf  :proof  :shown_snapshot  :snapshot_message
      :witness_request  :witness_start  :gov_signatures  :manifest_message  :policy_message
      :signed_record  :site_registration  :site_answer  :witness_withdrawal

  `encode/2` also takes `:first_contact_response`. Reading one needs a fact of its request, so
  it has `decode_first_contact_response/2`.

  Two structures are a count and a list and nothing else, and here each is the list: `:leaves`
  is a list of leaves, and `:gov_signatures` a list of `%{key_index: _, signature: _}`. A count
  is never a key: the list carries it. A structure inside another is under its own name, such
  as `:Snapshot` in a `:shown_snapshot` and `:SignedRecord` in a `:site_answer`. The
  `signature` and the `:Leaves` of a `:shown_snapshot`, and the `:SignedRecord` of a
  `:site_answer`, are keys that are there or are not. The `more` of a `:witness_seal` is the
  map of a `:seal_more`. Each seal of a `:witness_start` is a binary, as its decoder leaves it.

  The entries of a `:qr_payload` are under `:centres`. Each is `%{centre_id: _, s: _}`, or in a
  transfer payload `%{centre_id: _, t: _, level: _, kex_alts: _}`. `encode/2` takes the layout
  from the first entry.

  ## Requests, responses and record contents

  These are pairs of an atom and the fields. A request (12.6):

      {:ping, %{}}                                  # req_type 0
      {:add_component, %{enrol_id: _, device_nonce: _, observed_channel: _,
                         observed_subtype: _, observed_kex: _, tag1: _}}     # 1
      {:issue, %{IssueRecord: _, issue_sig: _, seeds: [_]}}                   # 2
      {:ticket, %{site_id: _, bind: _}}                                       # 3
      {:relay_site_component, %{site_id: _}}                                  # 4
      {:transfer, %{enrol_id: _, t: _, close_old: _}}                         # 5
      {:rotate_revocation, %{revoke_commit: _}}                               # 6
      {:retire, %{}}                                                          # 7
      {:fetch, %{kind: _, key: _}}                                            # 8
      {:present_grant, operator_grant}              # the fields of :operator_grant   # 9

  A response:

      {:empty, %{}}                 # ping, transfer, rotate revocation, retire, present grant
      {:add_component, %{centre_nonce: _, R: _, claim: _, tag2: _}}
      {:issue, %{accepted: _}}
      {:ticket, ticket_response}                    # the fields of :ticket_response
      {:relay_site_component, %{component_id: _, sk: _}}
      {:fetch, %{data: _}}

  The content of a session record (12.8):

      {:data, binary}
      {:advance, %{base: _}}
      {:refresh, first_contact}                     # the fields of :first_contact
      {:state, %{generation: _, sid: _}}
      {:close, %{}}

  What a fetch returned, read by `fetched/2`, is the name of its structure and the fields:

      {:fetched_issue, _}  {:online_key_cert, _}  {:site_answer, _}        # kinds 1, 2, 3
      {:policy_message, _}  {:snapshot_message, _}  {:manifest_message, _} # kinds 4, 5, 6

  ## Results

  Every function returns `{:ok, value}` or `{:error, reason}`, and none raises on bad input.
  What a decoder refuses is `{:error, {:malformed, text}}`. `encode/2` refuses with the same
  reason anything its own decoder would not read back. A map that is not the structure, with a
  key missing, a key too many or a value of the wrong type, is `{:error, {:bad_arg, text}}`.
  """

  alias Minicrypt.Core
  alias Minicrypt.Core.Native

  @type structure :: atom
  @type request :: {atom, map}
  @type response :: {atom, map}
  @type record_content :: {atom, map | binary}
  @type fetched :: {structure, map}

  # ------------------------------------------------------------------ structures

  @doc "Reads the bytes of one whole structure."
  @spec decode(structure, binary) :: Core.result(map | list | record_content)
  def decode(structure, bytes), do: Native.run(:decode, [structure, bytes])

  @doc "The bytes of a structure. Fails if it holds anything a receiver would refuse."
  @spec encode(structure, map | list | record_content) :: Core.result(binary)
  def encode(structure, fields), do: Native.run(:encode, [structure, fields])

  @doc """
  Reads a `FirstContactResponse`. `hybrid` is whether the request it answers had `hybrid_flag`
  1, which the device that sent the request knows (12.1).
  """
  @spec decode_first_contact_response(binary, boolean) :: Core.result(map)
  def decode_first_contact_response(bytes, hybrid),
    do: Native.run(:decode_first_contact_response, [bytes, hybrid])

  # ------------------------------------------------------------------ 12.4: a QrPayload as text

  @doc "A `:qr_payload` as text: the base64url encoding of its bytes, with no padding (12.4)."
  @spec qr_payload_to_text(map) :: Core.result(String.t())
  def qr_payload_to_text(qr_payload), do: Native.run(:qr_payload_to_text, [qr_payload])

  @doc """
  Reads the text form of a `:qr_payload`. Refuses any character outside the alphabet, padding,
  a last character whose unused bits are not zero, and any text that is not one whole payload.
  """
  @spec qr_payload_from_text(binary) :: Core.result(map)
  def qr_payload_from_text(text), do: Native.run(:qr_payload_from_text, [text])

  # ------------------------------------------------------------------ 12.6: requests and responses

  @doc "The `req_type` of a request, 0 to 9."
  @spec req_type(request) :: Core.result(0..9)
  def req_type(request), do: Native.run(:req_type, [request])

  @doc "The payload of a request, without `req_type`, a length prefix or padding."
  @spec request_to_payload(request) :: Core.result(binary)
  def request_to_payload(request), do: Native.run(:request_to_payload, [request])

  @doc "Reads the payload of a request of the given `req_type`."
  @spec request_from_payload(0..9, binary) :: Core.result(request)
  def request_from_payload(req_type, payload), do: Native.run(:request_from_payload, [req_type, payload])

  @doc "The whole padded plaintext body of an exchange request."
  @spec request_to_body(request) :: Core.result(binary)
  def request_to_body(request), do: Native.run(:request_to_body, [request])

  @doc "Reads a whole request body: its frame and padding, then the payload its `req_type` names."
  @spec request_from_body(binary) :: Core.result(request)
  def request_from_body(body), do: Native.run(:request_from_body, [body])

  @doc "The payload of a response to a request of the given `req_type`."
  @spec response_to_payload(0..9, response) :: Core.result(binary)
  def response_to_payload(req_type, response), do: Native.run(:response_to_payload, [req_type, response])

  @doc "Reads the payload of a response whose status is zero, with the `req_type` of its request."
  @spec response_from_payload(0..9, binary) :: Core.result(response)
  def response_from_payload(req_type, payload), do: Native.run(:response_from_payload, [req_type, payload])

  @doc """
  Reads a whole response body with the `req_type` of its request. Returns the fields of
  `:response_body` and the response its payload holds. The response is `nil` when `status` is
  not zero.
  """
  @spec response_from_body(0..9, binary) :: Core.result({map, response | nil})
  def response_from_body(req_type, body), do: Native.run(:response_from_body, [req_type, body])

  @doc "The response in the payload of a decoded `:response_body`, or `nil` when `status` is not zero."
  @spec response(map, 0..9) :: Core.result(response | nil)
  def response(response_body, req_type), do: Native.run(:response, [response_body, req_type])

  @doc """
  Reads the `data` of a fetch response as what a fetch of `kind` returns, 1 to 6, by every rule
  of the structure it finds. The decoder of the response does not look inside `data`: whoever
  asked does, with this. Returns the name of the structure and its fields.
  """
  @spec fetched(1..6, binary) :: Core.result(fetched)
  def fetched(kind, data), do: Native.run(:fetched, [kind, data])

  # ------------------------------------------------------------------ what is MACed, signed or sealed over

  @doc """
  The bytes a tag covers: every byte before `tag1` of an `:activate_request` or a
  `:site_activate_request`, and before `tag2` of an `:activate_response` or a
  `:site_activate_response`. The tag in the map is not read, but has to be there.
  """
  @spec before_tag(structure, map) :: Core.result(binary)
  def before_tag(structure, fields), do: Native.run(:before_tag, [structure, fields])

  @doc "The 81 bytes of a `:site_component_request` before its signature."
  @spec before_signature(map) :: Core.result(binary)
  def before_signature(site_component_request), do: Native.run(:before_signature, [site_component_request])

  @doc "The 79 bytes of a `:site_activate_request` that `site_auth` covers."
  @spec before_site_auth(map) :: Core.result(binary)
  def before_site_auth(site_activate_request), do: Native.run(:before_site_auth, [site_activate_request])

  @doc """
  The head of a `:ticket`, a `:first_contact`, a `:first_contact_response` or a `:record`: the
  associated data of its sealed part.
  """
  @spec head(structure, map) :: Core.result(binary)
  def head(structure, fields), do: Native.run(:head, [structure, fields])

  @doc "The ticket bytes of a `:first_contact` exactly as its head carries them: what `ctx_pair` hashes."
  @spec tickets_bytes(map) :: Core.result(binary)
  def tickets_bytes(first_contact), do: Native.run(:tickets_bytes, [first_contact])

  @doc "The `centre_id` of each ticket of a `:first_contact`, in order."
  @spec centre_ids(map) :: Core.result([0..0xFFFF])
  def centre_ids(first_contact), do: Native.run(:centre_ids, [first_contact])

  @doc """
  `head = header || centre_id || account_id || n`: the 32 bytes of associated data of an
  `:exchange_request` or an `:exchange_response` (6.8).
  """
  @spec exchange_head(:exchange_request | :exchange_response, 0..0xFFFF, Core.id(), non_neg_integer) ::
          Core.result(<<_::256>>)
  def exchange_head(structure, centre_id, account_id, n),
    do: Native.run(:exchange_head, [structure, centre_id, account_id, n])

  # ------------------------------------------------------------------ 12.2 and 5.5

  @doc "The six header bytes of a structure that has a header (12.2)."
  @spec header(structure) :: Core.result(<<_::48>>)
  def header(structure), do: Native.run(:header, [structure])

  @doc """
  The structure a message says it is, from its header alone. Refuses a header that is not as
  12.2 gives it and a type its table does not list. The structure's own decoder then reads the
  whole message.
  """
  @spec message_type(binary) :: Core.result(structure)
  def message_type(bytes), do: Native.run(:message_type, [bytes])

  @doc "The length of a signature for a `sig_alg` (5.5)."
  @spec sig_len(1..3) :: Core.result(pos_integer)
  def sig_len(sig_alg), do: Native.run(:sig_len, [sig_alg])

  @doc "The length of a public key for a `sig_alg` (5.5)."
  @spec sig_pk_len(1..3) :: Core.result(pos_integer)
  def sig_pk_len(sig_alg), do: Native.run(:sig_pk_len, [sig_alg])
end
