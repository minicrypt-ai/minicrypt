defmodule Minicrypt.BindingTest do
  # What the binding adds to the core: the shape of its terms, its errors on anything that is
  # not what a function takes, and the scheduler each call runs on.
  use ExUnit.Case, async: true

  import Minicrypt.Test.Vectors
  alias Minicrypt.Core
  alias Minicrypt.Core.Layer5
  alias Minicrypt.Core.Native
  alias Minicrypt.Core.Wire

  @abc_sha512 "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" <>
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"

  defp k(n), do: :binary.copy(<<7>>, n)

  # A value that is slow to make, made once for all the tests of this file.
  defp once(key, make) do
    case :persistent_term.get({__MODULE__, key}, nil) do
      nil ->
        value = make.()
        :persistent_term.put({__MODULE__, key}, value)
        value

      value ->
        value
    end
  end

  # ------------------------------------------------------------------ structures of layer 5, as the tests below use them

  defp leaf, do: %{registry: 1, key: k(16), value: k(174)}

  defp leaves do
    [
      %{registry: 0, key: <<0::128>>, value: <<>>},
      leaf(),
      %{registry: 255, key: :binary.copy(<<255>>, 16), value: <<>>}
    ]
  end

  defp certificate do
    %{site_id: k(16), sig_alg: 3, online_key: k(32), not_before: 1, not_after: 2, signature: k(29_792)}
  end

  # ------------------------------------------------------------------ terms

  describe "the terms of a structure" do
    test "hold atoms for names, and binaries, integers, lists and maps and nothing else" do
      doc = load("wire_vectors.json")

      for s <- doc["structures"] do
        decoded = ok!(decoder(s).(hex(s["hex"])))
        assert plain?(decoded), "#{s["name"]} / #{s["case"]}"
      end

      # a fetch gives the name of a structure, and a tree its hashes
      assert {:ok, {:online_key_cert, %{}}} =
               Wire.fetched(2, ok!(Wire.encode(:online_key_cert, certificate())))

      assert plain?(ok!(Layer5.first_leaf())) and plain?(ok!(Layer5.proof_leaf(leaves(), 1)))
      assert plain?(ok!(Layer5.leaves_hashes(leaves()))) and plain?(ok!(Layer5.path([k(64), k(64)], 0)))
    end

    # A term of a structure: a variant is `{atom, fields}`, and no binary is ever a name.
    defp plain?({name, fields}) when is_atom(name), do: plain?(fields)
    defp plain?({%{} = frame, response}), do: plain?(frame) and (response == nil or plain?(response))
    defp plain?(%{} = m), do: Enum.all?(m, fn {key, v} -> is_atom(key) and plain?(v) end)
    defp plain?(l) when is_list(l), do: Enum.all?(l, &plain?/1)
    defp plain?(v), do: is_binary(v) or (is_integer(v) and v >= 0)

    defp structure(name), do: name |> Macro.underscore() |> String.to_atom() |> rename()
    defp rename(:fc_plaintext), do: :fc_inner
    defp rename(:fetch_kind1_data), do: :fetched_issue
    defp rename(other), do: other

    test "a byte field is the bytes, and hex is refused as a wrong length" do
      claim = %{level: 2, lineages: 1, kex_alts: 0}

      body = %{
        k_c: k(32),
        bind: k(32),
        device_claim: claim,
        site_claim: claim,
        policy_version: 3,
        issued_at: 1,
        expires_at: 2
      }

      bytes = ok!(Wire.encode(:ticket_body, body))
      assert binary_part(bytes, 0, 64) == k(64)
      assert Wire.decode(:ticket_body, bytes) == {:ok, body}

      as_hex = %{body | k_c: Base.encode16(k(32), case: :lower)}
      assert Wire.encode(:ticket_body, as_hex) == {:error, {:bad_arg, "k_c: wrong length"}}
    end

    test "a name is an atom: a binary in its place is refused" do
      assert {:ok, _} = Wire.request_to_payload({:ping, %{}})
      assert {:error, {:bad_arg, _}} = Wire.request_to_payload({"ping", %{}})
      assert {:error, {:bad_arg, _}} = Wire.request_to_payload(:ping)
      assert {:error, {:bad_arg, _}} = Wire.request_to_payload({:pong, %{}})
      assert {:error, {:bad_arg, _}} = Wire.response_to_payload(0, {"empty", %{}})
      assert {:error, {:bad_arg, _}} = Wire.encode(:record_content, {"close", %{}})
      assert {:error, {:bad_arg, _}} = Wire.encode("refused", %{})
      assert {:error, {:bad_arg, _}} = Wire.decode("refused", ok!(Wire.header(:refused)))
      assert {:error, {:bad_arg, _}} = Wire.decode(:Refused, ok!(Wire.header(:refused)))

      assert {:error, {:bad_arg, _}} =
               Wire.encode(:leg_claim, %{"level" => 1, "lineages" => 0, "kex_alts" => 0})
    end

    test "a map is exactly the fields of its structure" do
      claim = %{level: 1, lineages: 0, kex_alts: 0}
      assert Wire.encode(:leg_claim, claim) == {:ok, <<1, 0, 0, 0>>}
      assert Wire.encode(:leg_claim, Map.put(claim, :extra, 1)) == {:error, {:bad_arg, "unknown field extra"}}

      assert Wire.encode(:leg_claim, Map.delete(claim, :level)) ==
               {:error, {:bad_arg, "missing field `level`"}}

      assert {:error, {:bad_arg, "level: " <> _}} = Wire.encode(:leg_claim, %{claim | level: "1"})
      assert {:error, {:bad_arg, "level: " <> _}} = Wire.encode(:leg_claim, %{claim | level: -1})
      assert {:error, {:bad_arg, "level: " <> _}} = Wire.encode(:leg_claim, %{claim | level: 256})
      assert {:error, {:bad_arg, "kex_alts: " <> _}} = Wire.encode(:leg_claim, %{claim | kex_alts: 65_536})
      assert {:error, {:bad_arg, _}} = Wire.encode(:leg_claim, Map.put(claim, :__struct__, LegClaim))
      assert {:error, {:bad_arg, _}} = Wire.encode(:leg_claim, Map.to_list(claim))
      # what the core refuses is the core's refusal, not the binding's
      assert Wire.encode(:leg_claim, %{claim | level: 4}) == {:error, {:malformed, "level"}}
    end

    test "an optional field is a key that is there or is not" do
      doc = load("wire_vectors.json")

      contacts =
        for s <- doc["structures"],
            s["name"] == "FirstContact",
            do: ok!(Wire.decode(:first_contact, hex(s["hex"])))

      assert Enum.any?(contacts, &Map.has_key?(&1, :device_share)) and
               not Enum.all?(contacts, &Map.has_key?(&1, :device_share))

      for fc <- contacts do
        assert Map.has_key?(fc, :device_share) == (fc.hybrid_flag == 1)

        assert {:error, {:bad_arg, "device_share: " <> _}} =
                 Wire.encode(:first_contact, Map.put(fc, :device_share, nil))
      end
    end

    test "the helpers return the bytes the layouts give" do
      doc = load("wire_vectors.json")
      by_name = Enum.group_by(doc["structures"], & &1["name"], &hex(&1["hex"]))

      for bytes <- by_name["ActivateRequest"] do
        x = ok!(Wire.decode(:activate_request, bytes))
        assert Wire.before_tag(:activate_request, x) == {:ok, binary_part(bytes, 0, 91)}
      end

      for bytes <- by_name["ActivateResponse"] do
        x = ok!(Wire.decode(:activate_response, bytes))
        assert Wire.before_tag(:activate_response, x) == {:ok, binary_part(bytes, 0, 128)}
      end

      for bytes <- by_name["SiteActivateRequest"] do
        x = ok!(Wire.decode(:site_activate_request, bytes))
        assert Wire.before_site_auth(x) == {:ok, binary_part(bytes, 0, 79)}
        assert Wire.before_tag(:site_activate_request, x) == {:ok, binary_part(bytes, 0, 111)}
      end

      for bytes <- by_name["SiteActivateResponse"] do
        x = ok!(Wire.decode(:site_activate_response, bytes))
        assert Wire.before_tag(:site_activate_response, x) == {:ok, binary_part(bytes, 0, 100)}
      end

      for bytes <- by_name["SiteComponentRequest"] do
        x = ok!(Wire.decode(:site_component_request, bytes))
        assert Wire.before_signature(x) == {:ok, binary_part(bytes, 0, 81)}
      end

      for bytes <- by_name["Ticket"] do
        assert Wire.head(:ticket, ok!(Wire.decode(:ticket, bytes))) == {:ok, binary_part(bytes, 0, 48)}
      end

      for bytes <- by_name["Record"] do
        assert Wire.head(:record, ok!(Wire.decode(:record, bytes))) == {:ok, binary_part(bytes, 0, 30)}
      end

      for {name, structure} <- [
            {"ExchangeRequest", :exchange_request},
            {"ExchangeResponse", :exchange_response}
          ],
          bytes <- by_name[name] do
        x = ok!(Wire.decode(structure, bytes))

        assert Wire.exchange_head(structure, x.centre_id, x.account_id, x.n) ==
                 {:ok, binary_part(bytes, 0, 32)}
      end

      for bytes <- by_name["FirstContact"] do
        x = ok!(Wire.decode(:first_contact, bytes))
        assert Wire.head(:first_contact, x) == {:ok, binary_part(bytes, 0, byte_size(bytes) - 78)}
        tickets = ok!(Wire.tickets_bytes(x))
        assert tickets == binary_part(bytes, 59, 156 * length(x.tickets))
        assert tickets == IO.iodata_to_binary(for t <- x.tickets, do: ok!(Wire.encode(:ticket, t)))
        assert Wire.centre_ids(x) == {:ok, Enum.map(x.tickets, & &1.centre_id)}
      end

      for s <- doc["structures"], s["name"] == "FirstContactResponse" do
        bytes = hex(s["hex"])
        hybrid = s["context"]["hybrid_flag"] == 1
        x = ok!(Wire.decode_first_contact_response(bytes, hybrid))

        assert Wire.head(:first_contact_response, x) ==
                 {:ok, binary_part(bytes, 0, 134 + if(hybrid, do: 1120, else: 0))}
      end

      assert {:error, {:bad_arg, _}} = Wire.before_tag(:ticket, %{})
      assert {:error, {:bad_arg, _}} = Wire.head(:activate_request, %{})
      assert {:error, {:bad_arg, _}} = Wire.exchange_head(:record, 1, k(16), 0)
    end
  end

  # ------------------------------------------------------------------ primitives

  describe "the primitives" do
    test "h is SHA-512" do
      assert Core.h("abc") == {:ok, Base.decode16!(@abc_sha512, case: :lower)}
    end

    test "seal and open" do
      {key, nonce} = {fill("key", 32), fill("nonce", 12)}
      sealed = ok!(Core.seal(key, nonce, "aad", "plaintext"))
      assert byte_size(sealed) == 9 + 16
      assert Core.open(key, nonce, "aad", sealed) == {:ok, "plaintext"}
      assert Core.open(fill("another", 32), nonce, "aad", sealed) == {:error, :open}
      assert Core.open(key, fill("another", 12), "aad", sealed) == {:error, :open}
      assert Core.open(key, nonce, "dda", sealed) == {:error, :open}
      assert Core.open(key, nonce, "aad", binary_part(sealed, 0, 24)) == {:error, :open}
      assert Core.open(key, nonce, "aad", <<>>) == {:error, :open}
      # the associated data and the plaintext are not interchangeable
      assert Core.seal(key, nonce, "plaintext", "aad") != {:ok, sealed}
      assert Core.seal(key, nonce, "", "") == {:ok, ok!(Core.seal(key, nonce, <<>>, <<>>))}
      assert Core.open(key, nonce, "", ok!(Core.seal(key, nonce, "", ""))) == {:ok, ""}
    end

    test "ct_eq" do
      assert Core.ct_eq("same", "same") == {:ok, true}
      assert Core.ct_eq("same", "sane") == {:ok, false}
      assert Core.ct_eq("same", "sam") == {:ok, false}
      assert Core.ct_eq("", "") == {:ok, true}
    end

    test "label, derive and centre_id16 keep to their ranges" do
      assert Core.label("MC1 req") == {:ok, <<7, "MC1 req">>}
      assert Core.label(k(255)) == {:ok, <<255, k(255)::binary>>}
      assert {:error, {:bad_arg, _}} = Core.label("")
      assert {:error, {:bad_arg, _}} = Core.label(k(256))
      assert {:error, {:bad_arg, _}} = Core.label("é")
      assert {:error, {:bad_arg, _}} = Core.label(<<200>>)

      full = ok!(Core.derive("k", "info", 64))

      for len <- [1, 16, 32, 63],
          do: assert(Core.derive("k", "info", len) == {:ok, binary_part(full, 0, len)})

      assert {:error, {:bad_arg, _}} = Core.derive("k", "info", 0)
      assert {:error, {:bad_arg, _}} = Core.derive("k", "info", 65)

      assert Core.centre_id16(0x0102) == {:ok, <<0::112, 1, 2>>}
      assert {:error, {:bad_arg, _}} = Core.centre_id16(65_536)
      assert {:error, {:bad_arg, _}} = Core.site_id(<<255, 254>>)
    end

    test "combine refuses what 5.3 forbids" do
      input = {6, k(16), k(32)}
      assert {:ok, <<_::256>>} = Core.combine("ctx", [input])
      assert {:error, {:combine, _}} = Core.combine("ctx", [])
      assert {:error, {:combine, _}} = Core.combine("ctx", [input, input])
      assert {:error, {:combine, _}} = Core.combine("ctx", [{11, k(16), k(32)}])
      assert {:error, {:combine, _}} = Core.combine("ctx", for(i <- 1..9, do: {i, k(16), k(32)}))
      assert {:error, {:combine, _}} = Core.k_c("ctx", [{2, k(32)}, {1, k(32)}])
      assert {:error, {:combine, _}} = Core.k_0_hybrid("ctx", "d", "s", k(32), k(32), <<0::256>>, k(32))
      assert {:error, {:bad_arg, _}} = Core.pair_context(%{})
    end

    test "pair_context takes the fields of the core, and a count that fits its byte" do
      context = %{
        site_id: k(16),
        bind: k(32),
        profile: 1,
        mode: 2,
        identity_hash: k(32),
        centre_ids: [1, 2, 3],
        tickets: "tickets",
        hybrid_flag: 0,
        kex_bit: 255
      }

      expected =
        <<8, "MC1 pair", k(16)::binary, k(32)::binary, 1, 2, k(32)::binary, 3, 1::16, 2::16, 3::16>> <>
          ok!(Core.h("tickets")) <> <<0, 255>>

      assert Core.pair_context(context) == {:ok, expected}
      assert {:ok, _} = Core.pair_context(%{context | centre_ids: Enum.to_list(1..255)})
      assert {:error, {:bad_arg, _}} = Core.pair_context(%{context | centre_ids: Enum.to_list(1..256)})
      assert {:error, {:bad_arg, _}} = Core.pair_context(%{context | centre_ids: [65_536]})
      assert {:error, {:bad_arg, _}} = Core.pair_context(Map.put(context, :count, 3))
      assert {:error, {:bad_arg, _}} = Core.pair_context(Map.delete(context, :kex_bit))
    end
  end

  # ------------------------------------------------------------------ garbage in

  describe "garbage in" do
    # Every function of the surface with arguments it accepts. `{:fixed, binary}` is an argument
    # whose length is fixed: any other length is an error.
    defp calls do
      f = fn n -> {:fixed, k(n)} end
      {key, id, nonce} = {f.(32), f.(16), f.(12)}
      sealed = ok!(Core.seal(k(32), k(12), "aad", "pt"))
      share = ok!(Core.device_start(k(32), k(64)))
      %{site_share: site_share} = ok!(Core.site_respond(share, k(32), k(32)))
      %{signing_key: sk, public_key: pk} = ok!(Core.sig_keygen(3, k(48)))
      sig = ok!(Core.sign(3, sk, "msg", nil))
      claim = %{level: 1, lineages: 0, kex_alts: 0}

      context = %{
        site_id: k(16),
        bind: k(32),
        profile: 1,
        mode: 1,
        identity_hash: k(32),
        centre_ids: [1, 2],
        tickets: "tickets",
        hybrid_flag: 1,
        kex_bit: 1
      }

      activate_request = %{
        centre_id: 1,
        enrol_id: k(16),
        device_nonce: k(32),
        observed_channel: 2,
        observed_subtype: 1,
        observed_kex: 255,
        revoke_commit: k(32),
        tag1: k(32)
      }

      site_activate_request = %{
        centre_id: 1,
        site_id: k(16),
        component_id: k(16),
        site_nonce: k(32),
        observed_path: 2,
        observed_hop: 1,
        observed_kex: 255,
        E: 5,
        site_auth: k(32),
        tag1: k(32)
      }

      site_component_request = %{
        centre_id: 1,
        site_id: k(16),
        cert_id: k(16),
        nonce: k(32),
        sent_at: 9,
        sig_alg: 3,
        signature: sig
      }

      ticket = %{centre_id: 1, site_id: k(16), g: 1, E: 5, ticket_id: k(16), sealed: k(108)}

      first_contact = %{
        site_id: k(16),
        bind: k(32),
        profile: 1,
        mode: 2,
        hybrid_flag: 0,
        kex_bit: 255,
        tickets: [ticket],
        device_nonce: k(32),
        sealed: k(78)
      }

      response_body = %{status: 0, claim: claim, notices: [], payload: <<>>}
      ping_body = ok!(Wire.request_to_body({:ping, %{}}))

      # layer 5. A signature of layer 5 takes most of a second to make.
      {sk1, pk1, sig1} =
        once(:layer5_signature, fn ->
          %{signing_key: sk1, public_key: pk1} = ok!(Core.sig_keygen(1, k(96)))
          {sk1, pk1, ok!(Layer5.sign(sk1, "msg", nil))}
        end)

      hash = f.(64)
      proof_leaf = %{index: 1, Leaf: leaf(), siblings: [k(64), k(64)]}
      withdrawal = %{site_id: k(16), identity: k(64), pending: k(32), pending_from: 9, signature: <<>>}
      grant = %{site_id: k(16), centre_id: 1, account_id: k(16), issued_at: 1, not_after: 2, signature: <<>>}
      qr_payload = %{flags: 0, introducer_id: k(16), enrol_id: k(16), centres: [%{centre_id: 1, s: k(32)}]}

      snapshot = %{
        centre_id: 1,
        seq: 1,
        time: 2,
        prev: k(64),
        root: k(64),
        n: 3,
        manifest_version: 1,
        manifest_hash: k(64),
        policy_version: 1,
        policy_hash: k(64)
      }

      seal = %{
        witness_id: 1,
        centre_id: 1,
        seq: 0,
        head: k(64),
        more: %{checked_seq: 0, checked_hash: k(64), notices: [], objections: []},
        signature: <<>>
      }

      [
        {&Core.h/1, ["x"]},
        {&Core.label/1, ["MC1 x"]},
        {&Core.mac/2, ["k", "x"]},
        {&Core.derive/3, ["k", "info", 32]},
        {&Core.ct_eq/2, ["a", "b"]},
        {&Core.seal/4, [key, nonce, "aad", "pt"]},
        {&Core.open/4, [key, nonce, "aad", sealed]},
        {&Core.combine/2, ["ctx", [{6, k(16), k(32)}]]},
        {&Core.centre_id16/1, [1]},
        {&Core.site_id/1, ["example.org"]},
        {&Core.site_id_of/1, ["example.org"]},
        {&Core.introducer_id/2, [1, "pk"]},
        {&Core.cert_id/1, ["cert"]},
        {&Core.identity_hash/2, [1, "pk"]},
        {&Core.commit/3, [key, 1, id]},
        {&Core.activation_key/3, [key, 1, id]},
        {&Core.act1/2, [key, "preceding"]},
        {&Core.act2/2, [key, "t"]},
        {&Core.chain_0/2, [key, "t"]},
        {&Core.revoke_commit/1, [key]},
        {&Core.add1/5, [key, 1, id, 2, "preceding"]},
        {&Core.t_add/5, [1, id, 2, "request", "response"]},
        {&Core.add2/2, [key, "t_add"]},
        {&Core.chain_after_add/5, ["t_add", id, key, id, key]},
        {&Core.k_req/1, [key]},
        {&Core.k_resp/1, [key]},
        {&Core.ratchet/1, [key]},
        {&Core.site_activation_key/4, [key, 1, id, id]},
        {&Core.site_auth/2, [key, "preceding"]},
        {&Core.site_chain_first/2, [key, "t"]},
        {&Core.site_epoch/1, [key]},
        {&Core.ticket_key/2, [key, 1]},
        {&Core.site_mix/2, [key, id]},
        {&Core.site_chain_later/5, ["t", id, key, id, key]},
        {&Core.site_comp_message/1, ["preceding"]},
        {&Core.k_tkt/2, [key, id]},
        {&Core.pair_context/1, [context]},
        {&Core.k_c/2, ["ctx", [{1, k(32)}]]},
        {&Core.k_fc_req/1, [key]},
        {&Core.k_0_hybrid/7, ["ctx", "device", "site", key, key, key, key]},
        {&Core.k_fc_resp/1, [key]},
        {&Core.pk_0/3, [key, id, "ar"]},
        {&Core.fc_sig_message/2, ["head", "ar"]},
        {&Core.sid/1, [key]},
        {&Core.session_secret/4, ["open", key, id, key]},
        {&Core.session_keys/1, [key]},
        {&Core.session/4, ["open", key, id, key]},
        {&Core.accept_tag/3, [key, "open", key]},
        {&Core.record_nonce/1, [1]},
        {&Core.advance/3, [key, id, 1]},
        {&Core.refresh_root/1, [key]},
        {&Core.refresh/6, [id, 1, "fc", "ar", key, key]},
        {&Core.half_hash/1, ["x"]},
        {&Core.tls_psk/1, [key]},
        {&Core.wg_psk/1, [key]},
        {&Core.device_start/2, [key, f.(64)]},
        {&Core.site_respond/3, [{:fixed, share}, key, key]},
        {&Core.device_finish/3, [key, f.(64), {:fixed, site_share}]},
        {&Core.sig_keygen/2, [3, f.(48)]},
        {&Core.sign/4, [3, {:fixed, sk}, "msg", f.(16)]},
        {&Core.verify/4, [3, {:fixed, pk}, "msg", {:fixed, sig}]},
        {&Wire.decode/2, [:leg_claim, {:fixed, <<1, 0, 0, 0>>}]},
        {&Wire.encode/2, [:leg_claim, claim]},
        {&Wire.decode_first_contact_response/2, [{:fixed, <<>>}, true], :refuses},
        {&Wire.req_type/1, [{:ping, %{}}]},
        {&Wire.request_to_payload/1, [{:ping, %{}}]},
        {&Wire.request_from_payload/2, [3, f.(48)]},
        {&Wire.request_to_body/1, [{:ping, %{}}]},
        {&Wire.request_from_body/1, [{:fixed, ping_body}]},
        {&Wire.response_to_payload/2, [0, {:empty, %{}}]},
        {&Wire.response_from_payload/2, [4, f.(48)]},
        {&Wire.response_from_body/2, [0, {:fixed, ok!(Wire.encode(:response_body, response_body))}]},
        {&Wire.response/2, [response_body, 0]},
        {&Wire.before_tag/2, [:activate_request, activate_request]},
        {&Wire.before_signature/1, [site_component_request]},
        {&Wire.before_site_auth/1, [site_activate_request]},
        {&Wire.head/2, [:ticket, ticket]},
        {&Wire.tickets_bytes/1, [first_contact]},
        {&Wire.centre_ids/1, [first_contact]},
        {&Wire.exchange_head/4, [:exchange_request, 1, id, 2]},
        {&Wire.header/1, [:refused]},
        {&Wire.message_type/1, [ok!(Wire.header(:refused))]},
        {&Wire.sig_len/1, [3]},
        {&Wire.sig_pk_len/1, [3]},
        {&Wire.qr_payload_to_text/1, [qr_payload]},
        {&Wire.qr_payload_from_text/1, [{:fixed, ok!(Wire.qr_payload_to_text(qr_payload))}]},
        {&Wire.fetched/2, [2, {:fixed, ok!(Wire.encode(:online_key_cert, certificate()))}]},
        {&Layer5.leaf_hash/3, [1, id, "value"]},
        {&Layer5.node_hash/2, [hash, hash]},
        {&Layer5.root/1, [[k(64), k(64), k(64)]]},
        {&Layer5.path/2, [[k(64), k(64), k(64)], 1]},
        {&Layer5.path_len/2, [1, 3]},
        {&Layer5.root_from_path/4, [hash, 1, 3, [k(64), k(64)]]},
        {&Layer5.first_leaf/0, []},
        {&Layer5.last_leaf/0, []},
        {&Layer5.leaves_hashes/1, [leaves()]},
        {&Layer5.leaves_root/1, [leaves()]},
        {&Layer5.proof_leaf/2, [leaves(), 1]},
        {&Layer5.proof_leaf_root/2, [proof_leaf, 3]},
        {&Layer5.hash/2, [:leaf, leaf()]},
        {&Layer5.identity_hash/2, [:withdrawal, withdrawal]},
        {&Layer5.cert_id/1, [certificate()]},
        {&Layer5.manifest_signed/1, ["manifest"]},
        {&Layer5.policy_signed/1, ["table"]},
        {&Layer5.snapshot_signed/1, ["snapshot"]},
        {&Layer5.site_record_signed/1, ["record"]},
        {&Layer5.online_cert_signed/1, ["first 71"]},
        {&Layer5.operator_signed/1, ["first 56"]},
        {&Layer5.withdraw_signed/1, ["first 126"]},
        {&Layer5.witness_signed/2, [hash, "snapshot"]},
        {&Layer5.seal_signed/5, [hash, 1, 2, hash, "more"]},
        {&Layer5.signed_message/2, [:operator_grant, grant]},
        {&Layer5.signed_message/3, [:witness_seal, seal, hash]},
        {&Layer5.witness_message/2, [snapshot, hash]},
        {&Layer5.before_signature/2, [:withdrawal, withdrawal]},
        {&Layer5.sign/3, [{:fixed, sk1}, "msg", f.(32)]},
        {&Layer5.verify/3, [{:fixed, pk1}, "msg", {:fixed, sig1}]}
      ]
    end

    defp plain_args(args),
      do:
        Enum.map(args, fn
          {:fixed, b} -> b
          other -> other
        end)

    defp refused?({:error, {:bad_arg, text}}), do: is_binary(text)
    defp refused?({:error, {:malformed, text}}), do: is_binary(text)
    defp refused?({:error, {:combine, text}}), do: is_binary(text)
    defp refused?({:error, {:tree, text}}), do: is_binary(text)
    defp refused?({:error, reason}), do: reason in [:open, :kex, :signature]
    defp refused?(_), do: false

    test "the table names every function of the surface" do
      listed =
        for call <- calls(), info = Function.info(elem(call, 0)), into: MapSet.new() do
          {info[:module], info[:name], info[:arity]}
        end

      surface =
        for module <- [Core, Wire, Layer5],
            {name, arity} <- module.__info__(:functions),
            into: MapSet.new() do
          {module, name, arity}
        end
        |> MapSet.delete({Core, :z12, 0})

      assert MapSet.difference(surface, listed) == MapSet.new()
      assert MapSet.size(surface) == 117
    end

    test "every function accepts what it is listed with" do
      for call <- calls() do
        result = apply(elem(call, 0), plain_args(elem(call, 1)))

        if tuple_size(call) == 3 do
          assert refused?(result), inspect(elem(call, 0))
        else
          assert match?({:ok, _}, result) or result == :ok,
                 "#{inspect(elem(call, 0))}: #{inspect(result, limit: 6)}"
        end
      end
    end

    test "a term of the wrong type in any argument is an error and not an exception" do
      garbage = [
        :garbage,
        3.7,
        -1,
        {1, 2},
        [1 | 2],
        %{a: 1},
        <<1::7>>,
        self(),
        make_ref(),
        fn -> 1 end,
        Integer.pow(2, 70)
      ]

      count =
        for call <- calls(), args = plain_args(elem(call, 1)), i <- 0..(length(args) - 1)//1, g <- garbage do
          result = apply(elem(call, 0), List.replace_at(args, i, g))

          assert {:error, {:bad_arg, text}} = result,
                 "#{inspect(elem(call, 0))}, argument #{i}, #{inspect(g)}: #{inspect(result, limit: 6)}"

          assert is_binary(text)
        end

      IO.puts(
        "\ngarbage: #{length(count)} calls with one argument of the wrong type, all {:error, {:bad_arg, _}}"
      )

      assert length(count) > 1_900
    end

    test "a binary of the wrong length is an error" do
      count =
        for call <- calls(),
            {args, plain} = {elem(call, 1), plain_args(elem(call, 1))},
            {{:fixed, b}, i} <- Enum.with_index(args),
            wrong <- wrong_lengths(b) do
          result = apply(elem(call, 0), List.replace_at(plain, i, wrong))

          assert refused?(result),
                 "#{inspect(elem(call, 0))}, argument #{i}, #{byte_size(wrong)} bytes for #{byte_size(b)}: #{inspect(result, limit: 6)}"
        end

      IO.puts("\ngarbage: #{length(count)} calls with one binary of the wrong length, all errors")
      assert length(count) > 300
    end

    defp wrong_lengths(<<>>), do: []
    defp wrong_lengths(b), do: [<<>>, binary_part(b, 0, byte_size(b) - 1), b <> <<0>>, b <> b]

    test "a wrong number of arguments, an unknown name and a malformed call are errors" do
      assert Native.call(:h, []) == {:error, {:bad_arg, "expected 1 arguments, got 0"}}
      assert Native.call(:h, ["a", "b"]) == {:error, {:bad_arg, "expected 1 arguments, got 2"}}
      assert {:error, {:bad_arg, _}} = Native.call(:seal, [k(32), k(12), "aad"])
      assert {:error, {:bad_arg, _}} = Native.call(:no_such_function, [])
      assert {:error, {:bad_arg, _}} = Native.call("h", ["a"])
      assert {:error, {:bad_arg, _}} = Native.call(:h, "a")
      assert {:error, {:bad_arg, _}} = Native.call(:h, ["a" | "b"])
      assert {:error, {:bad_arg, _}} = Native.call_dirty(:h, :a)
      assert {:error, {:bad_arg, _}} = Native.run(:h, ["a" | "b"])
    end

    test "a truncated or lengthened message is refused" do
      doc = load("wire_vectors.json")

      counts =
        for s <- doc["structures"] do
          bytes = hex(s["hex"])
          size = byte_size(bytes)
          decode = decoder(s)
          assert {:ok, _} = decode.(bytes)
          # 12.8: the payload of a data record is whatever is there, so any length of it reads
          data? = s["name"] == "record_content" and s["fields"]["type"] == 0

          lengths =
            Enum.uniq(
              Enum.to_list(0..min(size - 1, 80)//1) ++
                Enum.to_list(81..(size - 1)//97) ++ [size - 2, size - 1]
            )

          cut =
            for len <- lengths, len >= 0 and len < size, not (data? and len >= 1) do
              assert {:error, {:malformed, _}} = decode.(binary_part(bytes, 0, len)),
                     "#{s["name"]} / #{s["case"]}: cut to #{len} of #{size} bytes"
            end

          unless data? and size <= 16_384 do
            assert {:error, {:malformed, _}} = decode.(bytes <> <<0>>),
                   "#{s["name"]} / #{s["case"]}: one byte more"
          end

          length(cut)
        end

      IO.puts("\nwire_vectors.json: #{Enum.sum(counts)} truncations of #{length(counts)} messages refused")
      assert Enum.sum(counts) > 10_000
    end

    defp decoder(%{"name" => "FirstContactResponse", "context" => c}),
      do: &Wire.decode_first_contact_response(&1, c["hybrid_flag"] == 1)

    defp decoder(%{"name" => "request_payload", "context" => c}),
      do: &Wire.request_from_payload(c["req_type"], &1)

    defp decoder(%{"name" => "response_payload", "context" => c}),
      do: &Wire.response_from_payload(c["req_type"], &1)

    defp decoder(%{"name" => "response_body", "context" => c}),
      do: &Wire.response_from_body(c["req_type"], &1)

    defp decoder(%{"name" => "request_body"}), do: &Wire.request_from_body/1
    defp decoder(%{"name" => "QrPayloadText"}), do: &Wire.qr_payload_from_text/1
    defp decoder(%{"name" => "record_content"}), do: &Wire.decode(:record_content, &1)
    defp decoder(%{"name" => name}), do: &Wire.decode(structure(name), &1)

    test "the VM is still answering after all of it" do
      tasks =
        for _ <- 1..8 do
          Task.async(fn ->
            for call <- calls(), args = plain_args(elem(call, 1)), i <- 0..(length(args) - 1)//1 do
              apply(elem(call, 0), List.replace_at(args, i, :garbage))
            end
          end)
        end

      assert Enum.all?(
               Task.await_many(tasks, 120_000),
               &Enum.all?(&1, fn r -> match?({:error, {:bad_arg, _}}, r) end)
             )

      assert Core.h("abc") == {:ok, Base.decode16!(@abc_sha512, case: :lower)}
    end
  end

  # ------------------------------------------------------------------ schedulers

  describe "schedulers" do
    test "the two entry points run on a normal and on a dirty CPU scheduler" do
      assert Native.call(:scheduler, [""]) == {:ok, :normal}
      assert Native.call_dirty(:scheduler, [""]) == {:ok, :dirty_cpu}
    end

    test "run picks the entry point" do
      assert Native.run(:scheduler, [""]) == {:ok, :normal}
      assert Native.run(:scheduler, [k(65_536)]) == {:ok, :normal}
      assert Native.run(:scheduler, [k(65_537)]) == {:ok, :dirty_cpu}
      assert Native.run(:scheduler, [%{a: [{k(40_000), k(40_000)}]}]) == {:ok, :dirty_cpu}
    end

    test "the key exchange and the signatures always go to the dirty one" do
      for fun <-
            [:device_start, :site_respond, :device_finish, :sig_keygen, :sign, :verify] ++
              [:layer5_sign, :layer5_verify] do
        assert Native.dirty?(fun, []), "#{fun}"
      end

      for fun <-
            [:h, :mac, :seal, :open, :combine, :decode, :encode, :k_req, :session, :scheduler] ++
              [:root, :path, :leaf_hash, :signed_message, :seal_signed, :hash, :fetched] do
        refute Native.dirty?(fun, ["small", 1, :atom, %{a: [k(32)]}]), "#{fun}"
      end
    end

    test "any call with large arguments goes to the dirty one" do
      refute Native.dirty?(:h, [k(65_536)])
      assert Native.dirty?(:h, [k(65_537)])
      assert Native.dirty?(:seal, [k(32), k(12), k(40_000), k(40_000)])

      assert Native.dirty?(:encode, [
               :exchange_request,
               %{centre_id: 1, account_id: k(16), n: 1, sealed: k(70_000)}
             ])

      assert Native.dirty?(:request_to_body, [{:issue, %{seeds: List.duplicate(k(32), 3_000)}}])
      assert Native.dirty?(:encode, [:record_content, {:data, k(70_000)}])
      refute Native.dirty?(:h, [[k(10) | :improper]])

      # and it returns what the normal one returns
      big = k(1_048_576)
      assert Native.run(:h, [big]) == Native.call(:h, [big])
      assert Native.run(:half_hash, [big]) == {:ok, binary_part(ok!(Core.h(big)), 0, 32)}
    end
  end
end
