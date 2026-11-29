defmodule Minicrypt.WireVectorsTest do
  # Section 12 against the second codec, through the NIF. This is core/tests/wire_vectors.rs.
  #
  # model/wire_vectors.json gives, for every structure, the field values and the bytes. Here the
  # fields are encoded and must give the same bytes, and the bytes are decoded and must give the
  # same fields. The file also lists inputs its decoder refuses and inputs it accepts on purpose,
  # and the derivations of sections 5 to 8 and of layer 5 with their outputs.
  #
  # Nothing in the file is passed over. Every structure case, refused input and accepted input
  # is read, and every derivation but the six named at `@inside_combine`. A name with no clause
  # here, a count that is not the length of its list, a list in a shape not expected and a
  # field the binding has no name for each fail a test. The last test tries that on cases made
  # up here.
  use ExUnit.Case, async: true

  import Minicrypt.Test.Vectors
  alias Minicrypt.Core
  alias Minicrypt.Core.Layer5
  alias Minicrypt.Core.Wire

  # The name of a structure in the vectors, and its name here.
  @structures %{
    "LegClaim" => :leg_claim,
    "ComponentRecord" => :component_record,
    "SiteComponentRecord" => :site_component_record,
    "QrPayload" => :qr_payload,
    "IssueRecord" => :issue_record,
    "ActivateRequest" => :activate_request,
    "ActivateResponse" => :activate_response,
    "RevokeRequest" => :revoke_request,
    "SiteComponentRequest" => :site_component_request,
    "SiteComponentReply" => :site_component_reply,
    "ComponentRequest" => :component_request,
    "ComponentReply" => :component_reply,
    "Refused" => :refused,
    "SiteActivateRequest" => :site_activate_request,
    "SiteActivateResponse" => :site_activate_response,
    "ExchangeRequest" => :exchange_request,
    "ExchangeResponse" => :exchange_response,
    "response_body" => :response_body,
    "Ticket" => :ticket,
    "TicketBody" => :ticket_body,
    "FirstContact" => :first_contact,
    "FcPlaintext" => :fc_inner,
    "AssuranceRecord" => :assurance_record,
    "SessionOpen" => :session_open,
    "SessionAccept" => :session_accept,
    "Record" => :record,
    "PskIdentity" => :psk_identity,
    "FetchKind1Data" => :fetched_issue,
    # 12.10
    "Manifest" => :manifest,
    "PolicyTable" => :policy_table,
    "Snapshot" => :snapshot,
    "SiteRecord" => :site_record,
    "OnlineKeyCert" => :online_key_cert,
    "OperatorGrant" => :operator_grant,
    "Withdrawal" => :withdrawal,
    "WitnessSignature" => :witness_signature,
    "WitnessSeal" => :witness_seal,
    "SealMore" => :seal_more,
    "SiteEntry" => :site_entry,
    # 12.11
    "Leaf" => :leaf,
    "Leaves" => :leaves,
    "ProofLeaf" => :proof_leaf,
    "Proof" => :proof,
    "ShownSnapshot" => :shown_snapshot,
    "SnapshotMessage" => :snapshot_message,
    "WitnessRequest" => :witness_request,
    "WitnessStart" => :witness_start,
    "GovSignatures" => :gov_signatures,
    "ManifestMessage" => :manifest_message,
    "PolicyMessage" => :policy_message,
    "SignedRecord" => :signed_record,
    "SiteRegistration" => :site_registration,
    "SiteAnswer" => :site_answer,
    "WitnessWithdrawal" => :witness_withdrawal
  }

  # The structures that begin with a header, by the type byte 12.2 gives each.
  @header_types %{
    qr_payload: 0x01,
    issue_record: 0x02,
    activate_request: 0x03,
    activate_response: 0x04,
    component_record: 0x05,
    site_activate_request: 0x06,
    site_activate_response: 0x07,
    site_component_record: 0x08,
    site_component_request: 0x09,
    revoke_request: 0x0A,
    site_component_reply: 0x0B,
    component_request: 0x0C,
    component_reply: 0x0D,
    refused: 0x0F,
    exchange_request: 0x10,
    exchange_response: 0x11,
    ticket: 0x20,
    first_contact: 0x21,
    first_contact_response: 0x22,
    assurance_record: 0x23,
    session_open: 0x30,
    session_accept: 0x31,
    record: 0x32,
    psk_identity: 0x33,
    manifest: 0x40,
    policy_table: 0x41,
    snapshot: 0x42,
    site_record: 0x43,
    online_key_cert: 0x44,
    operator_grant: 0x45,
    withdrawal: 0x46,
    witness_signature: 0x47,
    witness_seal: 0x48,
    proof: 0x49,
    snapshot_message: 0x4A,
    witness_request: 0x4B,
    witness_start: 0x4C,
    signed_record: 0x4D,
    site_registration: 0x4E,
    manifest_message: 0x50,
    policy_message: 0x51,
    site_answer: 0x52,
    witness_withdrawal: 0x53
  }

  # 12.6: the structure a fetch of each kind returns.
  @fetched %{
    1 => :fetched_issue,
    2 => :online_key_cert,
    3 => :site_answer,
    4 => :policy_message,
    5 => :snapshot_message,
    6 => :manifest_message
  }

  # A signature of the length of 12.10 that no key made: the vectors give the bytes before a
  # signature, and a structure is not read without one.
  @filler :binary.copy(<<0>>, 29_792)

  # Every name `Wire.encode/2` takes. A vector under another name can hold the bytes of one of
  # these, a ticket response as the payload of a response for one. The test below reads each of
  # them under its own name too, and fails if any name here was never read.
  @every_structure Map.values(@structures) ++
                     [:request_body, :ticket_response, :first_contact_response, :record_content]

  setup_all do
    doc = load("wire_vectors.json")
    assert doc["meta"]["specification"] =~ "(Draft 0.8)", "the vectors are those of another draft"
    %{doc: doc}
  end

  # ------------------------------------------------------------------ structures

  test "every structure encodes and decodes the same", %{doc: doc} do
    list = doc["structures"]

    {names, read} =
      for s <- list, reduce: {MapSet.new(), MapSet.new()} do
        {names, read} ->
          by_name = check_structure(s["name"], s["case"], s["fields"], s["context"], hex(s["hex"]))
          {MapSet.put(names, s["name"]), MapSet.union(read, MapSet.new(by_name))}
      end

    IO.puts(
      "\nwire_vectors.json: #{length(list)} cases over #{MapSet.size(names)} structures agree in both directions"
    )

    assert length(list) == 238 and MapSet.size(names) == 60
    assert length(@every_structure) == 58
    assert read == MapSet.new(@every_structure), "a structure of the binding that no vector was read as"
  end

  # Each clause returns the names of the binding it encoded and decoded the bytes under.

  # Encode the fields and compare, decode the bytes and compare.
  defp check_structure("QrPayload", what, f, _, bytes) do
    {check, f} = Map.pop!(f, "check")
    assert hex(check) == binary_part(bytes, byte_size(bytes) - 4, 4), "QrPayload / #{what}: check"
    via(:qr_payload, what, fields(f), bytes)
  end

  # 12.4: `hex` is the text's ASCII bytes, and the fields are those of the payload it carries.
  defp check_structure("QrPayloadText", what, f, _, text) do
    {check, f} = Map.pop!(f, "check")
    x = fields(f)
    assert Wire.qr_payload_to_text(x) == {:ok, text}, "QrPayloadText / #{what}: the two encoders differ"
    assert Wire.qr_payload_from_text(text) == {:ok, x}, "QrPayloadText / #{what}: decoded fields differ"
    # the bytes the text carries, by the decoder of Elixir, are the payload's
    bytes = Base.url_decode64!(text, padding: false)
    assert hex(check) == binary_part(bytes, byte_size(bytes) - 4, 4), "QrPayloadText / #{what}: check"
    via(:qr_payload, what, x, bytes)
  end

  # 12.11: a count and a list and nothing else. Here each is the list.
  defp check_structure("Leaves", what, f, _, bytes) do
    via(:leaves, what, fields(only_list(f, "leaves")), bytes)
  end

  defp check_structure("GovSignatures", what, f, _, bytes) do
    via(:gov_signatures, what, fields(only_list(f, "signatures")), bytes)
  end

  defp check_structure("response_body", what, f, context, bytes) do
    x = fields(f)
    via(:response_body, what, x, bytes)
    # 12.1: conformance is about the whole plaintext, read with the `req_type` asked.
    assert {:ok, {^x, response}} = Wire.response_from_body(context["req_type"], bytes), what
    assert Wire.response(x, context["req_type"]) == {:ok, response}, what
    assert response == nil == (x.status != 0), what
    [:response_body]
  end

  defp check_structure("FirstContactResponse", what, f, context, bytes) do
    x = fields(f)
    hybrid = context["hybrid_flag"] == 1
    assert Map.has_key?(x, :site_share) == hybrid, what
    assert Wire.encode(:first_contact_response, x) == {:ok, bytes}, "#{what}: the two encoders differ"
    assert Wire.decode_first_contact_response(bytes, hybrid) == {:ok, x}, what
    header_agrees(:first_contact_response, bytes)
    [:first_contact_response]
  end

  defp check_structure("request_payload", what, f, context, bytes) do
    t = context["req_type"]
    x = request_from(t, f)
    assert Wire.req_type(x) == {:ok, t}, what
    assert Wire.request_to_payload(x) == {:ok, bytes}, "#{what}: the two encoders differ"
    assert Wire.request_from_payload(t, bytes) == {:ok, x}, what
    []
  end

  defp check_structure("response_payload", what, f, context, bytes) do
    t = context["req_type"]
    x = response_from(t, f)
    assert Wire.response_to_payload(t, x) == {:ok, bytes}, "#{what}: the two encoders differ"
    assert Wire.response_from_payload(t, bytes) == {:ok, x}, what

    # Where the case says which kind of fetch it answers, `data` is read as that kind, and
    # written back from what was read.
    with {:fetch, %{data: data}} <- x, [_, kind] <- Regex.run(~r/^8 Fetch kind (\d)/, what) do
      structure = Map.fetch!(@fetched, String.to_integer(kind))
      assert {:ok, {^structure, fetched}} = Wire.fetched(String.to_integer(kind), data), what
      assert Wire.encode(structure, fetched) == {:ok, data}, "#{what}: the data is written back differently"
    end

    # the payload of a ticket response is the structure TicketResponse, which has a name here
    if t == 3, do: via(:ticket_response, what, elem(x, 1), bytes), else: []
  end

  defp check_structure("request_body", what, f, _, bytes) do
    x = request_from(f["req_type"], f["payload"])
    assert Wire.request_to_body(x) == {:ok, bytes}, "#{what}: the two encoders differ"
    assert Wire.request_from_body(bytes) == {:ok, x}, what
    # and as the frame alone: `req_type`, the payload with its length, and the padding
    <<t, len::32, payload::binary-size(len), _padding::binary>> = bytes
    assert t == f["req_type"], what
    via(:request_body, what, %{req_type: t, payload: payload}, bytes)
  end

  defp check_structure("record_content", what, f, _, bytes) do
    via(:record_content, what, content_from(f), bytes)
  end

  defp check_structure(name, what, f, _, bytes) do
    via(Map.fetch!(@structures, name), what, fields(f), bytes)
  end

  defp via(structure, what, x, bytes) do
    assert Wire.encode(structure, x) == {:ok, bytes}, "#{structure} / #{what}: the two encoders differ"
    assert Wire.decode(structure, bytes) == {:ok, x}, "#{structure} / #{what}: decoded fields differ"
    header_agrees(structure, bytes)
    [structure]
  end

  # 12.2: the type in a header names the structure, in both directions.
  defp header_agrees(structure, bytes) do
    case Map.fetch(@header_types, structure) do
      {:ok, type} ->
        assert binary_part(bytes, 0, 6) == <<"MC", 8, 0, 1, type>>, "#{structure}: the type in the header"
        assert Wire.message_type(bytes) == {:ok, structure}
        assert Wire.header(structure) == {:ok, <<"MC", 8, 0, 1, type>>}

      :error ->
        assert {:error, {:bad_arg, _}} = Wire.header(structure)
    end
  end

  # The fields of a payload that the row of its `req_type` lists, and no other.
  defp pick(f, keys) do
    assert Enum.sort(Map.keys(f)) == Enum.sort(keys)
    fields(f)
  end

  defp request_from(0, f), do: {:ping, pick(f, [])}

  defp request_from(1, f) do
    keys = ~w(enrol_id device_nonce observed_channel observed_subtype observed_kex tag1)
    {:add_component, pick(f, keys)}
  end

  defp request_from(2, f) do
    # the other codec writes each seed as {s}
    %{"IssueRecord" => record, "issue_sig" => sig, "seeds" => seeds} = f
    assert map_size(f) == 3

    {:issue,
     %{IssueRecord: fields(record), issue_sig: hex(sig), seeds: Enum.map(seeds, fn %{"s" => s} -> hex(s) end)}}
  end

  defp request_from(3, f), do: {:ticket, pick(f, ~w(site_id bind))}
  defp request_from(4, f), do: {:relay_site_component, pick(f, ~w(site_id))}
  defp request_from(5, f), do: {:transfer, pick(f, ~w(enrol_id t close_old))}
  defp request_from(6, f), do: {:rotate_revocation, pick(f, ~w(revoke_commit))}
  defp request_from(7, f), do: {:retire, pick(f, [])}
  defp request_from(8, f), do: {:fetch, pick(f, ~w(kind key))}
  # 12.6: the payload is one OperatorGrant, and its fields are the payload's
  defp request_from(9, f), do: {:present_grant, fields(f)}

  defp response_from(t, f) when t in [0, 5, 6, 7, 9], do: {:empty, pick(f, [])}
  defp response_from(1, f), do: {:add_component, pick(f, ~w(centre_nonce R claim tag2))}
  defp response_from(2, f), do: {:issue, pick(f, ~w(accepted))}
  defp response_from(3, f), do: {:ticket, fields(f)}
  defp response_from(4, f), do: {:relay_site_component, pick(f, ~w(component_id sk))}
  defp response_from(8, f), do: {:fetch, pick(f, ~w(data))}

  defp content_from(%{"type" => 0, "payload" => p}), do: {:data, hex(p)}
  defp content_from(%{"type" => 1, "payload" => p}), do: {:advance, pick(p, ~w(base))}
  defp content_from(%{"type" => 2, "payload" => p}), do: {:refresh, fields(p)}
  defp content_from(%{"type" => 3, "payload" => p}), do: {:state, pick(p, ~w(generation sid))}
  defp content_from(%{"type" => 4, "payload" => p}), do: {:close, pick(p, [])}

  # ------------------------------------------------------------------ refusals and acceptances

  test "every refusal is refused and every acceptance accepted", %{doc: doc} do
    refused =
      for e <- doc["rejects"] do
        # a refusal is the decoder's own: no other error counts as one
        assert {:error, {:malformed, _}} = decodes(e["name"], e["context"], hex(e["hex"])),
               "#{e["name"]}: #{e["why"]}: a rule of 12.1 was not applied here"
      end

    accepted =
      for e <- doc["accepts"] do
        assert {:ok, read} = decodes(e["name"], e["context"], hex(e["hex"])),
               "#{e["name"]}: #{e["why"]}: refused here"

        left_to_the_asker(e["why"], read)
      end

    asked = Enum.count(accepted, &(&1 == :refused_by_the_asker))

    IO.puts(
      "\nwire_vectors.json: #{length(refused)} refused by both, #{length(accepted)} accepted by both, " <>
        "#{asked} of them a fetch whose data its asker then refuses"
    )

    assert {length(refused), length(accepted), asked} == {913, 328, 2}
  end

  # 12.1: the decoder of a fetch response accepts any `data`, and whoever asked reads it by the
  # kind it asked for. Where an entry says that reader refuses, it does here.
  defp left_to_the_asker(why, read) do
    kind =
      case Regex.run(~r/refused by whoever asked(?: for kind (\d)|, as FetchKind(\d)Data)/, why) do
        [_, kind] -> String.to_integer(kind)
        [_, "", kind] -> String.to_integer(kind)
        nil -> nil
      end

    cond do
      kind != nil ->
        assert {_frame, {:fetch, %{data: data}}} = read, "#{why}: no data"

        assert {:error, {:malformed, _}} = Wire.fetched(kind, data),
               "#{why}: read here as a fetch of kind #{kind}"

        :refused_by_the_asker

      why =~ "whoever asked" ->
        flunk("#{why}: this test does not know which kind was asked for")

      true ->
        :accepted
    end
  end

  # Decode only: what a receiver does with bytes it is handed.
  defp decodes("FirstContactResponse", context, b),
    do: Wire.decode_first_contact_response(b, context["hybrid_flag"] == 1)

  defp decodes("response_body", context, b), do: Wire.response_from_body(context["req_type"], b)
  defp decodes("request_payload", context, b), do: Wire.request_from_payload(context["req_type"], b)
  defp decodes("response_payload", context, b), do: Wire.response_from_payload(context["req_type"], b)
  defp decodes("request_body", _, b), do: Wire.request_from_body(b)
  defp decodes("record_content", _, b), do: Wire.decode(:record_content, b)
  defp decodes("QrPayloadText", _, b), do: Wire.qr_payload_from_text(b)
  defp decodes(name, _, b), do: Wire.decode(Map.fetch!(@structures, name), b)

  # ------------------------------------------------------------------ derivations

  # Values inside `Combine`. The core returns only the output of the combiner: it gives `B` and
  # `T` to its own tests through its `audit` feature, which records keys and which a build that
  # handles real keys must not turn on. This binding does not turn it on, so they cannot be read
  # here. The test checks instead that the output for the same inputs is compared.
  @inside_combine ["Combine.prk", "Combine.B", "Combine.T"]

  test "every derivation matches", %{doc: doc} do
    list = doc["derivations"]
    combined = for %{"name" => "Combine", "inputs" => inputs} <- list, into: MapSet.new(), do: inputs

    # every list of leaves whose root a `tree.root` entry gives, with that root
    trees =
      for %{"name" => "tree.root", "inputs" => i, "output" => root} <- list,
          do: {fields(i["leaves"]), hex(root)}

    paths =
      for %{"name" => "tree.root_from_path"} = e <- list,
          tree_of(trees, e["inputs"]["n"], hex(e["output"])),
          do: e

    {compared, names, inside} =
      list
      |> Enum.with_index()
      |> Enum.reduce({0, MapSet.new(), %{}}, fn {e, i}, {compared, names, inside} ->
        name = e["name"]

        if name in @inside_combine do
          assert e["inputs"] in combined,
                 "derivation #{i}, #{name}: the output for these inputs is not compared"

          {compared, names, Map.update(inside, name, 1, &(&1 + 1))}
        else
          want = hex(e["output"])
          got = derivation(name, e["inputs"], %{trees: trees, want: want})

          assert got == want,
                 "derivation #{i}, #{name} (section #{e["section"]}):\n here  #{Base.encode16(got, case: :lower)}\n there #{e["output"]}"

          {compared + 1, MapSet.put(names, name), inside}
        end
      end)

    IO.puts(
      "\nwire_vectors.json: #{compared} of #{length(list)} derivations compared, #{MapSet.size(names)} distinct, " <>
        "and #{length(paths)} paths were worked from all the leaves of their tree. " <>
        "Not readable through the binding: #{inspect(inside)}"
    )

    # the numbers of the file as it is: a derivation that is skipped without a word fails here
    assert {compared, MapSet.size(names), length(paths)} == {199, 77, 5}
    assert inside == %{"Combine.prk" => 2, "Combine.B" => 2, "Combine.T" => 2}
    assert compared + (inside |> Map.values() |> Enum.sum()) == length(list)
  end

  defp b(a, key), do: hex(Map.fetch!(a, key))
  defp n(a, key), do: Map.fetch!(a, key)

  defp session_key(a, key), do: Map.fetch!(ok!(Core.session_keys(b(a, "S"))), key)

  defp decoded(structure, bytes), do: ok!(Wire.decode(structure, bytes))

  # A value of layer 5 is worked two ways: by the function that takes bytes, and by the function
  # that takes the structure read from the same bytes. Both must give what the vector gives, so
  # they must agree.
  defp both(by_function, by_structure) do
    assert by_function == by_structure, "the function and the structure's method differ"
    ok!(by_function)
  end

  # 12.10: a structure that ends with its signature. The vector gives the bytes before it.
  defp signed_before(structure, by_function, preceding) do
    x = decoded(structure, preceding <> @filler)
    assert Layer5.before_signature(structure, x) == {:ok, preceding}
    both(by_function.(preceding), Layer5.signed_message(structure, x))
  end

  # The leaves of the tree of `count` leaves and this root, where the file gave them.
  defp tree_of(trees, count, root) do
    Enum.find_value(trees, fn {leaves, r} -> length(leaves) == count and r == root and leaves end)
  end

  # Every clause takes the inputs of one entry. The third argument is what the clauses of the
  # tree need from the rest of the file.
  defp derivation(name, a, _) when name not in ["tree.root_from_path"], do: derivation(name, a)

  defp derivation("tree.root_from_path", a, %{trees: trees, want: want}) do
    siblings =
      for s <- n(a, "siblings") do
        assert [{"sibling", sibling}] = Map.to_list(s)
        hex(sibling)
      end

    leaf = %{registry: n(a, "registry"), key: b(a, "key"), value: b(a, "value")}
    {index, count} = {n(a, "index"), n(a, "n")}
    shown = %{index: index, Leaf: leaf, siblings: siblings}
    assert Layer5.path_len(index, count) == {:ok, length(siblings)}, "the length of the path"

    # Where the file gave every leaf of this tree, the path is worked here too.
    if leaves = tree_of(trees, count, want) do
      hashes = ok!(Layer5.leaves_hashes(leaves))
      assert Layer5.path(hashes, index) == {:ok, siblings}, "the path of leaf #{index} of #{count}"

      assert Layer5.proof_leaf(leaves, index) == {:ok, shown},
             "leaf #{index} of #{count} as a proof carries it"
    end

    leaf_hash = ok!(Layer5.hash(:leaf, leaf))
    both(Layer5.root_from_path(leaf_hash, index, count, siblings), Layer5.proof_leaf_root(shown, count))
  end

  defp derivation("label", a), do: ok!(Core.label(b(a, "ascii")))
  defp derivation("H", a), do: ok!(Core.h(b(a, "x")))
  defp derivation("MAC", a), do: ok!(Core.mac(b(a, "k"), b(a, "x")))
  defp derivation("Derive", a), do: ok!(Core.derive(b(a, "k"), b(a, "info"), n(a, "L")))
  defp derivation("Seal", a), do: ok!(Core.seal(b(a, "k"), b(a, "n"), b(a, "aad"), b(a, "pt")))

  defp derivation("Combine", a) do
    inputs = for %{"kind" => kind, "id" => id, "k" => k} <- n(a, "inputs"), do: {kind, hex(id), hex(k)}
    ok!(Core.combine(b(a, "ctx"), inputs))
  end

  defp derivation("introducer_id", a), do: ok!(Core.introducer_id(n(a, "sig_alg"), b(a, "public_key")))
  defp derivation("identity_hash", a), do: ok!(Core.identity_hash(n(a, "sig_alg"), b(a, "public_key")))

  defp derivation("cert_id", a) do
    certificate = b(a, "certificate")
    both(Core.cert_id(certificate), Layer5.cert_id(decoded(:online_key_cert, certificate)))
  end

  defp derivation("site_id", a),
    do: both(Core.site_id(b(a, "service_name")), Core.site_id_of(b(a, "service_name")))

  defp derivation("check", a), do: binary_part(ok!(Core.h(b(a, "preceding"))), 0, 4)
  defp derivation("C", a), do: ok!(Core.commit(b(a, "s"), n(a, "centre_id"), b(a, "enrol_id")))
  defp derivation("AK", a), do: ok!(Core.activation_key(b(a, "s"), n(a, "centre_id"), b(a, "enrol_id")))
  defp derivation("revoke_commit", a), do: ok!(Core.revoke_commit(b(a, "r")))

  defp derivation(name, a) when name in ["tag1", "site.tag1"],
    do: ok!(Core.act1(b(a, "AK"), b(a, "preceding")))

  defp derivation(name, a) when name in ["tag2", "site.tag2"], do: ok!(Core.act2(b(a, "AK"), b(a, "T")))
  defp derivation("CK_0", a), do: ok!(Core.chain_0(b(a, "s"), b(a, "T")))
  defp derivation("K_req", a), do: ok!(Core.k_req(b(a, "CK_n")))
  defp derivation("K_resp", a), do: ok!(Core.k_resp(b(a, "CK_n")))
  defp derivation("ratchet", a), do: ok!(Core.ratchet(b(a, "CK_n")))

  defp derivation("add.tag1", a),
    do: ok!(Core.add1(b(a, "AK"), n(a, "centre_id"), b(a, "account_id"), n(a, "n"), b(a, "preceding")))

  defp derivation("T_add", a) do
    ok!(
      Core.t_add(
        n(a, "centre_id"),
        b(a, "account_id"),
        n(a, "n"),
        b(a, "AddRequest"),
        b(a, "AddResponse_without_tag2")
      )
    )
  end

  defp derivation("add.tag2", a), do: ok!(Core.add2(b(a, "AK"), b(a, "T_add")))

  defp derivation("add.CK", a),
    do:
      ok!(Core.chain_after_add(b(a, "T_add"), b(a, "account_id"), b(a, "CK_r"), b(a, "enrol_id"), b(a, "s")))

  defp derivation(name, a) when name in ["ExchangeRequest.sealed", "ExchangeResponse.sealed"] do
    {centre_id, account_id, counter, ck} = {n(a, "centre_id"), b(a, "account_id"), n(a, "n"), b(a, "CK_n")}

    {structure, key} =
      if name == "ExchangeRequest.sealed",
        do: {:exchange_request, ok!(Core.k_req(ck))},
        else: {:exchange_response, ok!(Core.k_resp(ck))}

    head = ok!(Wire.exchange_head(structure, centre_id, account_id, counter))
    sealed = ok!(Core.seal(key, Core.z12(), head, b(a, "body")))
    ok!(Wire.encode(structure, %{centre_id: centre_id, account_id: account_id, n: counter, sealed: sealed}))
  end

  defp derivation("site.comp_signed_message", a), do: ok!(Core.site_comp_message(b(a, "preceding")))

  defp derivation("site.AK", a),
    do: ok!(Core.site_activation_key(b(a, "sk"), n(a, "centre_id"), b(a, "site_id"), b(a, "component_id")))

  defp derivation("site.SC_first", a), do: ok!(Core.site_chain_first(b(a, "sk"), b(a, "T")))
  defp derivation("site.SC_step", a), do: ok!(Core.site_epoch(b(a, "SC_E")))
  defp derivation("site.TK_E", a), do: ok!(Core.ticket_key(b(a, "SC_E"), n(a, "g")))
  defp derivation("site.m", a), do: ok!(Core.site_mix(b(a, "SC_E"), b(a, "component_id")))
  defp derivation("site.site_auth", a), do: ok!(Core.site_auth(b(a, "SC_E"), b(a, "preceding")))

  defp derivation("site.SC_later", a),
    do: ok!(Core.site_chain_later(b(a, "T"), b(a, "site_id"), b(a, "m"), b(a, "component_id"), b(a, "sk")))

  defp derivation("K_tkt", a), do: ok!(Core.k_tkt(b(a, "TK_E"), b(a, "ticket_id")))

  defp derivation("Ticket.sealed", a) do
    head = b(a, "TicketHead")
    k = ok!(Core.k_tkt(b(a, "TK_E"), binary_part(head, 32, 16)))
    head <> ok!(Core.seal(k, Core.z12(), head, b(a, "TicketBody")))
  end

  defp derivation("ctx_pair", a) do
    ok!(
      Core.pair_context(%{
        site_id: b(a, "site_id"),
        bind: b(a, "bind"),
        profile: n(a, "profile"),
        mode: n(a, "mode"),
        identity_hash: b(a, "identity_hash"),
        centre_ids: n(a, "centre_ids"),
        tickets: b(a, "tickets"),
        hybrid_flag: n(a, "hybrid_flag"),
        kex_bit: n(a, "kex_bit")
      })
    )
  end

  defp derivation("K_c", a) do
    contributions =
      for %{"centre_id" => centre_id, "k_c" => k} <- n(a, "contributions"), do: {centre_id, hex(k)}

    ok!(Core.k_c(b(a, "ctx_pair"), contributions))
  end

  defp derivation("K_fc_req", a), do: ok!(Core.k_fc_req(b(a, "K_c")))

  defp derivation("FirstContact.sealed", a) do
    head = b(a, "FcHead")
    head <> ok!(Core.seal(b(a, "K_fc_req"), Core.z12(), head, b(a, "plaintext")))
  end

  defp derivation("K_0.hybrid", a) do
    ok!(
      Core.k_0_hybrid(
        b(a, "ctx_pair"),
        b(a, "device_share"),
        b(a, "site_share"),
        b(a, "bind"),
        b(a, "K_c"),
        b(a, "y_x"),
        b(a, "y_m")
      )
    )
  end

  # In symmetric-only mode `K_0` is `K_c`: there is nothing to compute, here or in the core.
  defp derivation("K_0.symmetric", a), do: b(a, "K_c")
  defp derivation("K_fc_resp", a), do: ok!(Core.k_fc_resp(b(a, "K_0")))
  defp derivation("PK_0", a), do: ok!(Core.pk_0(b(a, "K_0"), b(a, "pairing_id"), b(a, "AR")))

  defp derivation("sealed_AR", a),
    do: ok!(Core.seal(b(a, "K_fc_resp"), Core.z12(), b(a, "FcRespHead"), b(a, "AR")))

  defp derivation("fc.signed_message", a), do: ok!(Core.fc_sig_message(b(a, "FcRespHead"), b(a, "AR")))
  defp derivation("sid", a), do: ok!(Core.sid(b(a, "PK")))

  defp derivation("S", a),
    do: ok!(Core.session_secret(b(a, "SessionOpen"), b(a, "site_nonce"), b(a, "pairing_id"), b(a, "PK")))

  defp derivation("K_acc", a), do: session_key(a, :k_acc)
  defp derivation("K_d2s", a), do: session_key(a, :k_d2s)
  defp derivation("K_s2d", a), do: session_key(a, :k_s2d)
  defp derivation("sess_id", a), do: session_key(a, :sess_id)
  defp derivation("cb", a), do: session_key(a, :cb)

  defp derivation("accept.tag", a),
    do: ok!(Core.accept_tag(b(a, "K_acc"), b(a, "SessionOpen"), b(a, "site_nonce")))

  defp derivation("epsk", a), do: ok!(Core.tls_psk(b(a, "PK")))
  defp derivation("wg_psk", a), do: ok!(Core.wg_psk(b(a, "PK")))
  defp derivation("record.nonce", a), do: ok!(Core.record_nonce(n(a, "seq")))
  defp derivation("advance", a), do: ok!(Core.advance(b(a, "PK"), b(a, "pairing_id"), n(a, "i_next")))

  defp derivation("Record.sealed", a) do
    record = %{sess_id: b(a, "sess_id"), seq: n(a, "seq"), sealed: <<>>}
    head = ok!(Wire.head(:record, record))
    sealed = ok!(Core.seal(b(a, "K_dir"), ok!(Core.record_nonce(record.seq)), head, b(a, "content")))
    ok!(Wire.encode(:record, %{record | sealed: sealed}))
  end

  defp derivation("ar_hash", a), do: ok!(Core.half_hash(b(a, "AR")))
  defp derivation("refresh.root", a), do: ok!(Core.refresh_root(b(a, "K_c")))

  defp derivation("refresh.PK", a) do
    ok!(
      Core.refresh(
        b(a, "pairing_id"),
        n(a, "i_next"),
        b(a, "FirstContact"),
        b(a, "AR"),
        b(a, "PK"),
        b(a, "R")
      )
    )
  end

  # ------------------------------------------------------------------ 12.10: what each signature of layer 5 covers

  defp derivation("signed.Manifest", a) do
    manifest = b(a, "Manifest")
    both(Layer5.manifest_signed(manifest), Layer5.signed_message(:manifest, decoded(:manifest, manifest)))
  end

  defp derivation("signed.PolicyTable", a) do
    table = b(a, "PolicyTable")
    both(Layer5.policy_signed(table), Layer5.signed_message(:policy_table, decoded(:policy_table, table)))
  end

  defp derivation("signed.Snapshot", a) do
    snapshot = b(a, "Snapshot")
    both(Layer5.snapshot_signed(snapshot), Layer5.signed_message(:snapshot, decoded(:snapshot, snapshot)))
  end

  defp derivation("signed.SiteRecord", a) do
    record = b(a, "SiteRecord")

    both(
      Layer5.site_record_signed(record),
      Layer5.signed_message(:site_record, decoded(:site_record, record))
    )
  end

  defp derivation("signed.OnlineKeyCert", a),
    do: signed_before(:online_key_cert, &Layer5.online_cert_signed/1, b(a, "preceding"))

  defp derivation("signed.OperatorGrant", a),
    do: signed_before(:operator_grant, &Layer5.operator_signed/1, b(a, "preceding"))

  defp derivation("signed.Withdrawal", a),
    do: signed_before(:withdrawal, &Layer5.withdraw_signed/1, b(a, "preceding"))

  defp derivation("signed.WitnessSignature", a) do
    {manifest, snapshot} = {b(a, "Manifest"), b(a, "Snapshot")}
    manifest_hash = both(Core.h(manifest), Layer5.hash(:manifest, decoded(:manifest, manifest)))

    both(
      Layer5.witness_signed(manifest_hash, snapshot),
      Layer5.witness_message(decoded(:snapshot, snapshot), manifest_hash)
    )
  end

  defp derivation("signed.WitnessSeal", a) do
    manifest = b(a, "Manifest")
    manifest_hash = both(Core.h(manifest), Layer5.hash(:manifest, decoded(:manifest, manifest)))
    {centre_id, seq, head} = {n(a, "centre_id"), n(a, "seq"), b(a, "head")}
    # `more` is the SealMore without the length before it
    more = b(a, "more")

    seal = %{
      witness_id: 0,
      centre_id: centre_id,
      seq: seq,
      head: head,
      more: decoded(:seal_more, more),
      signature: @filler
    }

    both(
      Layer5.seal_signed(manifest_hash, centre_id, seq, head, more),
      Layer5.signed_message(:witness_seal, seal, manifest_hash)
    )
  end

  # ------------------------------------------------------------------ 12.11: the tree

  defp derivation("tree.leaf_hash", a) do
    leaf = %{registry: n(a, "registry"), key: b(a, "key"), value: b(a, "value")}
    both(Layer5.leaf_hash(leaf.registry, leaf.key, leaf.value), Layer5.hash(:leaf, leaf))
  end

  defp derivation("tree.node_hash", a), do: ok!(Layer5.node_hash(b(a, "left"), b(a, "right")))

  defp derivation("tree.root", a) do
    leaves = fields(n(a, "leaves"))
    hashes = for leaf <- leaves, do: ok!(Layer5.hash(:leaf, leaf))
    assert Layer5.leaves_hashes(leaves) == {:ok, hashes}
    both(Layer5.root(hashes), Layer5.leaves_root(leaves))
  end

  # ------------------------------------------------------------------ a case this file does not understand

  # What makes this file fail on a case it does not understand, tried on cases made up here: a
  # name with no clause, bytes that differ, a field the binding has no name for, a field left
  # out, a count that is not the length of its list, a count beside no list, a list in another
  # shape, and a case without the context it needs.
  test "a case this file does not understand fails" do
    claim = %{"level" => 3, "lineages" => 2, "kex_alts" => 0}
    bytes = <<3, 2, 0, 0>>
    run = fn name, f, bytes -> check_structure(name, "made up", f, nil, bytes) end

    fails = fn text, name, f, bytes ->
      assert_raise ExUnit.AssertionError, text, fn -> run.(name, f, bytes) end
    end

    assert run.("LegClaim", claim, bytes) == [:leg_claim]
    assert_raise KeyError, fn -> run.("LegClaimOfAnotherDraft", claim, bytes) end
    fails.(~r/the two encoders differ/, "LegClaim", claim, <<3, 2, 0, 1>>)

    more = Map.put(claim, "a_field_of_another_draft", 1)
    fails.(~r/the two encoders differ/, "LegClaim", more, bytes)

    assert Wire.encode(:leg_claim, fields(more)) ==
             {:error, {:bad_arg, "unknown field a_field_of_another_draft"}}

    fewer = Map.delete(claim, "lineages")
    fails.(~r/the two encoders differ/, "LegClaim", fewer, bytes)
    assert Wire.encode(:leg_claim, fields(fewer)) == {:error, {:bad_arg, "missing field `lineages`"}}

    signatures = %{"count" => 2, "signatures" => [%{"key_index" => 0, "signature" => "00"}]}

    fails.(
      ~r/a shape this test does not know: expected a count and signatures/,
      "GovSignatures",
      signatures,
      <<>>
    )

    orphan = %{"count" => 1, "a_list_of_another_draft" => [1]}
    fails.(~r/a shape this test does not know: a count 1 beside the lists \[\]/, "LegClaim", orphan, bytes)
    keys = %{"gov_count" => 1, "gov_keys" => ["00"]}
    fails.(~r/expected objects with the one key gov_key/, "Manifest", keys, <<>>)

    fails.(
      ~r/a shape this test does not know: gov_keys without gov_count/,
      "Manifest",
      %{"gov_keys" => []},
      <<>>
    )

    assert_raise FunctionClauseError, fn -> run.("request_payload", %{}, <<>>) end

    assert_raise KeyError, fn -> decodes("LegClaimOfAnotherDraft", nil, <<>>) end

    assert_raise FunctionClauseError, fn ->
      derivation("a derivation of another draft", %{}, %{trees: [], want: <<>>})
    end

    assert_raise ExUnit.AssertionError, ~r/does not know which kind/, fn ->
      left_to_the_asker("refused by whoever asked for it", :anything)
    end
  end
end
