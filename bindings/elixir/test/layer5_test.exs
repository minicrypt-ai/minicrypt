defmodule Minicrypt.Layer5Test do
  # Layer 5 through the NIF: the tree of 12.11, the message each signature of 12.10 covers,
  # signing and verifying, and the text form of a QrPayload.
  #
  # wire_vectors_test.exs compares the same hashes, roots and signed messages with the second
  # codec's. Here each is worked from the formula of the text, with SHA-512 from Erlang's
  # :crypto and each label written out. Nothing below asks the core what the core should answer.
  #
  # The last test is the work a key centre and a witness have: a manifest, a policy table, a
  # site's record, a snapshot with its proofs, a seal, a withdrawal and a grant are made, signed,
  # encoded, read back and verified, with the binding alone.
  use ExUnit.Case, async: true

  import Minicrypt.Test.Vectors
  alias Minicrypt.Core
  alias Minicrypt.Core.Layer5
  alias Minicrypt.Core.Wire

  @zero64 <<0::512>>
  @never 0xFFFFFFFFFFFFFFFF

  # ------------------------------------------------------------------ the formulas, written here

  defp sha(x), do: :crypto.hash(:sha512, x)

  # 12.9: a label is one byte of length, then its ASCII bytes.
  defp l(text), do: <<byte_size(text)>> <> text

  defp parent(left, right), do: sha(l("MC1 node") <> left <> right)

  defp leaf_hash(%{registry: registry, key: key, value: value}),
    do: sha(l("MC1 leaf") <> <<registry>> <> key <> value)

  # k, the largest power of two less than n
  defp split(n, k \\ 1), do: if(k * 2 < n, do: split(n, k * 2), else: k)

  defp tree_root([hash]), do: hash

  defp tree_root(hashes) do
    {first, rest} = Enum.split(hashes, split(length(hashes)))
    parent(tree_root(first), tree_root(rest))
  end

  defp tree_path([_], 0), do: []

  defp tree_path(hashes, index) do
    k = split(length(hashes))
    {first, rest} = Enum.split(hashes, k)

    if index < k,
      do: tree_path(first, index) ++ [tree_root(rest)],
      else: tree_path(rest, index - k) ++ [tree_root(first)]
  end

  # ------------------------------------------------------------------ values the tests build

  defp key(tag) do
    %{signing_key: sk, public_key: pk} = ok!(Core.sig_keygen(1, fill(tag, 96)))
    {sk, pk}
  end

  # A signature of 12.10 takes a large part of a second, so several are made at once.
  defp sign_all(jobs) do
    jobs
    |> Task.async_stream(fn {sk, message} -> ok!(Layer5.sign(sk, message, fill("opt_rand", 32))) end,
      timeout: 120_000,
      ordered: true
    )
    |> Enum.map(fn {:ok, signature} -> signature end)
  end

  defp flip(bytes, at) do
    <<before::binary-size(^at), byte, rest::binary>> = bytes
    <<before::binary, Bitwise.bxor(byte, 1), rest::binary>>
  end

  defp site_leaf(tag), do: %{registry: 1, key: fill("site " <> tag, 16), value: fill("entry " <> tag, 174)}

  # Leaves as a `Leaves` holds them: the first leaf, the sites in order of key, the last leaf.
  defp leaves(sites) do
    [%{registry: 0, key: <<0::128>>, value: <<>>}] ++
      Enum.sort_by(sites, & &1.key) ++ [%{registry: 255, key: :binary.copy(<<255>>, 16), value: <<>>}]
  end

  defp manifest(gov_keys, witness_keys, centre_key) do
    %{
      version: 1,
      issued_at: 1_000,
      prev: @zero64,
      threshold: 2,
      gov_keys: gov_keys,
      quorum: 2,
      witnesses:
        for({key, i} <- Enum.with_index(witness_keys, 1), do: %{witness_id: i, operator_id: 10 + i, key: key}),
      centres: [%{centre_id: 1, operator_id: 21, status: 1, key: centre_key}]
    }
  end

  defp policy_table do
    %{
      version: 1,
      issued_at: 1_000,
      manifest_version: 1,
      kex_trusted: 0b10,
      flags: 0,
      rows: [%{centre_id: 1, start: 10, end: 20}, %{centre_id: 1, start: 500, end: @never}]
    }
  end

  defp snapshot(root, n, manifest_hash, policy_hash) do
    %{
      centre_id: 1,
      seq: 1,
      time: 1_100,
      prev: @zero64,
      root: root,
      n: n,
      manifest_version: 1,
      manifest_hash: manifest_hash,
      policy_version: 1,
      policy_hash: policy_hash
    }
  end

  defp site_record(name, identity, cert_ids) do
    %{
      site_id: ok!(Core.site_id_of(name)),
      version: 1,
      issued_at: 1_000,
      name: name,
      sig_alg: 1,
      identity: identity,
      tolerance_f: 1,
      tolerance_t: 1,
      min_centres: 3,
      min_assurance: 2,
      max_age_days: 90,
      modes: 3,
      carriers: 1,
      grants_from: 0,
      cert_ids: cert_ids
    }
  end

  defp certificate(site_id, online_key, signature),
    do: %{
      site_id: site_id,
      sig_alg: 3,
      online_key: online_key,
      not_before: 1_000,
      not_after: 2_000,
      signature: signature
    }

  defp grant(site_id, signature) do
    %{
      site_id: site_id,
      centre_id: 1,
      account_id: fill("account", 16),
      issued_at: 1_000,
      not_after: 2_000,
      signature: signature
    }
  end

  defp withdrawal(site_id, identity, signature),
    do: %{
      site_id: site_id,
      identity: identity,
      pending: fill("pending", 32),
      pending_from: 3_000,
      signature: signature
    }

  # ------------------------------------------------------------------ 12.11: the tree

  test "the tree is that of 12.11 for every number of leaves up to 33" do
    paths =
      for n <- 1..33, hashes = for(i <- 1..n, do: fill("leaf #{i} of #{n}", 64)), index <- 0..(n - 1) do
        root = tree_root(hashes)
        path = tree_path(hashes, index)
        leaf = Enum.at(hashes, index)
        what = "leaf #{index} of #{n}"

        if index == 0, do: assert(Layer5.root(hashes) == {:ok, root}, "the root of #{n} leaves")
        assert Layer5.path(hashes, index) == {:ok, path}, what
        assert Layer5.path_len(index, n) == {:ok, length(path)}, what
        assert Layer5.root_from_path(leaf, index, n, path) == {:ok, root}, what

        # a path of another length is refused, and a path with another hash gives another root
        assert Layer5.root_from_path(leaf, index, n, path ++ [leaf]) ==
                 {:error, {:tree, "a path longer than the tree is deep"}},
               what

        if path != [] do
          assert Layer5.root_from_path(leaf, index, n, tl(path)) ==
                   {:error, {:tree, "a path shorter than the tree is deep"}},
                 what

          assert {:ok, other} = Layer5.root_from_path(leaf, index, n, Enum.reverse(tl(path)) ++ [leaf])
          assert other != root, what
          assert {:ok, other} = Layer5.root_from_path(flip(leaf, 63), index, n, path)
          assert other != root, what
        end

        length(path)
      end

    IO.puts("\nlayer 5: #{length(paths)} paths in trees of 1 to 33 leaves equal to the formulas of 12.11")
    assert length(paths) == div(33 * 34, 2)
    # 12.11: a tree of 2^k leaves has paths of k hashes
    assert Enum.max(paths) == 6
  end

  test "the two hashes of the tree are the formulas of 12.11" do
    {left, right} = {fill("left", 64), fill("right", 64)}
    assert Layer5.node_hash(left, right) == {:ok, sha(<<8, "MC1 node">> <> left <> right)}
    assert Layer5.node_hash(right, left) == {:ok, sha(<<8, "MC1 node">> <> right <> left)}

    leaf = site_leaf("a")
    hash = sha(<<8, "MC1 leaf", 1>> <> leaf.key <> leaf.value)
    assert Layer5.leaf_hash(1, leaf.key, leaf.value) == {:ok, hash}
    assert Layer5.hash(:leaf, leaf) == {:ok, hash}
    assert Layer5.leaf_hash(0, <<0::128>>, <<>>) == {:ok, sha(<<8, "MC1 leaf", 0, 0::128>>)}

    # the root of one hash is that hash, and of two their node hash
    assert Layer5.root([left]) == {:ok, left}
    assert Layer5.root([left, right]) == Layer5.node_hash(left, right)
    assert Layer5.path([left, right], 0) == {:ok, [right]}
    assert Layer5.path([left, right], 1) == {:ok, [left]}
    assert Layer5.path([left], 0) == {:ok, []}
  end

  test "the length of a path follows from the index and the number of leaves" do
    lengths = fn n -> for index <- 0..(n - 1), do: ok!(Layer5.path_len(index, n)) end
    assert lengths.(1) == [0]
    assert lengths.(2) == [1, 1]
    assert lengths.(3) == [2, 2, 1]
    assert lengths.(5) == [3, 3, 3, 3, 1]
    assert lengths.(6) == [3, 3, 3, 3, 2, 2]
    assert lengths.(8) == List.duplicate(3, 8)
    # the largest tree a snapshot can name
    assert Layer5.path_len(0, 0xFFFFFFFF) == {:ok, 32}
    assert Layer5.path_len(0xFFFFFFFE, 0xFFFFFFFF) == {:ok, 31}
    assert Layer5.path_len(1, 1_002) == {:ok, 10}
  end

  test "what makes no tree is {:error, {:tree, text}}" do
    hashes = for i <- 1..3, do: fill("leaf #{i}", 64)
    [leaf | _] = hashes
    no_leaf = {:error, {:tree, "no leaf at that index"}}

    assert Layer5.root([]) == {:error, {:tree, "no leaves"}}
    assert Layer5.leaves_root([]) == {:error, {:tree, "no leaves"}}
    assert Layer5.path(hashes, 3) == no_leaf
    assert Layer5.path([], 0) == no_leaf
    assert Layer5.path_len(3, 3) == no_leaf
    assert Layer5.path_len(0, 0) == no_leaf
    assert Layer5.root_from_path(leaf, 3, 3, [leaf, leaf]) == no_leaf
    assert Layer5.root_from_path(leaf, 0, 0, []) == no_leaf
    assert Layer5.proof_leaf(leaves([]), 2) == no_leaf
    assert Layer5.proof_leaf_root(%{index: 2, Leaf: site_leaf("a"), siblings: [leaf]}, 2) == no_leaf

    # an argument that is not what the function takes is the binding's own reason
    assert {:error, {:bad_arg, _}} = Layer5.root([binary_part(leaf, 0, 63)])
    assert {:error, {:bad_arg, _}} = Layer5.root(leaf)
    assert {:error, {:bad_arg, _}} = Layer5.path(hashes, -1)
    assert {:error, {:bad_arg, _}} = Layer5.path_len(Integer.pow(2, 32), 5)
    assert {:error, {:bad_arg, _}} = Layer5.root_from_path(leaf, 0, Integer.pow(2, 32), [])
    assert {:error, {:bad_arg, _}} = Layer5.leaf_hash(256, <<0::128>>, <<>>)
    assert {:error, {:bad_arg, _}} = Layer5.leaf_hash(1, <<0::120>>, <<>>)
    assert {:error, {:bad_arg, _}} = Layer5.node_hash(leaf, binary_part(leaf, 0, 63))
  end

  test "a list of leaves gives its hashes, its root and each leaf with its path" do
    assert Layer5.first_leaf() == {:ok, %{registry: 0, key: <<0::128>>, value: <<>>}}
    assert Layer5.last_leaf() == {:ok, %{registry: 255, key: :binary.copy(<<255>>, 16), value: <<>>}}

    for count <- [0, 1, 2, 5, 9] do
      leaves = leaves(for i <- 1..count//1, do: site_leaf("#{i}"))
      n = length(leaves)
      hashes = Enum.map(leaves, &leaf_hash/1)
      root = tree_root(hashes)

      # what the codec holds as `:leaves` is what these functions take
      assert Wire.decode(:leaves, ok!(Wire.encode(:leaves, leaves))) == {:ok, leaves}
      assert hd(leaves) == ok!(Layer5.first_leaf()) and List.last(leaves) == ok!(Layer5.last_leaf())
      assert Layer5.leaves_hashes(leaves) == {:ok, hashes}
      assert Layer5.leaves_root(leaves) == {:ok, root}

      for {leaf, index} <- Enum.with_index(leaves) do
        shown = %{index: index, Leaf: leaf, siblings: tree_path(hashes, index)}
        assert Layer5.proof_leaf(leaves, index) == {:ok, shown}
        assert Layer5.proof_leaf_root(shown, n) == {:ok, root}
        # 12.11: "refuses a path that is not the length `n` and `index` give"
        assert {:error, {:tree, _}} = Layer5.proof_leaf_root(shown, n * 2 + 1)
        # as a proof carries it
        assert {:ok, <<_::48, 1, _::binary>> = proof} = Wire.encode(:proof, %{leaves: [shown]})
        assert Wire.decode(:proof, proof) == {:ok, %{leaves: [shown]}}
      end
    end

    # These read the list and do not ask whether it would encode: leaves out of order have a
    # root, and the codec refuses them.
    unordered = [site_leaf("b"), site_leaf("a")]

    assert Layer5.leaves_root(unordered) ==
             {:ok, parent(leaf_hash(site_leaf("b")), leaf_hash(site_leaf("a")))}

    assert {:error, {:malformed, _}} = Wire.encode(:leaves, unordered)
  end

  # ------------------------------------------------------------------ 12.10: what each signature covers

  test "the message each signature covers is its label and its bytes" do
    {gov, witness, centre, identity} =
      {fill("gov", 64), fill("witness", 64), fill("centre", 64), fill("identity", 64)}

    manifest = manifest([gov, fill("gov 2", 64)], [witness, fill("witness 2", 64)], centre)
    table = policy_table()
    snapshot = snapshot(fill("root", 64), 7, fill("manifest hash", 64), fill("policy hash", 64))
    record = site_record("example.com", identity, [fill("cert id", 16)])
    assert record.site_id == binary_part(sha(l("MC1 site") <> "example.com"), 0, 16)
    # a name is bytes: a decoder checks a record's site_id whatever bytes its name holds
    odd = <<0xFF, 0xFE, "example">>
    assert Core.site_id_of(odd) == {:ok, binary_part(sha(l("MC1 site") <> odd), 0, 16)}
    assert {:error, {:bad_arg, _}} = Core.site_id(odd)
    assert {:ok, _} = Wire.encode(:site_record, site_record(odd, identity, []))

    # the four bodies: the label and the whole structure, and H over the whole structure
    for {structure, fields, label, by_function, size} <- [
          {:manifest, manifest, "MC1 manifest", &Layer5.manifest_signed/1, 87 + 2 * 64 + 2 * 68 + 69},
          {:policy_table, table, "MC1 policy", &Layer5.policy_signed/1, 26 + 2 * 18},
          {:snapshot, snapshot, "MC1 snapshot", &Layer5.snapshot_signed/1, 292},
          {:site_record, record, "MC1 site record", &Layer5.site_record_signed/1, 144}
        ] do
      bytes = ok!(Wire.encode(structure, fields))
      assert byte_size(bytes) == size, "#{structure}: the size 12.10 gives"
      assert by_function.(bytes) == {:ok, l(label) <> bytes}, "#{structure}"
      assert Layer5.signed_message(structure, fields) == {:ok, l(label) <> bytes}, "#{structure}"
      assert Layer5.hash(structure, fields) == {:ok, sha(bytes)}, "#{structure}"
    end

    # the three that end with their signature: the label and the bytes before it
    site_id = record.site_id
    signature = fill("signature", 29_792)

    for {structure, with_signature, label, by_function, before} <- [
          {:online_key_cert, &certificate(site_id, fill("online", 32), &1), "MC1 online cert",
           &Layer5.online_cert_signed/1, 71},
          {:operator_grant, &grant(site_id, &1), "MC1 operator", &Layer5.operator_signed/1, 56},
          {:withdrawal, &withdrawal(site_id, identity, &1), "MC1 withdraw", &Layer5.withdraw_signed/1, 126}
        ] do
      fields = with_signature.(signature)
      bytes = ok!(Wire.encode(structure, fields))
      assert byte_size(bytes) == before + 29_792, "#{structure}"
      first = binary_part(bytes, 0, before)
      assert by_function.(first) == {:ok, l(label) <> first}, "#{structure}"

      # neither reads the signature, so it is the same before there is one
      for fields <- [fields, with_signature.(<<>>)] do
        assert Layer5.before_signature(structure, fields) == {:ok, first}, "#{structure}"
        assert Layer5.signed_message(structure, fields) == {:ok, l(label) <> first}, "#{structure}"
      end
    end

    # 12.9: cert_id is over all the bytes of the certificate, signature included
    cert = certificate(site_id, fill("online", 32), signature)
    cert_bytes = ok!(Wire.encode(:online_key_cert, cert))
    assert Layer5.cert_id(cert) == {:ok, binary_part(sha(l("MC1 cert") <> cert_bytes), 0, 16)}
    assert Layer5.cert_id(cert) == Core.cert_id(cert_bytes)
    assert Layer5.cert_id(%{cert | signature: flip(signature, 29_791)}) != Layer5.cert_id(cert)

    # 12.9: identity_hash, of the key a record carries and of the key that signs a withdrawal
    identity_hash = binary_part(sha(l("MC1 identity") <> <<1>> <> identity), 0, 32)
    assert Layer5.identity_hash(:site_record, record) == {:ok, identity_hash}
    assert Layer5.identity_hash(:withdrawal, withdrawal(site_id, identity, <<>>)) == {:ok, identity_hash}
    assert Layer5.identity_hash(:site_record, record) == Core.identity_hash(1, identity)
    # the method reads the map and does not ask whether the record would encode
    assert Layer5.identity_hash(:site_record, %{record | sig_alg: 2}) == Core.identity_hash(2, identity)

    # a witness's signature: the label, H(Manifest), the Snapshot
    manifest_hash = sha(ok!(Wire.encode(:manifest, manifest)))
    snapshot_bytes = ok!(Wire.encode(:snapshot, snapshot))
    witness_message = l("MC1 witness") <> manifest_hash <> snapshot_bytes
    assert Layer5.witness_signed(manifest_hash, snapshot_bytes) == {:ok, witness_message}
    assert Layer5.witness_message(snapshot, manifest_hash) == {:ok, witness_message}
    assert Layer5.witness_message(snapshot, flip(manifest_hash, 0)) != {:ok, witness_message}

    # a seal: "MC1 seal" || H(Manifest) || centre_id || seq || head || H(more)
    head = sha(snapshot_bytes)

    more = %{
      checked_seq: 1,
      checked_hash: head,
      notices: [%{site_id: site_id, pending: fill("pending", 32), pending_from: 3_000, since: 1_500}],
      objections: [withdrawal(site_id, identity, signature)]
    }

    more_bytes = ok!(Wire.encode(:seal_more, more))
    assert byte_size(more_bytes) == 76 + 64 + 29_918
    seal = %{witness_id: 2, centre_id: 0x0102, seq: 0x0304, head: head, more: more, signature: <<>>}
    seal_message = l("MC1 seal") <> manifest_hash <> <<0x0102::16, 0x0304::64>> <> head <> sha(more_bytes)
    assert Layer5.seal_signed(manifest_hash, 0x0102, 0x0304, head, more_bytes) == {:ok, seal_message}
    assert Layer5.signed_message(:witness_seal, seal, manifest_hash) == {:ok, seal_message}
    # the witness_id of a seal is not under its signature
    assert Layer5.signed_message(:witness_seal, %{seal | witness_id: 3}, manifest_hash) == {:ok, seal_message}
    # the `more` of an encoded seal is those bytes, with their length before them
    seal_bytes = ok!(Wire.encode(:witness_seal, %{seal | signature: signature}))
    assert byte_size(seal_bytes) == 29_878 + byte_size(more_bytes)

    assert binary_part(seal_bytes, 6 + 2 + 2 + 8 + 64, 4 + byte_size(more_bytes)) ==
             <<byte_size(more_bytes)::32>> <> more_bytes
  end

  test "a structure without the method is an error" do
    snapshot = snapshot(@zero64, 2, @zero64, @zero64)
    grant = grant(fill("site", 16), <<>>)

    assert Layer5.hash(:operator_grant, grant) ==
             {:error, {:bad_arg, "operator_grant is not a structure with a hash"}}

    assert {:error, {:bad_arg, _}} = Layer5.hash(:no_such_structure, %{})
    assert {:error, {:bad_arg, _}} = Layer5.hash("snapshot", snapshot)
    assert {:error, {:bad_arg, _}} = Layer5.signed_message(:leaf, site_leaf("a"))
    assert {:error, {:bad_arg, _}} = Layer5.signed_message(:witness_seal, %{})
    # with a manifest hash, only a seal
    assert {:error, {:bad_arg, _}} = Layer5.signed_message(:snapshot, snapshot, @zero64)
    assert {:error, {:bad_arg, _}} = Layer5.before_signature(:snapshot, snapshot)
    assert {:error, {:bad_arg, _}} = Layer5.identity_hash(:operator_grant, grant)

    # a field that is missing, and one the structure does not have
    assert Layer5.hash(:snapshot, Map.delete(snapshot, :seq)) == {:error, {:bad_arg, "missing field `seq`"}}
    assert {:error, {:bad_arg, "unknown field" <> _}} = Layer5.hash(:snapshot, Map.put(snapshot, :more, 1))
    assert {:error, {:bad_arg, _}} = Layer5.signed_message(:operator_grant, Map.delete(grant, :signature))
    assert {:error, {:bad_arg, _}} = Layer5.witness_message(snapshot, <<0::504>>)
  end

  # ------------------------------------------------------------------ 12.10: signing and verifying

  test "sign and verify are those of sig_alg 1" do
    {sk, pk} = key("a signer")
    {_, other} = key("another signer")
    message = ok!(Layer5.snapshot_signed("the bytes of a snapshot"))
    opt_rand = fill("opt_rand", 32)

    [deterministic, hedged, core_deterministic, core_hedged] =
      [
        fn -> Layer5.sign(sk, message, nil) end,
        fn -> Layer5.sign(sk, message, opt_rand) end,
        fn -> Core.sign(1, sk, message, nil) end,
        fn -> Core.sign(1, sk, message, opt_rand) end
      ]
      |> Enum.map(&Task.async/1)
      |> Task.await_many(120_000)
      |> Enum.map(&ok!/1)

    # 12.10: a signature of layer 5 is always made by a sig_alg 1 key, and is always 29,792 bytes
    assert {byte_size(pk), byte_size(deterministic), byte_size(hedged)} == {64, 29_792, 29_792}
    # pq_test.exs compares Core.sign with OpenSSL's, deterministic and hedged
    assert deterministic == core_deterministic
    assert hedged == core_hedged
    assert hedged != deterministic

    for signature <- [deterministic, hedged] do
      assert Layer5.verify(pk, message, signature) == :ok
      assert Core.verify(1, pk, message, signature) == :ok
      assert Layer5.verify(pk, message <> <<0>>, signature) == {:error, :signature}

      assert Layer5.verify(pk, ok!(Layer5.manifest_signed("the bytes of a snapshot")), signature) ==
               {:error, :signature}

      assert Layer5.verify(other, message, signature) == {:error, :signature}
      assert Layer5.verify(pk, message, flip(signature, 1_000)) == {:error, :signature}
      assert Layer5.verify(pk, message, binary_part(signature, 0, 29_791)) == {:error, :signature}
      assert Layer5.verify(pk, signature, message) == {:error, :signature}
    end

    # a key of another length or another algorithm, and randomness of another length
    %{signing_key: sk3, public_key: pk3} = ok!(Core.sig_keygen(3, fill("online", 48)))
    assert Layer5.sign(sk3, message, nil) == {:error, :signature}
    assert Layer5.sign(binary_part(sk, 0, byte_size(sk) - 1), message, nil) == {:error, :signature}
    assert Layer5.sign(sk, message, binary_part(opt_rand, 0, 31)) == {:error, :signature}
    assert Layer5.sign(message, sk, nil) == {:error, :signature}
    assert {:error, {:bad_arg, _}} = Layer5.verify(pk3, message, deterministic)
    assert {:error, {:bad_arg, _}} = Layer5.sign(sk, message, :none)
  end

  # ------------------------------------------------------------------ 12.4: a QrPayload as text

  test "a QrPayload as text is the base64url of its bytes, with no padding" do
    cases = for %{"name" => "QrPayload"} = s <- load("wire_vectors.json")["structures"], do: s
    assert length(cases) == 7

    layouts =
      for %{"fields" => f, "hex" => bytes} <- cases do
        payload = f |> Map.delete("check") |> fields()
        # the text, by Elixir's encoder
        text = Base.url_encode64(hex(bytes), padding: false)
        assert Wire.qr_payload_to_text(payload) == {:ok, text}
        assert Wire.qr_payload_from_text(text) == {:ok, payload}
        assert text =~ ~r/\A[A-Za-z0-9_-]+\z/

        # 12.4: a reader refuses any other character, padding, and what is not one whole payload
        not_text = {:error, {:malformed, "text that is not base64url without padding"}}
        assert Wire.qr_payload_from_text(text <> "=") == not_text
        assert Wire.qr_payload_from_text("+" <> binary_part(text, 1, byte_size(text) - 1)) == not_text
        assert Wire.qr_payload_from_text(<<0xFF>> <> binary_part(text, 1, byte_size(text) - 1)) == not_text
        assert Wire.qr_payload_from_text(text <> "\n") == not_text
        assert {:error, {:malformed, _}} = Wire.qr_payload_from_text(text <> "AAAA")

        assert {:error, {:malformed, _}} =
                 Wire.qr_payload_from_text(binary_part(text, 0, byte_size(text) - 4))

        assert {:error, {:malformed, _}} = Wire.qr_payload_from_text(Base.encode16(hex(bytes)))

        # the two layouts of an entry
        [entry | _] = payload.centres
        if Map.has_key?(entry, :t), do: :transfer, else: :seeds
      end

    assert Enum.sort(Enum.uniq(layouts)) == [:seeds, :transfer]
    assert {:error, {:malformed, _}} = Wire.qr_payload_from_text("")

    # what is not a payload is an error, in either layout
    seed = %{centre_id: 1, s: fill("s", 32)}
    payload = %{flags: 0, introducer_id: fill("introducer", 16), enrol_id: fill("enrol", 16), centres: [seed]}
    assert {:ok, _} = Wire.qr_payload_to_text(payload)

    assert Wire.encode(:qr_payload, payload) ==
             {:ok, Base.url_decode64!(ok!(Wire.qr_payload_to_text(payload)), padding: false)}

    assert {:error, {:malformed, _}} = Wire.qr_payload_to_text(%{payload | centres: []})
    assert {:error, {:bad_arg, _}} = Wire.qr_payload_to_text(%{payload | centres: [1]})
    assert {:error, {:bad_arg, _}} = Wire.qr_payload_to_text(%{payload | centres: :none})

    assert {:error, {:bad_arg, _}} =
             Wire.qr_payload_to_text(%{payload | centres: [seed, Map.put(seed, :t, <<>>)]})

    assert {:error, {:bad_arg, _}} =
             Wire.qr_payload_to_text(%{payload | centres: [Map.put(seed, :t, <<>>), seed]})

    assert {:error, {:bad_arg, _}} = Wire.qr_payload_to_text(Map.delete(payload, :centres))
    assert {:error, {:bad_arg, _}} = Wire.encode(:qr_payload, Map.put(payload, :entries, []))
  end

  # ------------------------------------------------------------------ 12.6: what a fetch returns

  test "what a fetch returns is read as the kind that was asked for" do
    kinds = %{
      1 => {"FetchKind1Data", :fetched_issue},
      2 => {"OnlineKeyCert", :online_key_cert},
      3 => {"SiteAnswer", :site_answer},
      4 => {"PolicyMessage", :policy_message},
      5 => {"SnapshotMessage", :snapshot_message},
      6 => {"ManifestMessage", :manifest_message}
    }

    cases =
      for %{"name" => name, "hex" => bytes} <- load("wire_vectors.json")["structures"],
          {kind, {^name, structure}} <- kinds,
          do: {kind, structure, hex(bytes)}

    assert cases |> Enum.map(&elem(&1, 0)) |> Enum.uniq() |> Enum.sort() == [1, 2, 3, 4, 5, 6]

    read =
      for {kind, structure, data} <- cases, asked <- 0..7 do
        if asked == kind do
          # the fields are those the decoder of the structure gives
          assert Wire.fetched(asked, data) == {:ok, {structure, ok!(Wire.decode(structure, data))}}
          assert {:error, {:malformed, _}} = Wire.fetched(asked, data <> <<0>>)
          assert {:error, {:malformed, _}} = Wire.fetched(asked, binary_part(data, 0, byte_size(data) - 1))
        else
          assert {:error, {:malformed, _}} = Wire.fetched(asked, data), "kind #{kind} read as kind #{asked}"
        end
      end

    IO.puts(
      "\nlayer 5: #{length(cases)} fetched structures read as each of 8 kinds, #{length(read)} readings"
    )

    assert {:error, {:bad_arg, _}} = Wire.fetched(256, <<>>)
    assert {:error, {:bad_arg, _}} = Wire.fetched(:snapshot, <<>>)
  end

  # ------------------------------------------------------------------ a centre, a witness and a reader

  test "a centre publishes and a witness and a reader check, with the binding alone" do
    [
      {gov0_sk, gov0},
      {gov1_sk, gov1},
      {centre_sk, centre_key},
      {w1_sk, w1},
      {w2_sk, w2},
      {identity_sk, identity}
    ] =
      ~w(gov0 gov1 centre witness1 witness2 identity)
      |> Task.async_stream(&key/1, timeout: 120_000)
      |> Enum.map(fn {:ok, pair} -> pair end)

    %{public_key: online_key} = ok!(Core.sig_keygen(3, fill("online", 48)))

    # ---- governance makes a manifest and a policy table, the site its certificate, a
    # withdrawal and a grant
    manifest = manifest([gov0, gov1], [w1, w2], centre_key)
    table = policy_table()
    name = "example.org"
    site_id = ok!(Core.site_id_of(name))
    assert Core.site_id(name) == {:ok, site_id}
    sign = fn structure, fields -> ok!(Layer5.signed_message(structure, fields)) end

    [m0, m1, p0, p1, cert_signature, withdrawal_signature, grant_signature] =
      sign_all([
        {gov0_sk, sign.(:manifest, manifest)},
        {gov1_sk, sign.(:manifest, manifest)},
        {gov0_sk, sign.(:policy_table, table)},
        {gov1_sk, sign.(:policy_table, table)},
        {identity_sk, sign.(:online_key_cert, certificate(site_id, online_key, <<>>))},
        {identity_sk, sign.(:withdrawal, withdrawal(site_id, identity, <<>>))},
        {identity_sk, sign.(:operator_grant, grant(site_id, <<>>))}
      ])

    manifest_message =
      ok!(
        Wire.encode(:manifest_message, %{
          Manifest: manifest,
          GovSignatures: [%{key_index: 0, signature: m0}, %{key_index: 1, signature: m1}]
        })
      )

    policy_message =
      ok!(
        Wire.encode(:policy_message, %{
          PolicyTable: table,
          GovSignatures: [%{key_index: 0, signature: p0}, %{key_index: 1, signature: p1}]
        })
      )

    # ---- the site registers: its record lists the certificate by its cert_id
    cert = certificate(site_id, online_key, cert_signature)
    cert_bytes = ok!(Wire.encode(:online_key_cert, cert))
    assert byte_size(cert_bytes) == 29_863
    record = site_record(name, identity, [ok!(Layer5.cert_id(cert))])

    # ---- the centre makes the site's entry, its tree and its snapshot
    entry = %{
      status: 1,
      record_version: record.version,
      record_hash: ok!(Layer5.hash(:site_record, record)),
      identity_hash: ok!(Layer5.identity_hash(:site_record, record)),
      validated_at: 1_050,
      method: 1,
      g: 0,
      E_eff: 0,
      component_id: <<0::128>>,
      pending: <<0::256>>,
      pending_from: 0
    }

    value = ok!(Wire.encode(:site_entry, entry))
    assert byte_size(value) == 174
    leaves = leaves([%{registry: 1, key: site_id, value: value} | for(i <- 1..4, do: site_leaf("#{i}"))])
    n = length(leaves)
    manifest_hash = ok!(Layer5.hash(:manifest, manifest))

    snapshot =
      snapshot(ok!(Layer5.leaves_root(leaves)), n, manifest_hash, ok!(Layer5.hash(:policy_table, table)))

    [record_signature, snapshot_signature] =
      sign_all([{identity_sk, sign.(:site_record, record)}, {centre_sk, sign.(:snapshot, snapshot)}])

    signed_record = %{SiteRecord: record, signature: record_signature, certificates: [cert]}
    registration = ok!(Wire.encode(:site_registration, %{purpose: 1, SignedRecord: signed_record}))
    assert Wire.decode(:site_registration, registration) == {:ok, %{purpose: 1, SignedRecord: signed_record}}
    # 12.11: with purpose 2 the SignedRecord carries no certificates
    assert {:error, {:malformed, _}} =
             Wire.encode(:site_registration, %{purpose: 2, SignedRecord: signed_record})

    assert {:ok, _} =
             Wire.encode(:site_registration, %{purpose: 2, SignedRecord: %{signed_record | certificates: []}})

    # ---- the centre asks each witness to sign, with the leaves
    shown = %{
      Snapshot: snapshot,
      flags: 3,
      signature: snapshot_signature,
      witness_signatures: [],
      Leaves: leaves
    }

    request = ok!(Wire.encode(:witness_request, %{ask: 1, snapshots: [shown]}))

    # ---- each witness holds the manifest. It reads the request, checks the centre's signature
    # and the tree, and signs.
    witness = fn witness_id, sk ->
      assert {:ok, %{ask: 1, snapshots: snapshots}} = Wire.decode(:witness_request, request)
      %{Snapshot: asked, signature: centre_signature, Leaves: shown_leaves} = List.last(snapshots)
      [%{key: key}] = Enum.filter(manifest.centres, &(&1.centre_id == asked.centre_id))
      assert Layer5.verify(key, ok!(Layer5.signed_message(:snapshot, asked)), centre_signature) == :ok
      assert asked.manifest_hash == ok!(Layer5.hash(:manifest, manifest))
      assert asked.n == length(shown_leaves)
      assert Layer5.leaves_root(shown_leaves) == {:ok, asked.root}
      {witness_id, sk, ok!(Layer5.witness_message(asked, asked.manifest_hash))}
    end

    [{1, _, to_sign_1}, {2, _, to_sign_2}] = [witness.(1, w1_sk), witness.(2, w2_sk)]
    assert to_sign_1 == to_sign_2

    head = ok!(Layer5.hash(:snapshot, snapshot))
    w = withdrawal(site_id, identity, withdrawal_signature)

    more = %{
      checked_seq: 1,
      checked_hash: head,
      notices: [%{site_id: site_id, pending: w.pending, pending_from: w.pending_from, since: 1_500}],
      objections: [w]
    }

    seal = %{witness_id: 1, centre_id: 1, seq: 1, head: head, more: more, signature: <<>>}

    [ws1, ws2, seal_signature] =
      sign_all([
        {w1_sk, to_sign_1},
        {w2_sk, to_sign_2},
        {w1_sk, ok!(Layer5.signed_message(:witness_seal, seal, manifest_hash))}
      ])

    answers =
      for {witness_id, signature} <- [{1, ws1}, {2, ws2}] do
        answer = ok!(Wire.encode(:witness_signature, %{witness_id: witness_id, signature: signature}))
        assert byte_size(answer) == 29_800
        answer
      end

    # ---- the centre serves the snapshot with the witnesses' signatures, and the site with a proof
    witness_signatures = for answer <- answers, do: ok!(Wire.decode(:witness_signature, answer))

    served = %{
      Snapshot: snapshot,
      flags: 1,
      signature: snapshot_signature,
      witness_signatures: witness_signatures
    }

    snapshot_message = ok!(Wire.encode(:snapshot_message, %{ShownSnapshot: served}))
    assert byte_size(snapshot_message) == 6 + 292 + 1 + 29_792 + 1 + 2 * 29_800
    index = Enum.find_index(leaves, &(&1.key == site_id))

    site_answer =
      ok!(
        Wire.encode(:site_answer, %{
          centre_id: 1,
          seq: 1,
          present: 1,
          SignedRecord: signed_record,
          Proof: %{leaves: [ok!(Layer5.proof_leaf(leaves, index))]}
        })
      )

    # ---- a reader holds the first manifest's keys, pinned (10.3), and these four messages
    pinned = [gov0, gov1]

    counted = fn structure, fields, signatures, keys ->
      message = ok!(Layer5.signed_message(structure, fields))
      Enum.count(signatures, &(Layer5.verify(Enum.at(keys, &1.key_index), message, &1.signature) == :ok))
    end

    assert {:ok, {:manifest_message, %{Manifest: read_manifest, GovSignatures: signatures}}} =
             Wire.fetched(6, manifest_message)

    assert read_manifest == manifest and read_manifest.gov_keys == pinned
    assert counted.(:manifest, read_manifest, signatures, pinned) == 2
    assert read_manifest.threshold == 2
    # a signature over another manifest is not counted
    assert counted.(:manifest, %{read_manifest | version: 2}, signatures, pinned) == 0
    assert counted.(:manifest, read_manifest, signatures, Enum.reverse(pinned)) == 0

    assert {:ok, {:policy_message, %{PolicyTable: read_table, GovSignatures: signatures}}} =
             Wire.fetched(4, policy_message)

    assert read_table == table
    assert counted.(:policy_table, read_table, signatures, read_manifest.gov_keys) == 2
    # a policy signature is not a manifest signature: the labels differ
    assert Layer5.verify(gov0, ok!(Layer5.manifest_signed(ok!(Wire.encode(:policy_table, table)))), p0) ==
             {:error, :signature}

    assert {:ok, {:snapshot_message, %{ShownSnapshot: read_shown}}} = Wire.fetched(5, snapshot_message)
    assert read_shown == served
    read_snapshot = read_shown[:Snapshot]
    [%{key: read_centre_key}] = read_manifest.centres

    assert Layer5.verify(
             read_centre_key,
             ok!(Layer5.signed_message(:snapshot, read_snapshot)),
             read_shown.signature
           ) == :ok

    assert read_snapshot.manifest_hash == ok!(Layer5.hash(:manifest, read_manifest))
    assert read_snapshot.policy_hash == ok!(Layer5.hash(:policy_table, read_table))
    witness_message = ok!(Layer5.witness_message(read_snapshot, read_snapshot.manifest_hash))

    verified =
      for %{witness_id: id, signature: signature} <- read_shown.witness_signatures,
          %{witness_id: ^id, key: key} <- read_manifest.witnesses,
          Layer5.verify(key, witness_message, signature) == :ok,
          do: id

    assert verified == [1, 2] and length(verified) >= read_manifest.quorum
    # a witness's signature is not the centre's, and is under the manifest the witness held
    assert Layer5.verify(w1, ok!(Layer5.signed_message(:snapshot, read_snapshot)), ws1) ==
             {:error, :signature}

    assert Layer5.verify(w1, ok!(Layer5.witness_message(read_snapshot, head)), ws1) == {:error, :signature}
    assert Layer5.verify(w2, witness_message, ws1) == {:error, :signature}

    assert {:ok, {:site_answer, %{present: 1, SignedRecord: read_signed, Proof: %{leaves: [shown_leaf]}}}} =
             Wire.fetched(3, site_answer)

    assert Layer5.proof_leaf_root(shown_leaf, read_snapshot.n) == {:ok, read_snapshot.root}
    %{SiteRecord: read_record, signature: read_signature, certificates: [read_cert]} = read_signed
    assert shown_leaf[:Leaf].registry == 1 and shown_leaf[:Leaf].key == read_record.site_id
    assert {:ok, read_entry} = Wire.decode(:site_entry, shown_leaf[:Leaf].value)
    assert read_entry == entry
    assert read_entry.record_hash == ok!(Layer5.hash(:site_record, read_record))
    assert read_entry.identity_hash == ok!(Layer5.identity_hash(:site_record, read_record))

    assert Layer5.verify(
             read_record.identity,
             ok!(Layer5.signed_message(:site_record, read_record)),
             read_signature
           ) == :ok

    assert Layer5.verify(
             read_record.identity,
             ok!(Layer5.signed_message(:online_key_cert, read_cert)),
             read_cert.signature
           ) == :ok

    assert ok!(Layer5.cert_id(read_cert)) in read_record.cert_ids
    assert Wire.fetched(2, cert_bytes) == {:ok, {:online_key_cert, read_cert}}
    # the record's signature does not verify over a record with another policy
    assert Layer5.verify(
             identity,
             ok!(Layer5.signed_message(:site_record, %{read_record | min_centres: 1})),
             read_signature
           ) == {:error, :signature}

    # ---- a site the centre does not hold: two neighbours, and the key between them
    missing = fill("a site that is not there", 16)
    below = Enum.count(leaves, &({&1.registry, &1.key} < {1, missing})) - 1

    absent =
      ok!(
        Wire.encode(:site_answer, %{
          centre_id: 1,
          seq: 1,
          present: 0,
          Proof: %{leaves: for(i <- [below, below + 1], do: ok!(Layer5.proof_leaf(leaves, i)))}
        })
      )

    assert {:ok, {:site_answer, %{present: 0, Proof: %{leaves: [a, b]}} = read_absent}} =
             Wire.fetched(3, absent)

    refute Map.has_key?(read_absent, :SignedRecord)
    assert b.index == a.index + 1

    assert {a[:Leaf].registry, a[:Leaf].key} < {1, missing} and
             {1, missing} < {b[:Leaf].registry, b[:Leaf].key}

    assert Layer5.proof_leaf_root(a, read_snapshot.n) == {:ok, read_snapshot.root}
    assert Layer5.proof_leaf_root(b, read_snapshot.n) == {:ok, read_snapshot.root}
    # a leaf shown at another index does not give the root
    assert Layer5.proof_leaf_root(%{a | index: b.index}, read_snapshot.n) != {:ok, read_snapshot.root}

    # ---- a witness seals, and a witness of the next roster reads the seal in a WitnessStart
    seal_bytes = ok!(Wire.encode(:witness_seal, %{seal | signature: seal_signature}))

    start =
      ok!(Wire.encode(:witness_start, %{centre_id: 1, seals: [seal_bytes, "not a seal"], snapshots: [shown]}))

    assert {:ok, %{centre_id: 1, seals: [first, second], snapshots: [^shown]}} =
             Wire.decode(:witness_start, start)

    # 12.11: a seal is opaque to the decoder of the message, and one that fails is set aside
    assert {:error, {:malformed, _}} = Wire.decode(:witness_seal, second)
    assert {:ok, read_seal} = Wire.decode(:witness_seal, first)
    assert read_seal.more == more and read_seal.head == ok!(Layer5.hash(:snapshot, snapshot))
    [%{key: sealer}] = Enum.filter(manifest.witnesses, &(&1.witness_id == read_seal.witness_id))

    assert Layer5.verify(
             sealer,
             ok!(Layer5.signed_message(:witness_seal, read_seal, manifest_hash)),
             read_seal.signature
           ) == :ok

    # a seal is addressed to one manifest
    assert Layer5.verify(
             sealer,
             ok!(Layer5.signed_message(:witness_seal, read_seal, head)),
             read_seal.signature
           ) == {:error, :signature}

    # ---- the withdrawal the seal carries, as it goes to a witness
    [objection] = read_seal.more.objections
    to_witness = ok!(Wire.encode(:witness_withdrawal, %{centre_id: 1, Withdrawal: objection}))
    assert byte_size(to_witness) == 29_926
    assert {:ok, %{centre_id: 1, Withdrawal: read_withdrawal}} = Wire.decode(:witness_withdrawal, to_witness)
    # 12.10: it is signed by the key the entry shows
    assert Layer5.identity_hash(:withdrawal, read_withdrawal) == {:ok, read_entry.identity_hash}

    assert Layer5.verify(
             read_withdrawal.identity,
             ok!(Layer5.signed_message(:withdrawal, read_withdrawal)),
             read_withdrawal.signature
           ) == :ok

    # ---- an operator's device presents its grant with request type 9
    presented = {:present_grant, grant(site_id, grant_signature)}
    assert Wire.req_type(presented) == {:ok, 9}
    payload = ok!(Wire.request_to_payload(presented))
    assert byte_size(payload) == 29_848
    assert Wire.encode(:operator_grant, elem(presented, 1)) == {:ok, payload}
    assert {:ok, {:present_grant, read_grant}} = Wire.request_from_payload(9, payload)

    assert Layer5.verify(
             read_record.identity,
             ok!(Layer5.signed_message(:operator_grant, read_grant)),
             read_grant.signature
           ) == :ok

    assert Layer5.verify(
             read_record.identity,
             ok!(Layer5.signed_message(:operator_grant, %{read_grant | not_after: 2_001})),
             read_grant.signature
           ) == {:error, :signature}

    assert Wire.response_to_payload(9, {:empty, %{}}) == {:ok, <<>>}

    IO.puts(
      "\nlayer 5: 12 signatures made and verified over a manifest, a policy table, a snapshot, a record, a certificate, a seal, a withdrawal and a grant"
    )
  end
end
