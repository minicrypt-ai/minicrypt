defmodule Centre.Layer5Test do
  @moduledoc """
  The centre's own part of layer 5 (section 10): what it accepts from governance as a reader
  does (10.3, 10.10), its snapshots and their tree (10.2, 10.4), what it answers when asked
  for a site (12.11), and its half of a witness's round (10.5).

  Governance here is `Centre.Layer5.TestGovernance`. Every signature is a real one, and every
  check of one is the real check.
  """
  use Centre.DataCase, async: false

  import Centre.Test.Peer

  alias Centre.Layer5
  alias Centre.Layer5.{Keys, Reader, TestGovernance, Witnesses}
  alias Centre.Protocol.Registration
  alias Centre.Registry
  alias Centre.Store.{Site, SiteCert, SiteGrant, Snapshot, WitnessSignature}
  alias Minicrypt.Core
  alias Minicrypt.Core.Layer5, as: L5
  alias Minicrypt.Core.Wire

  @day 86_400
  @zero64 <<0::512>>

  defmodule Clock do
    @moduledoc "A clock a test sets, for what the centre does by its own clock."
    def now, do: :persistent_term.get(__MODULE__)
    def set(now), do: :persistent_term.put(__MODULE__, now)
  end

  defmodule Stub do
    @moduledoc "A plug that is one function: what a witness's endpoint answers in a test."
    def init(fun), do: fun
    def call(conn, fun), do: fun.(conn)
  end

  setup do
    {:ok, env: env(), rand: peer_rand()}
  end

  # A real HTTP listener on this machine that answers with `fun`. Returns its URL.
  defp listen(fun) do
    {:ok, server} =
      Bandit.start_link(
        plug: {Stub, fun},
        scheme: :http,
        ip: {127, 0, 0, 1},
        port: 0,
        startup_log: false
      )

    {:ok, {_address, port}} = ThousandIsland.listener_info(server)
    "http://127.0.0.1:#{port}"
  end

  # A URL on this machine that nobody listens at.
  defp nowhere do
    {:ok, socket} = :gen_tcp.listen(0, ip: {127, 0, 0, 1})
    {:ok, port} = :inet.port(socket)
    :ok = :gen_tcp.close(socket)
    "http://127.0.0.1:#{port}"
  end

  # A message of governance, signed by the keys given as `{key_index, key pair}`.
  defp signed_by(:manifest, fields, signers),
    do: message(:manifest, :manifest_message, :Manifest, fields, signers)

  defp signed_by(:policy, fields, signers),
    do: message(:policy_table, :policy_message, :PolicyTable, fields, signers)

  defp message(structure, type, field, fields, signers) do
    signed = ok!(L5.signed_message(structure, fields))

    signatures =
      for {index, key} <- signers,
          do: %{key_index: index, signature: Keys.sign(key.signing_key, signed)}

    ok!(Wire.encode(type, %{field => fields, :GovSignatures => signatures}))
  end

  defp gov(index), do: Enum.at(TestGovernance.governance_keys(), index)
  defp stranger(n \\ 0), do: TestGovernance.key("stranger #{n}")

  defp read_manifest(fields, signers \\ [0, 1]) do
    {:ok, read} = Reader.manifest(TestGovernance.manifest_message(fields, signers))
    read
  end

  defp read_policy(fields, signers \\ [0, 1]) do
    {:ok, read} = Reader.policy(TestGovernance.policy_message(fields, signers))
    read
  end

  # The fields of the manifest after `held`, as governance would issue it.
  defp next(held, opts \\ []) do
    TestGovernance.manifest(
      Keyword.merge(
        [
          version: held.version + 1,
          issued_at: held.fields.issued_at + 1,
          prev: held.hash,
          witnesses: Enum.map(held.fields.witnesses, & &1.witness_id),
          centres: Enum.map(held.fields.centres, &{&1.centre_id, &1.operator_id, &1.status})
        ],
        opts
      )
    )
  end

  defp snapshot(seq) do
    row = Repo.get!(Snapshot, seq)

    %{
      row: row,
      fields: ok!(Wire.decode(:snapshot, row.snapshot)),
      leaves: row.leaves && ok!(Wire.decode(:leaves, row.leaves))
    }
  end

  defp entry_of(seq, site_id) do
    leaf = Enum.find(snapshot(seq).leaves, &(&1.key == site_id and &1.registry == 1))
    leaf && ok!(Wire.decode(:site_entry, leaf.value))
  end

  # ------------------------------------------------------------------ 10.3: the manifest, as a reader

  describe "the next manifest (10.3, 10.10)" do
    setup do
      held =
        read_manifest(
          TestGovernance.manifest(witnesses: [1, 2, 3], centres: [{1, 1, 1}, {2, 2, 1}])
        )

      {:ok, held: held}
    end

    test "numbered one above, naming the hash of the one held, dated later, signed by a threshold",
         %{held: held} do
      assert held.hash == ok!(L5.hash(:manifest, held.fields))
      assert :ok = Reader.next_manifest(held, read_manifest(next(held)))
    end

    test "a manifest with any other number is not the next", %{held: held} do
      for version <- [1, 3] do
        assert {:error, :not_next} =
                 Reader.next_manifest(held, read_manifest(next(held, version: version)))
      end
    end

    test "it names the hash of the manifest held", %{held: held} do
      assert {:error, :prev} =
               Reader.next_manifest(held, read_manifest(next(held, prev: <<1::512>>)))

      assert {:error, :prev} =
               Reader.next_manifest(held, read_manifest(next(held, prev: @zero64)))
    end

    test "it is dated later", %{held: held} do
      for issued_at <- [held.fields.issued_at, held.fields.issued_at - 1] do
        assert {:error, :date} =
                 Reader.next_manifest(held, read_manifest(next(held, issued_at: issued_at)))
      end
    end

    test "a threshold of the governance keys of the manifest held signed it", %{held: held} do
      fields = next(held)
      assert {:error, :signatures} = Reader.next_manifest(held, read_manifest(fields, [2]))
      assert :ok = Reader.next_manifest(held, read_manifest(fields, [0, 1, 2]))
      assert :ok = Reader.next_manifest(held, read_manifest(fields, [1, 2]))
    end

    test "a signature that does not verify is not counted, and refuses nothing", %{held: held} do
      fields = next(held)
      read = fn signers -> elem(Reader.manifest(signed_by(:manifest, fields, signers)), 1) end

      assert :ok = Reader.next_manifest(held, read.([{0, gov(0)}, {1, stranger()}, {2, gov(2)}]))

      assert {:error, :signatures} =
               Reader.next_manifest(held, read.([{0, gov(0)}, {1, stranger()}]))

      # A key is named by its place. A good signature in another key's place is not counted.
      assert {:error, :signatures} = Reader.next_manifest(held, read.([{0, gov(0)}, {2, gov(1)}]))
      assert {:error, :signatures} = Reader.next_manifest(held, read.([{0, gov(0)}, {7, gov(1)}]))
    end

    test "the keys that count are those of the manifest held, not the new one's", %{held: held} do
      strangers = for n <- 0..2, do: stranger(n)
      fields = next(held, gov_keys: Enum.map(strangers, & &1.public_key))
      own = signed_by(:manifest, fields, Enum.with_index(strangers, &{&2, &1}))
      assert {:error, :signatures} = Reader.next_manifest(held, elem(Reader.manifest(own), 1))

      # Governance may hand over to new keys: the old ones sign the manifest that names them.
      assert :ok = Reader.next_manifest(held, read_manifest(fields))
    end

    test "it names every centre the manifest before named (10.10)", %{held: held} do
      dropped = next(held, centres: [{1, 1, 1}])
      assert {:error, :centre_dropped} = Reader.next_manifest(held, read_manifest(dropped))

      # A centre that stops is suspended, and another may be added.
      suspended = next(held, centres: [{1, 1, 1}, {2, 2, 2}, {3, 3, 1}])
      assert :ok = Reader.next_manifest(held, read_manifest(suspended))
    end

    test "it names witnesses if the manifest before did (10.10)", %{held: held} do
      none = next(held, witnesses: [])
      assert {:error, :witnesses_dropped} = Reader.next_manifest(held, read_manifest(none))

      # Other witnesses will do, and a manifest that named none may go on naming none.
      assert :ok = Reader.next_manifest(held, read_manifest(next(held, witnesses: [4, 5])))
      bare = read_manifest(TestGovernance.manifest())
      assert :ok = Reader.next_manifest(bare, read_manifest(next(bare)))
    end

    test "bytes that are no manifest message are refused" do
      message = TestGovernance.manifest_message(TestGovernance.manifest())
      assert {:error, :malformed} = Reader.manifest(message <> <<0>>)
      assert {:error, :malformed} = Reader.manifest("")
      assert {:error, :malformed} = Reader.policy(message)
    end
  end

  describe "a newer policy table (10.3)" do
    setup do
      {:ok, manifest: read_manifest(TestGovernance.manifest())}
    end

    test "a reader with no table takes one signed under the manifest it holds", %{
      manifest: manifest
    } do
      table = read_policy(TestGovernance.policy())
      assert table.hash == ok!(L5.hash(:policy_table, table.fields))
      assert :ok = Reader.next_policy(manifest, nil, table)
    end

    test "it names the number of the manifest the reader holds", %{manifest: manifest} do
      for version <- [0, 2] do
        table = read_policy(TestGovernance.policy(manifest_version: version))
        assert {:error, :manifest} = Reader.next_policy(manifest, nil, table)
      end
    end

    test "a threshold of that manifest's governance keys signed it", %{manifest: manifest} do
      fields = TestGovernance.policy()
      assert {:error, :signatures} = Reader.next_policy(manifest, nil, read_policy(fields, [1]))

      forged = signed_by(:policy, fields, [{0, stranger(0)}, {1, stranger(1)}])

      assert {:error, :signatures} =
               Reader.next_policy(manifest, nil, elem(Reader.policy(forged), 1))
    end

    test "it is numbered above the table held, and dated later", %{manifest: manifest} do
      held = read_policy(TestGovernance.policy(version: 4, issued_at: 1_700_000_100))

      for {version, issued_at} <- [
            {4, 1_700_000_200},
            {3, 1_700_000_200},
            {5, 1_700_000_100},
            {5, 1_700_000_099}
          ] do
        table = read_policy(TestGovernance.policy(version: version, issued_at: issued_at))
        assert {:error, :not_newer} = Reader.next_policy(manifest, held, table)
      end

      table = read_policy(TestGovernance.policy(version: 5, issued_at: 1_700_000_101))
      assert :ok = Reader.next_policy(manifest, held, table)
    end
  end

  # ------------------------------------------------------------------ what the centre holds

  describe "the manifest and the policy table the centre holds" do
    test "the first manifest is given out of band, once, and served as it was given" do
      assert Layer5.manifest() == nil
      message = TestGovernance.manifest_message(TestGovernance.manifest())
      assert :ok = Layer5.pin_manifest(message)
      assert Layer5.manifest_message(1) == message
      assert %{version: 1, hash: hash} = Layer5.manifest()
      assert hash == ok!(L5.hash(:manifest, TestGovernance.manifest()))

      other = TestGovernance.manifest_message(TestGovernance.manifest(issued_at: 1_700_000_001))
      assert {:error, :held} = Layer5.pin_manifest(other)
      assert Layer5.manifest_message(1) == message
      assert {:error, :malformed} = Layer5.pin_manifest("no manifest")
    end

    test "the centre begins from no manifest that is numbered 1 and names another, or numbered higher and names none" do
      message = fn opts -> TestGovernance.manifest_message(TestGovernance.manifest(opts)) end

      # 10.3: "The first manifest is numbered 1 and names 64 zero bytes as the one before."
      assert {:error, :not_a_first_manifest} = Layer5.pin_manifest(message.(prev: <<7::512>>))

      for version <- [2, 9] do
        assert {:error, :not_a_first_manifest} = Layer5.pin_manifest(message.(version: version))
      end

      assert Layer5.manifest() == nil

      # A later manifest that names the one before it is one a reader may begin from.
      later = message.(version: 4, prev: <<7::512>>)
      assert :ok = Layer5.pin_manifest(later)
      assert Layer5.manifest_message(4) == later
    end

    test "the next manifest is taken by the rules of a reader, and each is kept" do
      assert {:error, :no_manifest} =
               Layer5.learn_manifest(TestGovernance.manifest_message(TestGovernance.manifest()))

      :ok = TestGovernance.install()
      held = Layer5.manifest()
      first = Layer5.manifest_message(1)

      unsigned = TestGovernance.manifest_message(next(held), [0])
      assert {:error, :signatures} = Layer5.learn_manifest(unsigned)
      assert {:error, :not_next} = Layer5.learn_manifest(first)
      assert Layer5.manifest().version == 1

      second = TestGovernance.manifest_message(next(held))
      assert :ok = Layer5.learn_manifest(second)
      assert Layer5.manifest().version == 2
      assert {Layer5.manifest_message(1), Layer5.manifest_message(2)} == {first, second}
      assert Layer5.manifest_message(3) == nil
    end

    @tag :tmp_dir
    test "a release is given a manifest or a policy table from a file", %{tmp_dir: dir} do
      :ok = TestGovernance.install()
      file = Path.join(dir, "message")
      said = &ExUnit.CaptureIO.capture_io/1

      newer =
        TestGovernance.policy_message(TestGovernance.policy(version: 2, issued_at: 1_700_000_500))

      File.write!(file, newer)
      assert said.(fn -> assert Centre.Release.learn_policy(file) == :ok end) == "taken\n"
      assert Layer5.policy_message() == newer

      # The same table again is not newer: the rules are a reader's, whoever hands it over.
      assert said.(fn -> assert Centre.Release.learn_policy(file) == {:error, :not_newer} end) ==
               "not taken: :not_newer\n"

      second = TestGovernance.manifest_message(next(Layer5.manifest()))
      File.write!(file, second)
      assert said.(fn -> assert Centre.Release.learn_manifest(file) == :ok end) == "taken\n"
      assert Layer5.manifest_message(2) == second

      File.write!(file, "no manifest")
      refused = said.(fn -> assert {:error, _} = Centre.Release.learn_manifest(file) end)
      assert refused =~ "not taken"
      assert Layer5.manifest().version == 2
    end

    test "a newer policy table is taken by the rules of a reader, and tells every step", %{
      env: env
    } do
      assert {:error, :no_manifest} =
               Layer5.learn_policy(TestGovernance.policy_message(TestGovernance.policy()))

      assert Layer5.inform(env) == env
      :ok = TestGovernance.install(policy: [version: 3])
      first = Layer5.policy_message()
      assert %{version: 3} = Layer5.policy()
      assert %{policy_version: 3, break: false} = Layer5.inform(env)

      older =
        TestGovernance.policy_message(TestGovernance.policy(version: 2, issued_at: 1_700_000_500))

      assert {:error, :not_newer} = Layer5.learn_policy(older)
      assert Layer5.policy_message() == first

      # Bit 0 of flags is set while a break is declared (12.10).
      broken =
        TestGovernance.policy_message(
          TestGovernance.policy(version: 4, issued_at: 1_700_000_500, flags: 1)
        )

      assert :ok = Layer5.learn_policy(broken)
      assert Layer5.policy_message() == broken
      assert %{policy_version: 4, break: true} = Layer5.inform(env)

      other_bits =
        TestGovernance.policy_message(
          TestGovernance.policy(version: 5, issued_at: 1_700_000_600, flags: 2)
        )

      case Layer5.learn_policy(other_bits) do
        :ok -> assert %{policy_version: 5, break: false} = Layer5.inform(env)
        # A decoder that refuses the bit leaves the table held as it was.
        {:error, :malformed} -> assert %{policy_version: 4, break: true} = Layer5.inform(env)
      end
    end
  end

  # ------------------------------------------------------------------ 10.2: a snapshot

  test "every step of the protocol is told what the table held says", %{env: env} do
    assert Centre.Runtime.env().break == false
    :ok = TestGovernance.install(policy: [version: 3, flags: 1])
    assert %{policy_version: 3, break: true} = Centre.Runtime.env()

    # A device asks for a network component while a break is declared (11.3).
    request = ok!(Wire.encode(:component_request, %{centre_id: env.centre_id}))
    assert {:refused, :suspended} = Centre.Service.handle(request, {:ok, 1})
  end

  describe "publishing a snapshot (10.2)" do
    defp without(setting, fun) do
      old = Application.get_env(:centre, setting)
      Application.put_env(:centre, setting, nil)

      try do
        fun.()
      after
        Application.put_env(:centre, setting, old)
      end
    end

    test "a centre with no snapshot key, or no manifest, publishes nothing", %{env: env} do
      assert {:error, :no_manifest} = Layer5.publish(env)
      :ok = TestGovernance.install()
      assert {:error, :no_key} = without(:snapshot_key, fn -> Layer5.publish(env) end)
      assert Repo.aggregate(Snapshot, :count) == 0
      assert Layer5.snapshot_message() == nil
    end

    test "it publishes only under a manifest that names it, with the key it holds", %{env: env} do
      :ok = TestGovernance.install(centres: [{2, 2, 1}])
      assert {:error, :not_named} = Layer5.publish(env)
      held = Layer5.manifest()

      another_key =
        next(held, centres: [{1, 1, 1}, {2, 2, 1}], centre_keys: %{1 => stranger().public_key})

      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(another_key))
      assert {:error, :not_named} = Layer5.publish(env)

      named = next(Layer5.manifest(), centres: [{1, 1, 1}, {2, 2, 1}])
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(named))
      assert {:ok, 1} = Layer5.publish(env)
    end

    test "the first is numbered 1, names no parent, and is signed by the snapshot key", %{
      env: env
    } do
      :ok = TestGovernance.install()
      assert {:ok, 1} = Layer5.publish(env)
      %{row: row, fields: fields, leaves: leaves} = snapshot(1)

      manifest = Layer5.manifest()
      policy = Layer5.policy()

      assert fields == %{
               centre_id: 1,
               seq: 1,
               time: env.now,
               prev: @zero64,
               root: ok!(L5.leaves_root([ok!(L5.first_leaf()), ok!(L5.last_leaf())])),
               n: 2,
               manifest_version: 1,
               manifest_hash: manifest.hash,
               policy_version: policy.version,
               policy_hash: policy.hash
             }

      assert leaves == [ok!(L5.first_leaf()), ok!(L5.last_leaf())]
      assert byte_size(row.snapshot) == 292
      assert row.hash == ok!(L5.hash(:snapshot, fields))
      assert row.hash == Reader.h(row.snapshot)

      key = TestGovernance.snapshot_key(1).public_key
      assert :ok = L5.verify(key, ok!(L5.signed_message(:snapshot, fields)), row.signature)
    end

    test "each is numbered one above the one before, and names its hash", %{env: env} do
      :ok = TestGovernance.install()
      {:ok, 1} = Layer5.publish(env)
      assert {:ok, 2} = Layer5.publish(later(env, 3600))
      assert {:ok, 3} = Layer5.publish(later(env, 7200))
      assert snapshot(2).fields.prev == snapshot(1).row.hash
      assert snapshot(3).fields.prev == snapshot(2).row.hash
      assert snapshot(3).fields.prev != snapshot(2).fields.prev
    end

    test "each is dated later than the one before", %{env: env} do
      :ok = TestGovernance.install()
      {:ok, 1} = Layer5.publish(env)
      assert {:error, :not_later} = Layer5.publish(env)
      assert {:error, :not_later} = Layer5.publish(later(env, -1))
      assert Repo.aggregate(Snapshot, :count) == 1
      assert {:ok, 2} = Layer5.publish(later(env, 1))
    end

    test "a centre with no policy table names version 0 and a hash of zeros", %{env: env} do
      :ok = Layer5.pin_manifest(TestGovernance.manifest_message(TestGovernance.manifest()))
      assert {:ok, 1} = Layer5.publish(env)
      assert %{policy_version: 0, policy_hash: @zero64} = snapshot(1).fields
    end

    test "it names the manifest and the policy table held when it was signed", %{env: env} do
      :ok = TestGovernance.install()
      {:ok, 1} = Layer5.publish(env)

      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(Layer5.manifest())))

      :ok =
        Layer5.learn_policy(
          TestGovernance.policy_message(
            TestGovernance.policy(version: 6, issued_at: 1_700_000_900, manifest_version: 2)
          )
        )

      {:ok, 2} = Layer5.publish(later(env, 60))
      fields = snapshot(2).fields
      assert {fields.manifest_version, fields.manifest_hash} == {2, Layer5.manifest().hash}
      assert {fields.policy_version, fields.policy_hash} == {6, Layer5.policy().hash}
      assert snapshot(1).fields.manifest_version == 1
    end

    test "one is published when an hour is nearly up, and not before", %{env: env} do
      :ok = TestGovernance.install()
      assert {:ok, 1} = Layer5.publish_if_due(env)
      assert {:ok, :not_due} = Layer5.publish_if_due(later(env, 60))
      assert {:ok, :not_due} = Layer5.publish_if_due(later(env, 3600 - 121))
      assert {:ok, 2} = Layer5.publish_if_due(later(env, 3600 - 120))
      assert {:ok, :not_due} = Layer5.publish_if_due(later(env, 3600))
    end
  end

  # ------------------------------------------------------------------ 10.4: the tree

  describe "the leaves of a snapshot (10.2, 10.4)" do
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install()
      names = ["a.example", "b.example", "c.example", "d.example", "e.example"]
      sites = for name <- names, do: site(env, rand, name, version: 3)
      {:ok, sites: sites}
    end

    test "every site's entry, in order of site_id, between the two fixed leaves", ctx do
      %{env: env, sites: sites} = ctx
      {:ok, 1} = Layer5.publish(env)
      %{fields: fields, leaves: leaves} = snapshot(1)

      assert hd(leaves) == ok!(L5.first_leaf())
      assert List.last(leaves) == ok!(L5.last_leaf())
      middle = leaves |> tl() |> Enum.drop(-1)
      assert Enum.map(middle, & &1.key) == sites |> Enum.map(& &1.site_id) |> Enum.sort()
      assert Enum.all?(middle, &(&1.registry == 1 and byte_size(&1.value) == 174))

      assert fields.n == 7
      assert fields.root == ok!(L5.leaves_root(leaves))
    end

    # Every query the centre's repository runs while `fun` does, as `{sql, params}`.
    defp queries(fun) do
      id = {__MODULE__, make_ref()}
      :telemetry.attach(id, [:centre, :repo, :query], &__MODULE__.query_seen/4, self())
      fun.()
      :telemetry.detach(id)
      collect([])
    end

    def query_seen(_event, _measurements, metadata, pid),
      do: send(pid, {:query, metadata.query, metadata.params})

    defp collect(seen) do
      receive do
        {:query, sql, params} -> collect([{sql, params} | seen])
      after
        0 -> Enum.reverse(seen)
      end
    end

    # The columns of a site's row that no leaf is made of: the signature on its record, which
    # is most of the row, the site's keys at this centre, and what it has in hand.
    @not_in_a_leaf ~w(record_sig identity_key sc pending last_tls change claim comps last_act
                      seen)

    test "a site's row is read only as far as a leaf needs it", %{env: env} do
      seen = queries(fn -> {:ok, 1} = Layer5.publish(env) end)
      assert [{registry, _}] = Enum.filter(seen, fn {sql, _} -> sql =~ ~s(FROM "sites") end)
      assert registry =~ "FOR UPDATE"

      for column <- @not_in_a_leaf, {sql, _params} <- seen do
        refute sql =~ ~s("#{column}"), "#{column} is read or written by: #{sql}"
      end

      # What was signed is the whole registry all the same.
      assert snapshot(1).fields.n == 7
    end

    test "a site with a new key announced is read whole, and no other", ctx do
      %{env: env, sites: [site, other | _]} = ctx
      claimant = identity("claimant")
      record = record(site.name, claimant, version: 2)

      Registry.replace!(%{
        Repo.get!(Site, site.site_id)
        | announced: %{
            record: ok!(Wire.encode(:site_record, record)),
            signature: sign_record(claimant, record),
            version: 2,
            identity_key: claimant.public_key,
            identity_hash: ok!(Core.identity_hash(1, claimant.public_key)),
            validated_at: env.now,
            method: 1,
            from: nil
          }
      })

      seen = queries(fn -> {:ok, 1} = Layer5.publish(env) end)
      whole = for {sql, params} <- seen, sql =~ ~s("record_sig"), do: params
      # Read once, and written once with the date this snapshot gave it.
      assert length(whole) == 2
      assert Enum.all?(whole, &(site.site_id in &1))
      refute Enum.any?(whole, &(other.site_id in &1))
      assert entry_of(1, site.site_id).pending_from == env.now + 7 * @day
      assert entry_of(1, other.site_id).pending_from == 0
    end

    test "an entry says what the centre holds of the site", %{env: env, rand: rand, sites: sites} do
      [site | _] = sites
      associated = associate(env, rand, site)
      row = Repo.get!(Site, site.site_id)
      {:ok, 1} = Layer5.publish(later(env, 10))

      assert entry_of(1, site.site_id) == %{
               status: 1,
               record_version: 3,
               record_hash: ok!(L5.hash(:site_record, site.record)),
               identity_hash: ok!(Core.identity_hash(1, site.identity.public_key)),
               validated_at: env.now,
               method: 1,
               # The last activation the centre accepted (10.2).
               g: 1,
               E_eff: div(env.now, 3600),
               component_id: hd(row.comps).component_id,
               pending: <<0::256>>,
               pending_from: 0
             }

      assert associated.g == 1

      # A site that has activated nothing shows generation 0 and no component.
      bare = entry_of(1, Enum.at(sites, 1).site_id)
      assert {bare.g, bare."E_eff", bare.component_id} == {0, 0, <<0::128>>}
    end

    test "a suspended site's entry says so", %{env: env, sites: [site | _]} do
      :ok = Registry.set_status(site.site_id, 2)
      {:ok, 1} = Layer5.publish(env)
      assert entry_of(1, site.site_id).status == 2
    end

    test "a later activation shows as the generation accepted and the epoch it takes effect",
         %{env: env, rand: rand, sites: [site | _]} do
      site = associate(env, rand, site)
      {:reply, reply} = Centre.Service.handle(component_request(env, rand, site), {:ok, 1}, env)
      component = ok!(Wire.decode(:site_component_reply, reply))
      {bytes, _} = site_activate_request(env, rand, site, component.component_id, component.sk)
      {:reply, _} = Centre.Service.handle(bytes, :plain, env)

      {:ok, 1} = Layer5.publish(later(env, 10))
      entry = entry_of(1, site.site_id)
      assert {entry.g, entry."E_eff"} == {2, div(env.now, 3600) + 2}
      assert entry.component_id == component.component_id
    end

    test "a snapshot states what the centre had accepted when it was made, and nothing after",
         %{env: env, rand: rand} do
      {:ok, 1} = Layer5.publish(env)
      late = site(env, rand, "late.example")
      assert entry_of(1, late.site_id) == nil
      assert {%{seq: 1}, nil} = Layer5.entry(late.site_id)

      {:ok, 2} = Layer5.publish(later(env, 3600))
      assert %{record_version: 1} = entry_of(2, late.site_id)
      assert {%{seq: 2, time: time}, %{record_version: 1}} = Layer5.entry(late.site_id)
      assert time == env.now + 3600
      # The first snapshot is as it was signed.
      assert entry_of(1, late.site_id) == nil
    end
  end

  # ------------------------------------------------------------------ 10.7: an announcement, through snapshots

  describe "an announced identity key, snapshot by snapshot (10.7)" do
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install()
      site = site(env, rand) |> then(&associate(env, rand, &1))
      device = enrol(env, rand)
      operator(site, device)
      claimant = identity("claimant")

      Application.put_env(:centre, :validator, fn record ->
        if record.identity == claimant.public_key, do: %{method: 1}
      end)

      on_exit(fn -> Application.delete_env(:centre, :validator) end)

      record = record(site.name, claimant, version: 9, issued_at: env.now)
      :empty = Centre.Service.handle(registration(2, claimant, record), :plain, env)
      hash = ok!(Core.identity_hash(1, claimant.public_key))
      {:ok, site: site, claimant: claimant, hash: hash, record: record}
    end

    test "the first snapshot that shows it gives the date, seven days after its own time", ctx do
      %{env: env, site: site, hash: hash} = ctx
      shown = later(env, 100)
      {:ok, 1} = Layer5.publish(shown)
      entry = entry_of(1, site.site_id)
      assert {entry.pending, entry.pending_from} == {hash, shown.now + 7 * @day}
      # The owner's entry is otherwise as it was.
      assert entry.identity_hash == ok!(Core.identity_hash(1, site.identity.public_key))
      assert Repo.get!(Site, site.site_id).announced.from == shown.now + 7 * @day

      # The next snapshot repeats the same date.
      {:ok, 2} = Layer5.publish(later(env, 3700))
      assert entry_of(2, site.site_id).pending_from == shown.now + 7 * @day
    end

    test "at the first snapshot on or after the date, the new record takes the place of the old",
         ctx do
      %{env: env, site: site, hash: hash, record: record} = ctx
      {:ok, 1} = Layer5.publish(env)
      due = env.now + 7 * @day

      {:ok, 2} = Layer5.publish(at(env, due - 1))
      assert entry_of(2, site.site_id).pending == hash
      assert Repo.get!(Site, site.site_id).sc != nil

      {:ok, 3} = Layer5.publish(at(env, due))
      entry = entry_of(3, site.site_id)
      assert entry.identity_hash == hash
      assert {entry.record_version, entry.record_hash} == {9, ok!(L5.hash(:site_record, record))}
      assert {entry.pending, entry.pending_from} == {<<0::256>>, 0}
      assert {entry.g, entry."E_eff", entry.component_id} == {0, 0, <<0::128>>}

      # The centre keeps nothing of the old owner's: not its chain key, not its certificates,
      # not its operators' grants.
      row = Repo.get!(Site, site.site_id)
      assert {row.sc, row.g, row.comps, row.announced} == {nil, 0, [], nil}
      assert Repo.aggregate(SiteCert, :count) == 0
      assert Repo.aggregate(SiteGrant, :count) == 0
    end

    test "a second request takes the place of the first, and the next snapshot dates it anew",
         ctx do
      %{env: env, site: site, hash: hash} = ctx
      owner = ok!(Core.identity_hash(1, site.identity.public_key))
      {:ok, 1} = Layer5.publish(env)
      first_due = env.now + 7 * @day
      assert entry_of(1, site.site_id).pending_from == first_due

      # Three days on, a record under another key, which the name answers for.
      second = identity("second claimant")
      second_hash = ok!(Core.identity_hash(1, second.public_key))
      Application.put_env(:centre, :validator, fn _record -> %{method: 1} end)
      asked = later(env, 3 * @day)
      record = record(site.name, second, version: 1, issued_at: asked.now)
      :empty = Centre.Service.handle(registration(2, second, record), :plain, asked)

      # The next snapshot shows the new announcement, seven days after its own time.
      shown = later(asked, 3600)
      {:ok, 2} = Layer5.publish(shown)
      entry = entry_of(2, site.site_id)
      assert {entry.pending, entry.pending_from} == {second_hash, shown.now + 7 * @day}

      # A statement that names the first announcement names nothing the centre holds.
      assert {:refused, :no_such_announcement} =
               Centre.Service.handle(
                 withdrawal(site.identity, site.site_id, hash, first_due),
                 :plain,
                 shown
               )

      # The first one's date comes, and nothing changes hands.
      {:ok, 3} = Layer5.publish(at(env, first_due))
      entry = entry_of(3, site.site_id)
      assert {entry.identity_hash, entry.pending} == {owner, second_hash}

      # The second takes over at its own date, with the version of its own record.
      {:ok, 4} = Layer5.publish(at(env, shown.now + 7 * @day - 1))
      assert entry_of(4, site.site_id).identity_hash == owner
      {:ok, 5} = Layer5.publish(at(env, shown.now + 7 * @day))
      entry = entry_of(5, site.site_id)
      assert {entry.identity_hash, entry.record_version} == {second_hash, 1}
      assert entry.record_hash == ok!(L5.hash(:site_record, record))
    end

    test "a request for the key already announced changes nothing, and the date stands", ctx do
      %{env: env, site: site, claimant: claimant, hash: hash, record: record} = ctx
      owner = ok!(Core.identity_hash(1, site.identity.public_key))
      {:ok, 1} = Layer5.publish(env)
      due = env.now + 7 * @day

      # Each day somebody sends the announced record again, or a newer one under the same key.
      for day <- 1..6 do
        asked = later(env, day * @day)
        newer = record(site.name, claimant, version: 9 + day, issued_at: asked.now)
        :empty = Centre.Service.handle(registration(2, claimant, record), :plain, asked)
        :empty = Centre.Service.handle(registration(2, claimant, newer), :plain, asked)
        {:ok, _} = Layer5.publish(later(asked, 60))
        entry = entry_of(day + 1, site.site_id)
        assert {entry.identity_hash, entry.pending, entry.pending_from} == {owner, hash, due}
      end

      # The key takes the name at the date first given, with the record first announced.
      {:ok, 8} = Layer5.publish(at(env, due))
      entry = entry_of(8, site.site_id)
      assert {entry.identity_hash, entry.record_version} == {hash, 9}
      assert entry.record_hash == ok!(L5.hash(:site_record, record))
    end

    test "under a manifest that names no witness there is nobody to call, and the date is kept",
         ctx do
      %{env: env, site: site, hash: hash} = ctx
      assert Layer5.manifest().fields.quorum == 0
      {:ok, 1} = Layer5.publish(env)
      {:ok, 2} = Layer5.publish(at(env, env.now + 7 * @day + 3600))
      assert entry_of(2, site.site_id).identity_hash == hash
    end

    test "a withdrawal that arrives before the first snapshot names nothing, and is refused",
         ctx do
      %{env: env, site: site, hash: hash} = ctx
      shown = later(env, 600)

      # No snapshot has shown the announcement. Neither no date nor the date to come names it.
      for date <- [0, shown.now + 7 * @day] do
        assert {:refused, :no_such_announcement} =
                 Centre.Service.handle(
                   withdrawal(site.identity, site.site_id, hash, date),
                   :plain,
                   env
                 )
      end

      {:ok, 1} = Layer5.publish(shown)
      assert entry_of(1, site.site_id).pending == hash

      # Once a snapshot shows it, the statement that names its date drops it.
      :empty =
        Centre.Service.handle(
          withdrawal(site.identity, site.site_id, hash, shown.now + 7 * @day),
          :plain,
          shown
        )

      assert Repo.get!(Site, site.site_id).announced == nil
    end

    test "a replacement that falls due leaves the entry suspended", ctx do
      %{env: env, site: site, hash: hash} = ctx
      :ok = Registry.set_status(site.site_id, 2)
      {:ok, 1} = Layer5.publish(env)
      assert %{status: 2, pending: ^hash} = entry_of(1, site.site_id)

      {:ok, 2} = Layer5.publish(at(env, env.now + 7 * @day))
      entry = entry_of(2, site.site_id)
      assert {entry.status, entry.identity_hash} == {2, hash}
      assert Repo.get!(Site, site.site_id).status == 2

      # Only the centre ends a suspension.
      :ok = Registry.set_status(site.site_id, 1)
      {:ok, 3} = Layer5.publish(at(env, env.now + 7 * @day + 3600))
      assert entry_of(3, site.site_id).status == 1
    end

    test "an announcement that comes due during a break is dropped", ctx do
      %{env: env, site: site} = ctx
      {:ok, 1} = Layer5.publish(env)
      due = %{at(env, env.now + 7 * @day) | break: true}
      {:ok, 2} = Layer5.publish(due)
      entry = entry_of(2, site.site_id)
      assert entry.identity_hash == ok!(Core.identity_hash(1, site.identity.public_key))
      assert {entry.pending, entry.pending_from} == {<<0::256>>, 0}
      row = Repo.get!(Site, site.site_id)
      assert row.announced == nil and row.sc != nil
      assert Repo.aggregate(SiteCert, :count) == 1
    end

    test "a withdrawal names the date the snapshot gave, and the entry then shows nothing", ctx do
      %{env: env, site: site, hash: hash} = ctx
      {:ok, 1} = Layer5.publish(env)
      due = entry_of(1, site.site_id).pending_from

      :empty =
        Centre.Service.handle(withdrawal(site.identity, site.site_id, hash, due), :plain, env)

      {:ok, 2} = Layer5.publish(at(env, due))
      entry = entry_of(2, site.site_id)
      assert entry.identity_hash == ok!(Core.identity_hash(1, site.identity.public_key))
      assert entry.pending == <<0::256>>
      assert Repo.get!(Site, site.site_id).sc != nil
    end
  end

  # ------------------------------------------------------------------ 10.7: the last call

  describe "the last call, and announcing again (10.7)" do
    # Four witnesses and a quorum of three, as in the model's tests of the last call. A new
    # identity key is announced, and the first snapshot shows it.
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install(witnesses: [1, 2, 3, 4])
      site = site(env, rand) |> then(&associate(env, rand, &1))
      claimant = identity("claimant")
      Application.put_env(:centre, :validator, fn _record -> %{method: 1} end)

      on_exit(fn ->
        Application.delete_env(:centre, :validator)
        Application.delete_env(:centre, :witnesses)
        Application.delete_env(:centre, :clock)
      end)

      record = record(site.name, claimant, version: 9, issued_at: env.now)
      :empty = Centre.Service.handle(registration(2, claimant, record), :plain, env)
      {:ok, 1} = Layer5.publish(env)

      {:ok,
       site: site,
       claimant: claimant,
       record: record,
       owner: ok!(Core.identity_hash(1, site.identity.public_key)),
       hash: ok!(Core.identity_hash(1, claimant.public_key)),
       due: env.now + 7 * @day,
       manifest: Layer5.manifest()}
    end

    # Whose key a snapshot shows for the site, the key it announces, and from when.
    defp shows(seq, site) do
      entry = entry_of(seq, site.site_id)
      {entry.identity_hash, entry.pending, entry.pending_from}
    end

    defp announced(site), do: Repo.get!(Site, site.site_id).announced

    # Witnesses sign a snapshot under a manifest, and the centre takes each signature.
    defp signs(seq, witnesses, manifest) do
      for id <- witnesses,
          do: :ok = Layer5.take_witness_signature(seq, witness_signs(id, seq, manifest))
    end

    defp next_message(manifest, opts \\ []),
      do: TestGovernance.manifest_message(next(manifest, opts))

    # What a witness serves as the objection it holds: the owner's statement, and the centre.
    defp witness_withdrawal(withdrawal, centre_id \\ 1) do
      ok!(
        Wire.encode(:witness_withdrawal, %{
          centre_id: centre_id,
          Withdrawal: ok!(Wire.decode(:withdrawal, withdrawal))
        })
      )
    end

    defp objection_path(site_id, centre_id \\ 1),
      do: "/witness/#{centre_id}/objection/#{Base.encode16(site_id, case: :lower)}"

    test "past its date an announcement is shown once more, and the change waits for a quorum to sign that",
         ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due, manifest: manifest} = ctx
      assert shows(1, site) == {owner, hash, due}

      # Every witness signed the snapshot before the date, and signs the one dated at the
      # date. Neither is dated later than the date, and nothing follows from them.
      held(1, [1, 2, 3, 4])
      {:ok, 2} = Layer5.publish(at(env, due))
      assert shows(2, site) == {owner, hash, due}
      assert announced(site).call == nil
      held(2, [1, 2, 3, 4])

      # Past the date: the last call. The announcement as it was, and the old key still.
      {:ok, 3} = Layer5.publish(at(env, due + 3600))
      assert shows(3, site) == {owner, hash, due}
      assert %{from: ^due, call: call, dates: []} = announced(site)
      assert call == due + 3600
      assert Repo.get!(Site, site.site_id).sc != nil

      # Three of four sign it under the manifest held. The next snapshot makes the change.
      signs(3, [1, 2, 4], manifest)
      {:ok, 4} = Layer5.publish(at(env, due + 7200))
      assert shows(4, site) == {hash, <<0::256>>, 0}
      row = Repo.get!(Site, site.site_id)
      assert {row.sc, row.announced, row.validated_at} == {nil, nil, env.now}
      assert Repo.aggregate(SiteCert, :count) == 0
    end

    test "a call that has no quorum an hour on is announced again, seven days on",
         ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due} = ctx
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      assert announced(site).call == due + 3600
      # Two of four: no quorum.
      held(2, [1, 2])

      again = at(env, due + 7200)
      {:ok, 3} = Layer5.publish(again)
      from = again.now + 7 * @day
      # The same request, with a date seven days after this snapshot's time. The centre
      # keeps the date it gave before.
      assert shows(3, site) == {owner, hash, from}
      assert %{from: ^from, dates: [^due], call: nil, again: false} = announced(site)
      assert announced(site).version == 9

      # Every witness signs that. It is no call: at the new date nothing changes, an hour
      # past it the centre calls, and on four signatures it makes the change.
      held(3, [1, 2, 3, 4])
      {:ok, 4} = Layer5.publish(at(env, from))
      assert shows(4, site) == {owner, hash, from}
      held(4, [1, 2, 3, 4])
      {:ok, 5} = Layer5.publish(at(env, from + 3600))
      assert shows(5, site) == {owner, hash, from}
      assert announced(site).call == from + 3600
      held(5, [1, 2, 3, 4])
      {:ok, 6} = Layer5.publish(at(env, from + 7200))
      assert shows(6, site) == {hash, <<0::256>>, 0}
      # The name was validated for the new key when it was first announced.
      assert Repo.get!(Site, site.site_id).validated_at == env.now
    end

    test "a call stands for an hour, and a quorum on a later snapshot serves as well", ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due, manifest: manifest} = ctx
      # A centre that publishes every fifteen seconds. Its call, and two witnesses answer.
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      signs(2, [1, 2], manifest)

      # Fifteen seconds on no quorum has signed. The call stands: the announcement is
      # shown as it was, under the date it had.
      {:ok, 3} = Layer5.publish(at(env, due + 3615))
      assert shows(3, site) == {owner, hash, due}
      assert %{from: ^due, call: call, dates: []} = announced(site)
      assert call == due + 3600

      # Three sign that one. It is dated later than the date, and the change is made.
      signs(3, [2, 3, 4], manifest)
      {:ok, 4} = Layer5.publish(at(env, due + 3630))
      assert shows(4, site) == {hash, <<0::256>>, 0}
    end

    test "a call is given up in the first snapshot dated an hour after it, and in none before",
         ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due, manifest: manifest} = ctx
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      signs(2, [1, 2], manifest)
      # A second short of the hour, it stands.
      {:ok, 3} = Layer5.publish(at(env, due + 7199))
      assert shows(3, site) == {owner, hash, due}
      signs(3, [1, 2], manifest)
      # At the hour the centre announces again.
      {:ok, 4} = Layer5.publish(at(env, due + 7200))
      from = due + 7200 + 7 * @day
      assert shows(4, site) == {owner, hash, from}
      assert %{from: ^from, dates: [^due], call: nil} = announced(site)
    end

    test "the dates of a request go with it: a request for another key has only its own", ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due} = ctx
      # The centre announces again of its own accord, and keeps the first date.
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      {:ok, 3} = Layer5.publish(at(env, due + 7200))
      assert announced(site).dates == [due]

      # Somebody else asks for the name, with another key. That announcement takes the
      # place of the first, and has no date yet and none before.
      other = identity("another claimant")
      other_hash = ok!(Core.identity_hash(1, other.public_key))
      now = at(env, due + 7300)
      record = record(site.name, other, version: 1, issued_at: now.now)
      :empty = Centre.Service.handle(registration(2, other, record), :plain, now)
      assert %{from: nil, dates: [], again: false, call: nil} = announced(site)

      {:ok, 4} = Layer5.publish(at(env, due + 10_800))
      second = due + 10_800 + 7 * @day
      assert shows(4, site) == {owner, other_hash, second}
      assert Registration.dates(announced(site)) == [second]

      # The owner's objection to the first request, under either date the centre gave that
      # one, is not to this one. Nor is one that names this key under a date of the first.
      later = at(env, due + 10_900)

      for {key, date} <- [{hash, due}, {hash, due + 7200 + 7 * @day}, {other_hash, due}] do
        assert {:refused, :no_such_announcement} =
                 Centre.Service.handle(
                   withdrawal(site.identity, site.site_id, key, date),
                   :plain,
                   later
                 )
      end

      assert :empty =
               Centre.Service.handle(
                 withdrawal(site.identity, site.site_id, other_hash, second),
                 :plain,
                 later
               )

      assert announced(site) == nil
    end

    test "the owner's statement names the announcement under any date the centre gave it", ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due} = ctx
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      {:ok, 3} = Layer5.publish(at(env, due + 7200))
      from = due + 7200 + 7 * @day
      assert Registration.dates(announced(site)) == [from, due]
      now = at(env, due + 7300)

      # A date the centre never gave names nothing.
      assert {:refused, :no_such_announcement} =
               Centre.Service.handle(
                 withdrawal(site.identity, site.site_id, hash, due + 1),
                 :plain,
                 now
               )

      # The centre announced again of its own accord. The owner's objection under the date
      # it gave before still says the key is not lost.
      assert :empty =
               Centre.Service.handle(
                 withdrawal(site.identity, site.site_id, hash, due),
                 :plain,
                 now
               )

      assert announced(site) == nil
      {:ok, 4} = Layer5.publish(at(env, due + 10_800))
      assert shows(4, site) == {owner, <<0::256>>, 0}
    end

    test "a new manifest: what is not yet due is announced again in the next snapshot", ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due, manifest: manifest} = ctx
      taken = env.now + 3 * @day
      assert :ok = Layer5.learn_manifest(next_message(manifest, witnesses: [1, 2, 3, 5]), taken)

      # Until the next snapshot the announcement is as it was shown: its date stands, and
      # the owner's statement names it.
      assert %{from: ^due, again: true, dates: []} = announced(site)

      shown = at(env, taken + 3600)
      {:ok, 2} = Layer5.publish(shown)
      from = shown.now + 7 * @day
      assert shows(2, site) == {owner, hash, from}
      assert %{from: ^from, again: false, dates: [^due], call: nil} = announced(site)

      # Each snapshot's row says which manifest the snapshot names.
      assert Repo.all(from s in Snapshot, order_by: s.seq, select: s.manifest_version) == [1, 2]

      # The date it had comes and goes. Nothing is called and nothing changes hands.
      {:ok, 3} = Layer5.publish(at(env, due + 3600))
      assert shows(3, site) == {owner, hash, from}
      assert announced(site).call == nil

      # A manifest that is not taken marks nothing.
      assert {:error, :not_next} = Layer5.learn_manifest(next_message(manifest), due + 3800)
      refute announced(site).again
    end

    test "a manifest is taken at the time of the centre's clock", ctx do
      %{site: site, due: due, manifest: manifest} = ctx
      Application.put_env(:centre, :clock, Clock)

      # A second before the date the announcement is not yet due.
      Clock.set(due - 1)
      assert :ok = Layer5.learn_manifest(next_message(manifest))
      assert %{from: ^due, again: true} = announced(site)

      Registry.replace!(%{
        Repo.get!(Site, site.site_id)
        | announced: %{announced(site) | again: false}
      })

      # At the date it is due, and keeps its date.
      Clock.set(due)
      assert :ok = Layer5.learn_manifest(next_message(Layer5.manifest()))
      assert %{from: ^due, again: false, call: nil} = announced(site)
    end

    test "a new manifest: what is past its date keeps it, and is called once more under the new manifest",
         ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due, manifest: manifest} = ctx
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      assert announced(site).call == due + 3600
      # A quorum of the roster signs the call. Before the centre's next snapshot the
      # manifest changes: the same four witnesses, and a new manifest all the same.
      signs(2, [1, 2, 3], manifest)
      assert :ok = Layer5.learn_manifest(next_message(manifest), due + 3700)
      new = Layer5.manifest()
      assert %{from: ^due, call: nil} = announced(site)
      refute announced(site).again

      # Signatures made under the manifest before do not count: no change is made. The
      # centre calls once more, under the manifest it holds.
      {:ok, 3} = Layer5.publish(at(env, due + 7200))
      assert shows(3, site) == {owner, hash, due}
      assert %{from: ^due, call: call, dates: []} = announced(site)
      assert call == due + 7200

      # A quorum of the roster of that manifest signs the call under it, and the change is made.
      signs(3, [2, 3, 4], new)
      {:ok, 4} = Layer5.publish(at(env, due + 10_800))
      assert shows(4, site) == {hash, <<0::256>>, 0}
    end

    test "a call is to one roster: under a new manifest the centre calls again before it gives up",
         ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due, manifest: manifest} = ctx
      {:ok, 2} = Layer5.publish(at(env, due + 3600))
      held(2, [1, 2])
      assert :ok = Layer5.learn_manifest(next_message(manifest), due + 3700)

      # The call under the manifest before found no quorum. This roster has had none: the
      # next snapshot is a call, with the date kept, and not an announcement made again.
      {:ok, 3} = Layer5.publish(at(env, due + 7200))
      assert shows(3, site) == {owner, hash, due}
      assert announced(site).call == due + 7200

      # Two sign it under the manifest held. Three more signatures under the manifest
      # before are a quorum of nothing. The centre announces again.
      held(3, [1, 2], 2)
      held(3, [1, 2, 3], 1)
      again = at(env, due + 10_800)
      {:ok, 4} = Layer5.publish(again)
      assert shows(4, site) == {owner, hash, again.now + 7 * @day}
      assert announced(site).dates == [due]
    end

    # ---------------------------------------------------------------- asking the witnesses

    test "before a snapshot the centre asks each witness what objection it holds, and takes it as the owner's",
         ctx do
      %{env: env, site: site, hash: hash, due: due} = ctx
      test = self()

      Application.put_env(:centre, :witnesses, %{
        1 => "https://w1.example",
        2 => "https://w2.example/"
      })

      held = witness_withdrawal(withdrawal(site.identity, site.site_id, hash, due))

      get = fn url ->
        send(test, {:asked, url})
        if String.starts_with?(url, "https://w2."), do: {:ok, held}, else: :none
      end

      # The second witness holds the owner's statement. The centre drops the announcement.
      assert Witnesses.hear(env, get) == [{1, {:ok, 0}}, {2, {:ok, 1}}]
      path = objection_path(site.site_id)
      assert_received {:asked, "https://w1.example" <> ^path}
      assert_received {:asked, "https://w2.example" <> ^path}
      refute_received {:asked, _}
      assert announced(site) == nil

      # With nothing announced nobody is asked.
      assert Witnesses.hear(env, fn _url -> flunk("there is nothing to ask about") end) == []
    end

    test "the witnesses asked are those of the manifest held: no other, and no earlier roster",
         ctx do
      %{env: env, site: site, hash: hash, due: due, manifest: manifest} = ctx
      test = self()

      # The centre has an address for six witnesses. The manifest it holds names four.
      Application.put_env(
        :centre,
        :witnesses,
        Map.new(1..6, &{&1, "https://w#{&1}.example"})
      )

      held = witness_withdrawal(withdrawal(site.identity, site.site_id, hash, due))

      # Witness 1, and witness 6 that no manifest names, hold the owner's statement.
      get = fn url ->
        send(test, {:asked, url})

        if String.starts_with?(url, ["https://w1.", "https://w6."]),
          do: {:ok, held},
          else: :none
      end

      # A new manifest: witness 1 has gone, and witness 5 has come. Witness 1 is of an
      # earlier roster, and is not asked. Nor is witness 6.
      message = next_message(manifest, witnesses: [2, 3, 4, 5])
      :ok = Layer5.learn_manifest(message, due)

      assert Witnesses.hear(env, get) == [
               {2, {:ok, 0}},
               {3, {:ok, 0}},
               {4, {:ok, 0}},
               {5, {:ok, 0}}
             ]

      path = objection_path(site.site_id)
      asked = collect_asked()
      assert Enum.sort(asked) == for(id <- 2..5, do: "https://w#{id}.example" <> path)
      assert %{from: ^due} = announced(site)

      # A centre that holds no manifest has no witness to ask, and publishes nothing.
      Repo.delete_all(Centre.Store.Manifest)
      assert Layer5.manifest() == nil
      assert Witnesses.hear(env, fn _url -> flunk("no witness is named") end) == []
    end

    test "what a witness holds is taken as a withdrawal is: for the announcement it names, and no other",
         ctx do
      %{env: env, site: site, hash: hash, due: due} = ctx
      Application.put_env(:centre, :witnesses, %{1 => "https://w1.example"})
      holds = fn answer -> Witnesses.hear(env, fn _url -> answer end) end

      objection = fn identity, key, date ->
        {:ok, witness_withdrawal(withdrawal(identity, site.site_id, key, date))}
      end

      # No structure at all, a bare Withdrawal, and nothing: each is silence.
      assert holds.({:ok, "no structure"}) == [{1, {:ok, 0}}]
      assert holds.({:ok, withdrawal(site.identity, site.site_id, hash, due)}) == [{1, {:ok, 0}}]
      assert holds.({:ok, <<>>}) == [{1, {:ok, 0}}]
      assert holds.(:none) == [{1, {:ok, 0}}]
      # A statement for a date the centre never gave, for another key, or signed by a key
      # that is not the site's.
      assert holds.(objection.(site.identity, hash, due + 1)) == [{1, {:ok, 0}}]
      assert holds.(objection.(site.identity, <<9::256>>, due)) == [{1, {:ok, 0}}]
      assert holds.(objection.(identity("claimant"), hash, due)) == [{1, {:ok, 0}}]
      assert %{from: ^due} = announced(site)

      # The owner's statement, whichever centre the witness says it is filed for: the
      # identity key signed the site, the key and the date, and nothing else.
      other = witness_withdrawal(withdrawal(site.identity, site.site_id, hash, due), 2)
      assert holds.({:ok, other}) == [{1, {:ok, 1}}]
      assert announced(site) == nil
    end

    test "a witness the centre cannot reach is asked nothing more, and holds no snapshot up",
         ctx do
      %{env: env, rand: rand, site: site, hash: hash, due: due} = ctx
      test = self()
      # A second site with a new key announced, and a snapshot that shows it.
      other = site(env, rand, "other.example")
      second = identity("second claimant")
      record = record(other.name, second, version: 1, issued_at: env.now)
      :empty = Centre.Service.handle(registration(2, second, record), :plain, env)
      {:ok, 2} = Layer5.publish(later(env, 3600))
      [first, last] = Registry.announced()
      assert [first, last] == Enum.sort([site.site_id, other.site_id])

      objections = %{
        site.site_id => withdrawal(site.identity, site.site_id, hash, due),
        other.site_id =>
          withdrawal(
            other.identity,
            other.site_id,
            ok!(Core.identity_hash(1, second.public_key)),
            env.now + 3600 + 7 * @day
          )
      }

      Application.put_env(:centre, :witnesses, %{
        1 => "https://w1.example",
        2 => "https://w2.example",
        3 => "https://w3.example"
      })

      get = fn url ->
        send(test, {:asked, url})

        cond do
          # The first witness is out of reach. The second answers for one site, with the
          # owner's statement, and then is gone. The third holds nothing.
          String.starts_with?(url, "https://w1.") ->
            {:error, :unreachable}

          url == "https://w2.example" <> objection_path(first) ->
            {:ok, witness_withdrawal(objections[first])}

          String.starts_with?(url, "https://w2.") ->
            {:error, :unreachable}

          true ->
            :none
        end
      end

      # What the second had answered before it went is taken.
      assert Witnesses.hear(env, get) ==
               [{1, {:unreachable, 0}}, {2, {:unreachable, 1}}, {3, {:ok, 0}}]

      # The first is asked once and no more. The others are asked for both sites, in order.
      urls = collect_asked()
      asked = fn witness -> Enum.filter(urls, &String.starts_with?(&1, witness)) end
      assert asked.("https://w1.") == ["https://w1.example" <> objection_path(first)]

      for witness <- ["https://w2.example", "https://w3.example"] do
        assert asked.(witness) == [
                 witness <> objection_path(first),
                 witness <> objection_path(last)
               ]
      end

      assert Repo.get!(Site, first).announced == nil
      assert Repo.get!(Site, last).announced != nil

      # The snapshot is published all the same.
      assert {:ok, 3} = Layer5.publish(later(env, 7200))
    end

    test "a slow witness, or one that cannot be asked at all, holds no snapshot up", ctx do
      %{env: env, rand: rand, site: site} = ctx
      test = self()
      # A second site with a new key announced: each witness has two questions to answer.
      other = site(env, rand, "other.example")
      second = identity("second claimant")
      record = record(other.name, second, version: 1, issued_at: env.now)
      :empty = Centre.Service.handle(registration(2, second, record), :plain, env)
      assert length(Registry.announced()) == 2
      # A manifest that names five witnesses: only its own are asked.
      message = next_message(ctx.manifest, witnesses: [1, 2, 3, 4, 5])
      :ok = Layer5.learn_manifest(message, env.now)

      Application.put_env(:centre, :witnesses, %{
        1 => "https://w1.example",
        2 => "https://w2.example",
        3 => "https://w3.example",
        4 => "https://w4.example",
        5 => "https://w5.example"
      })

      get = fn url ->
        send(test, {:asked, url})

        case url do
          # The first takes longer over one answer than the centre goes on asking it.
          "https://w1." <> _ -> Process.sleep(600) && :none
          # The second answers at once.
          "https://w2." <> _ -> :none
          # Asking the third fails, one way or another.
          "https://w3." <> _ -> raise ArgumentError, "no address"
          "https://w4." <> _ -> exit(:gone)
          "https://w5." <> _ -> throw(:gone)
        end
      end

      started = System.monotonic_time(:millisecond)
      heard = Witnesses.hear(env, get, {300, 3000})

      assert heard == [
               {1, {:unreachable, 0}},
               {2, {:ok, 0}},
               {3, {:unreachable, 0}},
               {4, {:unreachable, 0}},
               {5, {:unreachable, 0}}
             ]

      # The slow one was asked about one site, answered late, and was asked no more. The
      # one that answers was asked about both.
      urls = collect_asked()
      asked = fn witness -> Enum.count(urls, &String.starts_with?(&1, witness)) end
      assert Enum.map(1..5, &asked.("https://w#{&1}.")) == [1, 2, 1, 1, 1]
      assert System.monotonic_time(:millisecond) - started < 2000
      assert announced(site) != nil
    end

    test "a witness that never answers is left, and what the others hold is taken", ctx do
      %{env: env, site: site, hash: hash, due: due} = ctx

      Application.put_env(:centre, :witnesses, %{
        1 => "https://w1.example",
        2 => "https://w2.example"
      })

      held = witness_withdrawal(withdrawal(site.identity, site.site_id, hash, due))

      get = fn
        "https://w1." <> _ -> Process.sleep(4000) && :none
        "https://w2." <> _ -> {:ok, held}
      end

      started = System.monotonic_time(:millisecond)
      assert Witnesses.hear(env, get, {100, 400}) == [{1, {:unreachable, 0}}, {2, {:ok, 1}}]
      assert System.monotonic_time(:millisecond) - started < 2000
      assert announced(site) == nil
    end

    defp collect_asked(seen \\ []) do
      receive do
        {:asked, url} -> collect_asked([url | seen])
      after
        0 -> Enum.reverse(seen)
      end
    end

    test "a witness is asked with a GET: 200 is what it holds, 404 is nothing, and no answer is out of reach",
         ctx do
      %{site: site, hash: hash, due: due} = ctx
      test = self()
      held = witness_withdrawal(withdrawal(site.identity, site.site_id, hash, due))
      mine = objection_path(site.site_id)

      url =
        listen(fn conn ->
          send(
            test,
            {:got, conn.method, conn.request_path, Plug.Conn.get_req_header(conn, "accept")}
          )

          case conn.request_path do
            ^mine -> Plug.Conn.send_resp(conn, 200, held)
            "/broken" -> Plug.Conn.send_resp(conn, 500, held)
            _ -> Plug.Conn.send_resp(conn, 404, "")
          end
        end)

      assert Witnesses.objection_url(url <> "/", 1, site.site_id) == url <> mine
      assert Witnesses.objection_url(url, 1, site.site_id) == url <> mine
      assert Witnesses.get(url <> mine) == {:ok, held}
      assert_received {:got, "GET", ^mine, ["application/vnd.minicrypt"]}
      assert Witnesses.get(url <> objection_path(<<0::128>>)) == :none
      # A witness that answers anything else has answered, and said nothing.
      assert Witnesses.get(url <> "/broken") == :none
      assert Witnesses.get(nowhere() <> mine) == {:error, :unreachable}
    end

    test "the tick asks the witnesses before it publishes, and the snapshot shows what it then holds",
         ctx do
      %{env: env, site: site, owner: owner, hash: hash, due: due} = ctx
      test = self()
      held = witness_withdrawal(withdrawal(site.identity, site.site_id, hash, due))
      mine = objection_path(site.site_id)

      url =
        listen(fn conn ->
          send(test, {:got, conn.method, conn.request_path})

          if conn.request_path == mine,
            do: Plug.Conn.send_resp(conn, 200, held),
            else: Plug.Conn.send_resp(conn, 404, "")
        end)

      # The first witness cannot be reached. The second holds the owner's statement.
      Application.put_env(:centre, :witnesses, %{1 => nowhere(), 2 => url})

      # No snapshot is due: nobody is asked what it holds.
      :ok = Centre.Sweeper.publish(later(env, 60))
      refute_received {:got, "GET", _}
      assert %{from: ^due} = announced(site)
      assert Layer5.latest().seq == 1

      # One is due. The centre asks first, and the snapshot shows no announcement.
      :ok = Centre.Sweeper.publish(later(env, 3600))
      assert_received {:got, "GET", ^mine}
      assert announced(site) == nil
      assert Layer5.latest().seq == 2
      assert shows(2, site) == {owner, <<0::256>>, 0}
    end
  end

  # ------------------------------------------------------------------ 12.11: answers

  describe "what the centre answers (12.11)" do
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install(witnesses: [1, 2, 3])
      sites = for name <- ["a.example", "b.example", "c.example"], do: site(env, rand, name)
      {:ok, sites: sites}
    end

    test "nothing before the first snapshot", %{sites: [site | _]} do
      assert Layer5.snapshot_message() == nil
      assert Layer5.site_answer(site.site_id) == nil
      assert Layer5.entry(site.site_id) == nil
      assert Layer5.witness_request(1, 0) == nil
      assert Layer5.witness_request(2, 0, 1) == nil
      assert Layer5.witness_requests(0) == nil
    end

    test "a snapshot message is the latest snapshot and the centre's signature, without leaves",
         %{env: env} do
      {:ok, 1} = Layer5.publish(env)
      {:ok, 2} = Layer5.publish(later(env, 3600))
      %{ShownSnapshot: shown} = ok!(Wire.decode(:snapshot_message, Layer5.snapshot_message()))
      assert shown."Snapshot" == snapshot(2).fields
      assert shown.flags == 1
      assert shown.signature == snapshot(2).row.signature
      assert shown.witness_signatures == []
      refute Map.has_key?(shown, :Leaves) and shown[:Leaves] != nil
    end

    test "a site in the snapshot: its leaf with its path, and the record with its certificates",
         %{env: env, sites: sites} do
      {:ok, 1} = Layer5.publish(env)
      %{fields: fields, leaves: leaves} = snapshot(1)

      for site <- sites do
        answer = ok!(Wire.decode(:site_answer, Layer5.site_answer(site.site_id)))
        assert {answer.centre_id, answer.seq, answer.present} == {1, 1, 1}
        assert %{leaves: [leaf]} = answer."Proof"
        assert {leaf."Leaf".registry, leaf."Leaf".key} == {1, site.site_id}
        assert Enum.at(leaves, leaf.index).key == site.site_id
        assert ok!(L5.proof_leaf_root(leaf, fields.n)) == fields.root
        assert ok!(Wire.decode(:site_entry, leaf."Leaf".value)).record_version == 1

        signed = answer."SignedRecord"
        assert signed."SiteRecord" == site.record
        assert signed.signature == sign_record(site.identity, site.record)
        assert signed.certificates == [site.cert]
      end
    end

    test "a site not in it: the two leaves either side of where it would be, and no record",
         %{env: env, rand: rand, sites: sites} do
      {:ok, 1} = Layer5.publish(env)
      %{fields: fields} = snapshot(1)
      ids = sites |> Enum.map(& &1.site_id) |> Enum.sort()

      absent =
        [<<0::127, 1::1>>, :binary.copy(<<0xFF>>, 15) <> <<0xFE>>] ++
          for(n <- 1..6, do: ok!(Core.site_id("absent#{n}.example")))

      for site_id <- absent do
        answer = ok!(Wire.decode(:site_answer, Layer5.site_answer(site_id)))
        assert {answer.seq, answer.present} == {1, 0}
        assert answer[:SignedRecord] == nil
        assert %{leaves: [below, above]} = answer."Proof"
        # Neighbours, with the key strictly between them (10.4).
        assert above.index == below.index + 1
        assert {below."Leaf".registry, below."Leaf".key} < {1, site_id}
        assert {1, site_id} < {above."Leaf".registry, above."Leaf".key}
        assert ok!(L5.proof_leaf_root(below, fields.n)) == fields.root
        assert ok!(L5.proof_leaf_root(above, fields.n)) == fields.root
        refute site_id in ids
      end

      # A site registered since the snapshot is not in it, and is answered as absent.
      late = site(env, rand, "late.example")
      assert ok!(Wire.decode(:site_answer, Layer5.site_answer(late.site_id))).present == 0
    end

    test "an answer is under the latest snapshot, and carries the record held now", %{
      env: env,
      sites: [site | _]
    } do
      {:ok, 1} = Layer5.publish(env)
      {:ok, 2} = Layer5.publish(later(env, 3600))
      answer = ok!(Wire.decode(:site_answer, Layer5.site_answer(site.site_id)))
      assert answer.seq == 2

      assert ok!(L5.proof_leaf_root(hd(answer."Proof".leaves), snapshot(2).fields.n)) ==
               snapshot(2).fields.root
    end
  end

  # ------------------------------------------------------------------ 10.5: witnesses

  describe "the centre's half of a witness's round (10.5)" do
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install(witnesses: [1, 2, 3])
      site(env, rand)
      {:ok, 1} = Layer5.publish(env)
      {:ok, 2} = Layer5.publish(later(env, 3600))
      {:ok, 3} = Layer5.publish(later(env, 7200))
      {:ok, manifest: Layer5.manifest()}
    end

    defp witness_signs(witness_id, seq, manifest) do
      TestGovernance.witness_signature(witness_id, snapshot(seq).fields, manifest.hash)
    end

    test "a request to sign carries every snapshot the witness missed, each with its leaves" do
      %{ask: 1, snapshots: shown} =
        ok!(Wire.decode(:witness_request, Layer5.witness_request(1, 0)))

      assert Enum.map(shown, & &1."Snapshot".seq) == [1, 2, 3]

      for one <- shown do
        seq = one."Snapshot".seq
        assert one.flags == 3
        assert one."Snapshot" == snapshot(seq).fields
        assert one.signature == snapshot(seq).row.signature
        assert one."Leaves" == snapshot(seq).leaves
      end

      %{snapshots: shown} = ok!(Wire.decode(:witness_request, Layer5.witness_request(1, 2)))
      assert Enum.map(shown, & &1."Snapshot".seq) == [3]
      assert Layer5.witness_request(1, 3) == nil
    end

    test "a request to catch up carries the snapshot with the signatures held for it, and the chain to it",
         ctx do
      %{manifest: manifest} = ctx
      :ok = Layer5.take_witness_signature(2, witness_signs(1, 2, manifest))
      :ok = Layer5.take_witness_signature(2, witness_signs(3, 2, manifest))

      # For a witness that signed the first: the second alone.
      %{ask: 2, snapshots: [one]} =
        ok!(Wire.decode(:witness_request, Layer5.witness_request(2, 1, 2)))

      assert one."Snapshot".seq == 2
      assert one.flags == 3
      assert Enum.map(one.witness_signatures, & &1.witness_id) == [1, 3]

      # For one that signed nothing: the first as well, as its 292 bytes, so that the witness
      # can check that the second names its hash.
      %{ask: 2, snapshots: [first, ^one]} =
        ok!(Wire.decode(:witness_request, Layer5.witness_request(2, 0, 2)))

      assert first."Snapshot" == snapshot(1).fields
      assert first.flags == 0
      assert one."Snapshot".prev == snapshot(1).row.hash
      assert Layer5.witness_request(2, 0, 9) == nil
    end

    test "a witness's signature is kept if its key, under the manifest held, signed the snapshot",
         %{manifest: manifest} do
      bytes = witness_signs(2, 3, manifest)
      assert :ok = Layer5.take_witness_signature(3, bytes)
      assert Layer5.holds_signature?(3, 2, 1)
      assert Layer5.last_signed(2) == 3
      assert Layer5.last_signed(1) == 0

      %{ShownSnapshot: shown} = ok!(Wire.decode(:snapshot_message, Layer5.snapshot_message()))
      assert [%{witness_id: 2, signature: signature}] = shown.witness_signatures
      assert %{signature: ^signature} = ok!(Wire.decode(:witness_signature, bytes))

      # Again: kept once.
      assert :ok = Layer5.take_witness_signature(3, bytes)
      assert Repo.aggregate(WitnessSignature, :count) == 1
    end

    test "a signature on another snapshot, or by another key, is not kept", %{manifest: manifest} do
      assert {:error, :signature} =
               Layer5.take_witness_signature(3, witness_signs(2, 2, manifest))

      # Witness 1's signature, offered as witness 2's.
      %{signature: signature} =
        ok!(Wire.decode(:witness_signature, witness_signs(1, 3, manifest)))

      forged = ok!(Wire.encode(:witness_signature, %{witness_id: 2, signature: signature}))
      assert {:error, :signature} = Layer5.take_witness_signature(3, forged)

      # Made under another manifest: the hash it signs is not the one the centre holds.
      other = %{manifest | hash: <<7::512>>}
      assert {:error, :signature} = Layer5.take_witness_signature(3, witness_signs(2, 3, other))
      assert Repo.aggregate(WitnessSignature, :count) == 0
    end

    test "a signature from someone the manifest does not name is not kept", %{manifest: manifest} do
      assert {:error, :not_a_witness} =
               Layer5.take_witness_signature(3, witness_signs(4, 3, manifest))

      assert {:error, :no_snapshot} =
               Layer5.take_witness_signature(9, witness_signs(2, 3, manifest))

      assert {:error, :malformed} = Layer5.take_witness_signature(3, "no signature")
      assert Repo.aggregate(WitnessSignature, :count) == 0
    end

    test "a signature made under a manifest the centre no longer holds is not sent", ctx do
      %{manifest: manifest} = ctx
      :ok = Layer5.take_witness_signature(3, witness_signs(1, 3, manifest))
      :ok = Layer5.take_witness_signature(3, witness_signs(2, 3, manifest))
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      new = Layer5.manifest()

      shown = fn ->
        ok!(Wire.decode(:snapshot_message, Layer5.snapshot_message()))."ShownSnapshot"
      end

      assert shown.().witness_signatures == []
      refute Layer5.holds_signature?(3, 1, 2)

      # The old signature does not verify under the new manifest, and a new one does.
      assert {:error, :signature} =
               Layer5.take_witness_signature(3, witness_signs(1, 3, manifest))

      assert :ok = Layer5.take_witness_signature(3, witness_signs(1, 3, new))
      assert [%{witness_id: 1}] = shown.().witness_signatures
      assert Layer5.holds_signature?(3, 1, 2)
    end

    test "a round asks each configured witness that has not signed the latest snapshot", ctx do
      %{manifest: manifest} = ctx
      test = self()
      # Witness 4 is configured, and the manifest does not name it. Witness 3 is not configured.
      Application.put_env(:centre, :witnesses, %{
        1 => "https://w1.example/",
        2 => "https://w2.example/",
        4 => "https://w4.example/"
      })

      on_exit(fn -> Application.delete_env(:centre, :witnesses) end)
      :ok = Layer5.take_witness_signature(2, witness_signs(2, 2, manifest))

      post = fn url, body ->
        %{ask: 1, snapshots: shown} = ok!(Wire.decode(:witness_request, body))
        send(test, {:asked, url, Enum.map(shown, & &1."Snapshot".seq)})

        case url do
          "https://w1.example/" -> {:ok, witness_signs(1, 3, manifest)}
          "https://w2.example/" -> {:error, :unreachable}
        end
      end

      assert Enum.sort(Witnesses.round(post)) == [{1, :ok}, {2, {:error, :unreachable}}]
      # Witness 1 signed nothing before: it is sent all three. Witness 2 signed the second.
      assert_received {:asked, "https://w1.example/", [1, 2, 3]}
      assert_received {:asked, "https://w2.example/", [3]}
      refute_received {:asked, _, _}
      assert Layer5.holds_signature?(3, 1, 1)

      # The next round asks only the one whose signature is missing. A wrong answer is not kept.
      wrong = fn _url, _body -> {:ok, witness_signs(2, 2, manifest)} end
      assert Witnesses.round(wrong) == [{2, {:error, :signature}}]
      good = fn _url, _body -> {:ok, witness_signs(2, 3, manifest)} end
      assert Witnesses.round(good) == [{2, :ok}]
      assert Witnesses.round(fn _, _ -> flunk("nobody is left to ask") end) == []
    end

    test "a round under a new manifest asks again for the snapshot already signed", ctx do
      %{manifest: manifest} = ctx
      test = self()
      Application.put_env(:centre, :witnesses, %{1 => "https://w1.example/"})
      on_exit(fn -> Application.delete_env(:centre, :witnesses) end)
      :ok = Layer5.take_witness_signature(3, witness_signs(1, 3, manifest))
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      new = Layer5.manifest()

      post = fn _url, body ->
        send(
          test,
          {:asked,
           Enum.map(ok!(Wire.decode(:witness_request, body)).snapshots, & &1."Snapshot".seq)}
        )

        {:ok, witness_signs(1, 3, new)}
      end

      # The witness serves no seal here: the centre asks it for one, and asks it to sign.
      get = fn url ->
        send(test, {:fetched, url})
        :none
      end

      assert Witnesses.round(post, get) == [{1, :ok}]
      assert_received {:asked, [3]}
      assert_received {:fetched, "https://w1.example/witness/1/seal/2"}

      assert Witnesses.seal_url("https://w1.example", 1, 2) ==
               "https://w1.example/witness/1/seal/2"
    end

    test "each snapshot of a request comes with the witness signatures made under the manifest held",
         %{manifest: manifest} do
      :ok = Layer5.take_witness_signature(2, witness_signs(1, 2, manifest))
      :ok = Layer5.take_witness_signature(2, witness_signs(3, 2, manifest))
      :ok = Layer5.take_witness_signature(3, witness_signs(2, 3, manifest))
      signed = fn bytes -> Enum.map(request(bytes).snapshots, &ids/1) end
      assert signed.(Layer5.witness_request(1, 0)) == [[], [1, 3], [2]]

      %{snapshots: [_, second, _]} = request(Layer5.witness_request(1, 0))

      %{signature: signature} =
        ok!(Wire.decode(:witness_signature, witness_signs(1, 2, manifest)))

      assert [%{witness_id: 1, signature: ^signature}, %{witness_id: 3}] =
               second.witness_signatures

      # Under a new manifest the witness holds that one, and counts no signature made under
      # another: those are not sent.
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      assert signed.(Layer5.witness_request(1, 0)) == [[], [], []]
      :ok = Layer5.take_witness_signature(3, witness_signs(1, 3, Layer5.manifest()))
      assert signed.(Layer5.witness_request(1, 0)) == [[], [], [1]]
      assert signed.(Layer5.witness_request(1, 2)) == [[1]]
    end
  end

  # ------------------------------------------------------------------ 10.5: what a centre keeps

  describe "what a centre keeps (10.5)" do
    # Five snapshots, three days apart, under a manifest of four witnesses and a quorum of
    # three: the schedule of the model's `test_what_a_centre_keeps`.
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install(witnesses: [1, 2, 3, 4])
      site(env, rand)
      for n <- 1..5, do: {:ok, ^n} = Layer5.publish(later(env, (n - 1) * 3 * @day))
      {:ok, manifest: Layer5.manifest(), last: later(env, 12 * @day)}
    end

    # A signature the centre holds, as `take_witness_signature/2` leaves one. That function
    # has its own tests. What is counted here is the row.
    defp held(seq, witnesses, version \\ 1) do
      for witness_id <- witnesses do
        Repo.insert!(%WitnessSignature{
          seq: seq,
          witness_id: witness_id,
          manifest_version: version,
          signature: <<witness_id, 0::size(29_791 * 8)>>
        })
      end
    end

    defp with_leaves do
      Repo.all(from s in Snapshot, where: not is_nil(s.leaves), order_by: s.seq, select: s.seq)
    end

    defp request(bytes), do: ok!(Wire.decode(:witness_request, bytes))
    defp numbers(%{snapshots: shown}), do: Enum.map(shown, & &1."Snapshot".seq)

    test "the leaves of the last seven days, and from the newest witnessed snapshot onward",
         %{last: last} do
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      before = Repo.all(from s in Snapshot, order_by: s.seq, select: {s.snapshot, s.signature})
      assert Layer5.newest_witnessed() == 5

      # Twelve days after the first: two are more than seven days old.
      assert Layer5.drop_old_leaves(last) == 2
      assert with_leaves() == [3, 4, 5]
      assert Layer5.drop_old_leaves(last) == 0

      # A snapshot dated exactly seven days back is one of the last seven days.
      assert Layer5.drop_old_leaves(later(last, 1 * @day)) == 0
      assert Layer5.drop_old_leaves(later(last, 1 * @day + 1)) == 1
      assert with_leaves() == [4, 5]

      # The newest witnessed one keeps its leaves however old it is.
      assert Layer5.drop_old_leaves(later(last, 400 * @day)) == 1
      assert with_leaves() == [5]

      # Every snapshot and the signatures on it are kept for good.
      assert Repo.all(from s in Snapshot, order_by: s.seq, select: {s.snapshot, s.signature}) ==
               before

      assert Repo.aggregate(WitnessSignature, :count) == 15
      assert Layer5.latest().seq == 5
    end

    test "every snapshot from the newest witnessed one onward, however old", %{last: last} do
      for seq <- 1..3, do: held(seq, [1, 2, 3])
      old = later(last, 30 * @day)
      assert Layer5.newest_witnessed() == 3
      assert Layer5.drop_old_leaves(old) == 2
      assert with_leaves() == [3, 4, 5]

      # Two of four have signed the fifth. That is no quorum, and nothing more goes.
      held(5, [1, 2])
      assert Layer5.newest_witnessed() == 3
      assert Layer5.drop_old_leaves(old) == 0
      held(5, [4])
      assert Layer5.newest_witnessed() == 5
      assert Layer5.drop_old_leaves(old) == 2
      assert with_leaves() == [5]
    end

    test "a centre with no witnessed snapshot drops nothing", %{last: last, manifest: manifest} do
      old = later(last, 30 * @day)
      assert Layer5.newest_witnessed() == nil
      assert Layer5.drop_old_leaves(old) == 0
      held(4, [1, 2])
      assert Layer5.drop_old_leaves(old) == 0
      assert with_leaves() == [1, 2, 3, 4, 5]

      # Under a quorum of three, two signatures under one manifest and two under the next
      # are no quorum of either.
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      held(4, [3, 4], 2)
      assert Layer5.newest_witnessed() == nil
      assert Layer5.drop_old_leaves(old) == 0
    end

    test "from the newest witnessed under the manifest held, and until there is one, under the manifest before",
         %{last: last, manifest: manifest} do
      held(2, [1, 2, 3])
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      old = later(last, 30 * @day)

      # Nothing is witnessed under the second manifest yet. Two signatures under it are no
      # quorum. The leaves are kept from the newest witnessed under the manifest before.
      assert Layer5.newest_witnessed() == 2
      held(4, [1, 2], 2)
      assert Layer5.newest_witnessed() == 2
      assert Layer5.drop_old_leaves(old) == 1
      assert with_leaves() == [2, 3, 4, 5]

      # The fourth names the first manifest. A quorum has now signed it again under the
      # second, and that is what counts: it is witnessed under the manifest held.
      assert snapshot(4).fields.manifest_version == 1
      held(4, [3], 2)
      assert Layer5.newest_witnessed() == 4

      # From then a newer one witnessed under the manifest before counts for nothing.
      held(5, [1, 2, 3], 1)
      assert Layer5.newest_witnessed() == 4
      assert Layer5.drop_old_leaves(old) == 2
      assert with_leaves() == [4, 5]

      # A snapshot that names the manifest held, signed by a quorum under the one before, is
      # not witnessed under the manifest held either.
      {:ok, 6} = Layer5.publish(old)
      assert snapshot(6).fields.manifest_version == 2
      held(6, [1, 2, 3], 1)
      assert Layer5.newest_witnessed() == 4
    end

    test "with nothing witnessed under the manifest held or the one before, nothing is dropped",
         %{last: last, manifest: manifest} do
      held(2, [1, 2, 3])
      old = later(last, 30 * @day)
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      assert Layer5.newest_witnessed() == 2

      # A third manifest. Nothing was witnessed under the second, and what was witnessed
      # under the first is under neither the manifest held nor the one before.
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(Layer5.manifest())))
      assert Layer5.newest_witnessed() == nil
      assert Layer5.drop_old_leaves(old) == 0
      assert with_leaves() == [1, 2, 3, 4, 5]

      # A quorum under the second makes the fourth the newest under the manifest before.
      held(4, [2, 3, 4], 2)
      assert Layer5.newest_witnessed() == 4
      held(3, [1, 2, 3], 3)
      assert Layer5.newest_witnessed() == 3
    end

    test "a request to sign is not built from leaves the centre has dropped", %{last: last} do
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      2 = Layer5.drop_old_leaves(last)

      assert Layer5.witness_request(1, 0) == nil
      assert Layer5.witness_request(1, 1) == nil
      assert Layer5.witness_request(2, 0, 2) == nil
      assert numbers(request(Layer5.witness_request(1, 2))) == [3, 4, 5]

      # A witness that missed only snapshots whose leaves are kept is asked to sign, as ever.
      assert {nil, sign} = Layer5.witness_requests(2)
      assert %{ask: 1} = request(sign)
      assert numbers(request(sign)) == [3, 4, 5]
      assert {nil, _} = Layer5.witness_requests(4)
    end

    test "a witness away for longer than the leaves were kept is asked to catch up, then to sign",
         %{last: last} do
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      2 = Layer5.drop_old_leaves(last)

      for since <- [0, 1] do
        assert {catch_up, sign} = Layer5.witness_requests(since)

        # To the newest witnessed snapshot, with its leaves and the signatures of the quorum.
        # The snapshots before it are the chain to it, as 292 bytes each.
        assert %{ask: 2, snapshots: shown} = request(catch_up)
        assert Enum.map(shown, & &1."Snapshot".seq) == Enum.to_list((since + 1)..5)
        {chain, [target]} = Enum.split(shown, -1)
        assert Enum.all?(chain, &(&1.flags == 0 and &1.witness_signatures == []))
        refute Enum.any?(chain, &(Map.has_key?(&1, :Leaves) or Map.has_key?(&1, :signature)))

        assert Enum.map(chain, & &1."Snapshot") ==
                 for(n <- (since + 1)..4, do: snapshot(n).fields)

        assert target.flags == 3
        assert target."Leaves" == snapshot(5).leaves
        assert Enum.map(target.witness_signatures, & &1.witness_id) == [1, 2, 3]

        # Nothing follows the fifth, so that one is what the witness is asked to sign.
        assert %{ask: 1} = request(sign)
        assert numbers(request(sign)) == [5]
      end
    end

    test "after a catch-up the witness is asked to sign what came after it", %{last: last} do
      for seq <- 1..4, do: held(seq, [1, 2, 3])
      old = later(last, 30 * @day)
      3 = Layer5.drop_old_leaves(old)
      assert with_leaves() == [4, 5]

      assert {catch_up, sign} = Layer5.witness_requests(1)
      assert numbers(request(catch_up)) == [2, 3, 4]
      assert numbers(request(sign)) == [5]
    end

    test "with no snapshot to catch up to under the manifest held, nothing is sent", ctx do
      %{last: last, manifest: manifest} = ctx
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      2 = Layer5.drop_old_leaves(last)
      Application.put_env(:centre, :witnesses, %{4 => "https://w4.example/"})
      on_exit(fn -> Application.delete_env(:centre, :witnesses) end)

      # Every signature held was made under manifest 1. A witness takes a catch-up only on
      # signatures made under the manifest it holds.
      :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
      assert Layer5.witness_requests(0) == nil
      assert Layer5.witness_requests(0, :late) == nil
      nobody = fn _url, _body -> flunk("nothing can be sent") end
      # No witness of the roster before serves a seal: the centre can build no start.
      assert Witnesses.round(nobody, fn _url -> :none end) == [{4, {:error, :needs_a_start}}]

      # A quorum under manifest 2 on a snapshot that has lost its leaves is none to catch up to.
      held(2, [1, 2, 3], 2)
      assert Layer5.witness_requests(0) == nil
      held(4, [1, 2, 3], 2)
      assert {catch_up, sign} = Layer5.witness_requests(0)
      assert numbers(request(catch_up)) == [1, 2, 3, 4]
      assert numbers(request(sign)) == [5]
    end

    test "a round sends the catch-up first, and the request to sign whatever its answer", ctx do
      %{last: last, manifest: manifest} = ctx
      test = self()
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      2 = Layer5.drop_old_leaves(last)
      Application.put_env(:centre, :witnesses, %{4 => "https://w4.example/"})
      on_exit(fn -> Application.delete_env(:centre, :witnesses) end)
      signature = TestGovernance.witness_signature(4, snapshot(5).fields, manifest.hash)

      witness = fn to_catch_up ->
        fn url, body ->
          %{ask: ask} = asked = request(body)
          send(test, {:asked, url, ask, numbers(asked)})
          if ask == 2, do: to_catch_up, else: {:ok, signature}
        end
      end

      # Out of reach at the catch-up: nothing more is sent.
      assert Witnesses.round(witness.({:error, :unreachable})) == [{4, {:error, :unreachable}}]
      assert_received {:asked, "https://w4.example/", 2, [1, 2, 3, 4, 5]}
      refute_received {:asked, _, _, _}

      # A witness that caught up at an earlier round refuses the same snapshot, and signs.
      assert Witnesses.round(witness.({:ok, refused()})) == [{4, :ok}]
      assert_received {:asked, _, 2, [1, 2, 3, 4, 5]}
      assert_received {:asked, _, 1, [5]}
      assert Layer5.holds_signature?(5, 4, 1)
      assert Witnesses.round(fn _, _ -> flunk("nobody is left to ask") end) == []
    end

    test "the sweep drops them", %{last: last} do
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      :ok = Centre.Sweeper.sweep(last)
      assert with_leaves() == [3, 4, 5]
    end

    test "what the centre answers is under the latest snapshot, which keeps its leaves", ctx do
      %{last: last} = ctx
      for seq <- 1..5, do: held(seq, [1, 2, 3])
      4 = Layer5.drop_old_leaves(later(last, 400 * @day))
      assert with_leaves() == [5]
      site_id = ok!(Core.site_id("example.com"))
      assert %{seq: 5, present: 1} = ok!(Wire.decode(:site_answer, Layer5.site_answer(site_id)))
      assert {%{seq: 5}, %{status: 1}} = Layer5.entry(site_id)
    end
  end

  test "under a manifest with no witnesses nothing is witnessed, and nothing is dropped", ctx do
    %{env: env, rand: rand} = ctx
    :ok = TestGovernance.install()
    assert Layer5.manifest().fields.quorum == 0
    site(env, rand)
    {:ok, 1} = Layer5.publish(env)
    {:ok, 2} = Layer5.publish(later(env, 30 * @day))

    # A signature the centre would never have taken: this manifest names no witness.
    Repo.insert!(%WitnessSignature{seq: 1, witness_id: 1, manifest_version: 1, signature: "x"})
    Repo.insert!(%WitnessSignature{seq: 2, witness_id: 1, manifest_version: 1, signature: "x"})
    assert Layer5.newest_witnessed() == nil
    assert Layer5.drop_old_leaves(later(env, 60 * @day)) == 0
  end

  # ------------------------------------------------------------------ 10.6: a change of witnesses

  describe "a change of witnesses (10.6, 12.11)" do
    # Four witnesses and a quorum of three sign three snapshots. The fourth witness lags: it
    # has not signed the third. Then governance names another roster. Two stay, two are new.
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install(witnesses: [1, 2, 3, 4])
      site(env, rand)
      for n <- 1..3, do: {:ok, ^n} = Layer5.publish(later(env, (n - 1) * 3600))
      before = Layer5.manifest()
      for seq <- 1..2, do: held(seq, [1, 2, 3, 4])
      held(3, [1, 2, 3])

      :ok =
        Layer5.learn_manifest(
          TestGovernance.manifest_message(next(before, witnesses: [1, 2, 5, 6]))
        )

      on_exit(fn -> Application.delete_env(:centre, :witnesses) end)
      {:ok, before: before, manifest: Layer5.manifest()}
    end

    # A head of this centre's history, as a seal names one: its number and its hash.
    defp head(0), do: {0, @zero64}
    defp head(seq) when is_integer(seq), do: {seq, snapshot(seq).row.hash}
    defp head({seq, hash}), do: {seq, hash}

    # The seal of a witness, addressed to the manifest held: where it stopped, and the
    # snapshot it compares with.
    defp seal(witness_id, stopped, checked \\ nil, opts \\ []) do
      TestGovernance.witness_seal(
        witness_id,
        opts[:centre_id] || 1,
        opts[:manifest] || Layer5.manifest().hash,
        head(stopped),
        head(checked || stopped),
        opts
      )
    end

    # A seal with something put into its lists, signed again by its witness for the manifest
    # held. The centre builds no such seal, so the test makes its own.
    defp carrying(bytes, lists) do
      seal = ok!(Wire.decode(:witness_seal, bytes))
      seal = %{seal | more: Map.merge(seal.more, Map.new(lists))}
      message = ok!(L5.signed_message(:witness_seal, seal, Layer5.manifest().hash))
      key = TestGovernance.witness_key(seal.witness_id).signing_key
      ok!(Wire.encode(:witness_seal, %{seal | signature: Keys.sign(key, message)}))
    end

    defp start(bytes), do: ok!(Wire.decode(:witness_start, bytes))

    # The seals the centre has asked for since this was last called, as their URLs in order.
    defp fetched(seen \\ []) do
      receive do
        {:fetched, url} -> fetched([url | seen])
      after
        0 -> Enum.sort(seen)
      end
    end

    defp ids(shown), do: Enum.map(shown.witness_signatures, & &1.witness_id)

    # What the centre has sent the witnesses since this was last called, in order: the
    # witness, and `:start` or the `ask` of a request.
    defp posted(seen \\ []) do
      receive do
        {:posted, id, kind, _what} -> posted([{id, kind} | seen])
      after
        0 -> Enum.reverse(seen)
      end
    end

    # Where the six test witnesses are reached, and what each serves as its seal.
    defp witnesses(seals) do
      Application.put_env(:centre, :witnesses, Map.new(1..6, &{&1, "https://w#{&1}.example"}))
      test = self()

      fn url ->
        send(test, {:fetched, url})
        [_, id] = Regex.run(~r{^https://w(\d)\.example/witness/1/seal/2$}, url)
        Map.get(seals, String.to_integer(id), :none)
      end
    end

    # A witness's endpoint: it takes a `WitnessStart` and says nothing, and signs the latest
    # snapshot under the manifest held when asked. `answers` says otherwise for some.
    defp endpoint(answers \\ %{}) do
      test = self()
      manifest = Layer5.manifest()
      latest = Layer5.latest().seq

      fn url, body ->
        [_, id] = Regex.run(~r{^https://w(\d)\.example$}, url)
        id = String.to_integer(id)

        kind =
          case Wire.decode(:witness_start, body) do
            {:ok, _start} ->
              send(test, {:posted, id, :start, body})
              :start

            {:error, _} ->
              %{ask: ask} = asked = request(body)
              send(test, {:posted, id, ask, numbers(asked)})
              ask
          end

        case Map.get(answers, {id, kind}) do
          nil when kind == 1 -> {:ok, witness_signs(id, latest, manifest)}
          nil -> {:ok, <<>>}
          answer -> answer
        end
      end
    end

    test "a seal is kept if a witness of the roster before signed it for the manifest held" do
      assert Layer5.seals(2) == []
      first = seal(1, 3)
      assert :ok = Layer5.take_seal(first)
      assert :ok = Layer5.take_seal(first)
      # One that lagged, and one that says it stopped at the start of every history.
      lagging = seal(4, 2)
      nothing = seal(3, 0)
      assert :ok = Layer5.take_seal(lagging)
      assert :ok = Layer5.take_seal(nothing)
      # It compares with an older snapshot than the one it stopped at.
      behind = seal(2, 3, 1)
      assert :ok = Layer5.take_seal(behind)
      assert Layer5.seals(2) == [{1, first}, {2, behind}, {3, nothing}, {4, lagging}]

      # One seal of a witness for a manifest: the first it gave.
      assert :ok = Layer5.take_seal(seal(1, 2))
      assert Layer5.seals(2) == [{1, first}, {2, behind}, {3, nothing}, {4, lagging}]
      assert Layer5.seals(1) == [] and Layer5.seals(3) == []
    end

    test "a seal that a witness of the new roster would not count is not kept", ctx do
      %{before: before} = ctx
      assert {:error, :malformed} = Layer5.take_seal("no seal")
      # For another centre.
      assert {:error, :another_centre} = Layer5.take_seal(seal(1, 3, 3, centre_id: 2))
      # Witness 5 is of the new roster, and not of the one before.
      assert {:error, :not_a_witness} = Layer5.take_seal(seal(5, 3))
      # Signed by another witness's key, or addressed to another manifest.
      assert {:error, :signature} = Layer5.take_seal(seal(1, 3, 3, signer: 2))
      assert {:error, :signature} = Layer5.take_seal(seal(1, 3, 3, manifest: before.hash))

      # A seal says where its witness stopped, and no more: a list that is not empty makes
      # it a seal that was not given, whoever signed it.
      notice = %{site_id: <<1::128>>, pending: <<2::256>>, pending_from: 5, since: 4}

      objection =
        ok!(Wire.decode(:withdrawal, withdrawal(identity("owner"), <<1::128>>, <<2::256>>, 5)))

      assert {:error, :carries} = Layer5.take_seal(carrying(seal(1, 3, 3), notices: [notice]))

      assert {:error, :carries} =
               Layer5.take_seal(carrying(seal(1, 3, 3), objections: [objection]))

      # Signed as it stands, by the witness that gave it: it is the list that refuses it.
      assert :ok = Layer5.take_seal(carrying(seal(1, 3, 3), []))
      assert [{1, _}] = Layer5.seals(Layer5.manifest().version)
      Repo.delete_all(Centre.Store.WitnessSeal)

      # A head or a checked snapshot that is not on this centre's history.
      {3, third} = head(3)
      assert {:error, :another_history} = Layer5.take_seal(seal(1, {3, <<7::512>>}, 2))
      assert {:error, :another_history} = Layer5.take_seal(seal(1, 3, {2, <<7::512>>}))
      assert {:error, :another_history} = Layer5.take_seal(seal(1, {2, third}, 1))
      assert {:error, :another_history} = Layer5.take_seal(seal(1, {9, third}, 3))
      assert {:error, :another_history} = Layer5.take_seal(seal(1, {0, third}, 0))
      assert {:error, :another_history} = Layer5.take_seal(seal(1, 3, {0, third}))
      # It compares with a later snapshot than the one it stopped at.
      assert {:error, :another_history} = Layer5.take_seal(seal(1, 2, 3))
      assert Layer5.seals(2) == []
    end

    test "a start: the seals, the snapshot to start from, and the head with the centre's signature",
         ctx do
      %{before: before} = ctx
      # Fewer seals than a quorum of the roster before start nobody.
      assert {:error, :too_few_seals} = Layer5.witness_start()
      seals = %{1 => seal(1, 3), 2 => seal(2, 3), 3 => seal(3, 3), 4 => seal(4, 2)}
      for id <- [2, 1], do: :ok = Layer5.take_seal(seals[id])
      assert {:error, :too_few_seals} = Layer5.witness_start()
      for id <- [4, 3], do: :ok = Layer5.take_seal(seals[id])

      # Three of them stopped at the third and had checked it, and three signed it: that is
      # where a witness starts. It is the head too.
      assert {:ok, bytes, 3} = Layer5.witness_start()
      assert %{centre_id: 1, seals: sealed, snapshots: [second, third]} = start(bytes)
      assert sealed == for(id <- 1..4, do: seals[id])

      # The second is named by the seal of the witness that lagged. It comes as its 292
      # bytes: it shows that the seal lies under the head.
      assert second == %{Snapshot: snapshot(2).fields, flags: 0, witness_signatures: []}

      # The third comes with the centre's signature, its leaves, and the signatures made
      # under the manifest before.
      assert third."Snapshot" == snapshot(3).fields
      assert third.flags == 3
      assert third.signature == snapshot(3).row.signature
      assert third."Leaves" == snapshot(3).leaves
      assert ids(third) == [1, 2, 3]
      assert before.version == 1

      # A signature made under the manifest held is not one of the roster before.
      held(3, [5, 6], 2)
      assert {:ok, ^bytes, 3} = Layer5.witness_start()
    end

    test "where a witness starts: the newest snapshot a quorum of the roster before stands behind" do
      # The head is the third. Two seals name it as checked, and a third the second: a
      # quorum of three stands behind the second by what the seals say.
      for {id, stopped, checked} <- [{1, 3, 3}, {2, 3, 3}, {4, 3, 2}],
          do: :ok = Layer5.take_seal(seal(id, stopped, checked))

      # But three signed the third under the manifest before, and that is newer.
      assert {:ok, bytes, 3} = Layer5.witness_start()
      assert %{snapshots: [second, third]} = start(bytes)
      assert {second.flags, third.flags} == {0, 3}

      # Without the third signature there is no quorum on the third: the start is from the
      # second, with its leaves and the four signatures on it. The head is the third still,
      # and comes with the centre's signature and nothing else.
      Repo.delete_all(from w in WitnessSignature, where: w.seq == 3 and w.witness_id == 3)
      assert {:ok, bytes, 2} = Layer5.witness_start()
      assert %{snapshots: [second, third]} = start(bytes)
      assert second.flags == 3
      assert second."Leaves" == snapshot(2).leaves
      assert second.signature == snapshot(2).row.signature
      assert ids(second) == [1, 2, 3, 4]

      assert third == %{
               Snapshot: snapshot(3).fields,
               flags: 1,
               signature: snapshot(3).row.signature,
               witness_signatures: []
             }
    end

    test "a snapshot a quorum signed counts where no seal says it was checked" do
      # Each seal says its witness stopped at the third, and compares with the first.
      for id <- [1, 2, 3], do: :ok = Layer5.take_seal(seal(id, 3, 1))
      Repo.delete_all(from w in WitnessSignature, where: w.seq == 3)

      # Four signed the second. The snapshots run from the oldest a seal names to the head.
      assert {:ok, bytes, 2} = Layer5.witness_start()
      assert %{snapshots: [first, second, third]} = start(bytes)
      assert first == %{Snapshot: snapshot(1).fields, flags: 0, witness_signatures: []}
      assert {second.flags, ids(second)} == {3, [1, 2, 3, 4]}
      assert {third.flags, third.signature} == {1, snapshot(3).row.signature}

      # With no signature at all, it is what a quorum of the seals say they checked.
      Repo.delete_all(WitnessSignature)
      assert {:ok, bytes, 1} = Layer5.witness_start()
      assert %{snapshots: [first, second, third]} = start(bytes)
      assert {first.flags, second.flags, third.flags} == {3, 0, 1}
      assert first."Leaves" == snapshot(1).leaves
      assert ids(first) == []
    end

    test "a signature on a snapshot after the head the seals name is no start" do
      # Every seal says its witness stopped at the second, and had checked the first.
      for id <- [1, 2, 3], do: :ok = Layer5.take_seal(seal(id, 2, 1))
      Repo.delete_all(from w in WitnessSignature, where: w.seq == 2)

      # The centre holds a quorum's signatures on the third, which no seal reaches, and on
      # the first.
      assert {:ok, bytes, 1} = Layer5.witness_start()
      assert %{snapshots: [first, second]} = start(bytes)
      assert {first.flags, ids(first)} == {3, [1, 2, 3, 4]}
      assert {second."Snapshot".seq, second.flags} == {2, 1}
    end

    test "a roster that stands behind nothing hands over nothing but where it stopped" do
      Repo.delete_all(WitnessSignature)
      # Nobody had signed anything: every seal names the start of every history.
      for id <- [1, 2, 4], do: :ok = Layer5.take_seal(seal(id, 0))
      assert {:ok, bytes, 0} = Layer5.witness_start()
      assert %{centre_id: 1, seals: [_, _, _], snapshots: []} = start(bytes)
    end

    test "a roster that sealed a head and had checked nothing: the head, and nothing to start from" do
      for id <- [1, 2, 4], do: :ok = Layer5.take_seal(seal(id, 3, 0))

      # No seal names the second. A quorum signed it, and no quorum the third: the start is
      # from the second, and the snapshots begin there.
      Repo.delete_all(from w in WitnessSignature, where: w.seq == 3 and w.witness_id == 3)
      assert {:ok, bytes, 2} = Layer5.witness_start()
      assert %{snapshots: [second, third]} = start(bytes)
      assert {second."Snapshot".seq, second.flags} == {2, 3}
      assert {third."Snapshot".seq, third.flags} == {3, 1}

      # With no signature either, there is the head and nothing to start from.
      Repo.delete_all(WitnessSignature)
      assert {:ok, bytes, 0} = Layer5.witness_start()
      assert %{snapshots: [third]} = start(bytes)
      assert {third."Snapshot".seq, third.flags} == {3, 1}
    end

    test "no start is built from a snapshot whose leaves the centre has dropped" do
      for id <- [1, 2, 3], do: :ok = Layer5.take_seal(seal(id, 3))
      Repo.update_all(from(s in Snapshot, where: s.seq == 3), set: [leaves: nil])
      assert {:error, :leaves_dropped} = Layer5.witness_start()
    end

    test "a start holds at most 65,535 snapshots" do
      # The seals the centre holds name a head 65,535 snapshots after the first.
      sealed = fn head ->
        Repo.delete_all(Centre.Store.WitnessSeal)

        for id <- [1, 2, 3] do
          Repo.insert!(%Centre.Store.WitnessSeal{
            manifest_version: 2,
            witness_id: id,
            seal: seal(id, {head, <<1::512>>}, 1)
          })
        end
      end

      sealed.(65_536)
      assert {:error, :too_long} = Layer5.witness_start()
      # One fewer, and the start is built from what the centre holds.
      sealed.(65_535)
      assert {:ok, bytes, 3} = Layer5.witness_start()
      assert %{snapshots: [_, _, third]} = start(bytes)
      assert third.flags == 3
    end

    test "a round hands a witness that has not started a WitnessStart, then asks it to sign",
         %{manifest: manifest} do
      seals = %{1 => {:ok, seal(1, 3)}, 2 => {:ok, seal(2, 3)}, 3 => {:ok, seal(3, 3)}}
      # The fourth of the roster before is out of reach, and what the fifth serves is no seal
      # the centre asks for: it is not of the roster before.
      get = witnesses(Map.merge(seals, %{4 => {:error, :unreachable}, 5 => {:ok, "junk"}}))

      assert Witnesses.round(endpoint(), get) == [{1, :ok}, {2, :ok}, {5, :ok}, {6, :ok}]

      # The seals are fetched from each witness of the roster before, at the address of 7.2.
      assert fetched() == for(id <- 1..4, do: "https://w#{id}.example/witness/1/seal/2")
      assert {:ok, start, 3} = Layer5.witness_start()
      assert Enum.map(Layer5.seals(2), &elem(&1, 0)) == [1, 2, 3]

      # Each witness of the roster of the manifest held is handed the start first. Then it
      # is asked to sign: the snapshot it starts from is the newest, and it signs that one
      # again under the new manifest. Whether it signed before or is new, it is sent that one.
      for id <- [1, 2, 5, 6] do
        assert_received {:posted, ^id, :start, ^start}
        assert_received {:posted, ^id, 1, [3]}
        assert Layer5.holds_signature?(3, id, manifest.version)
      end

      refute_received {:posted, _, _, _}

      # A witness that has signed under the manifest held has started. It is handed nothing
      # more, and no seal is fetched again.
      {:ok, 4} = Layer5.publish(later(env(), 4 * 3600))
      nobody = fn _url -> flunk("every witness has started") end
      assert Witnesses.round(endpoint(), nobody) == [{1, :ok}, {2, :ok}, {5, :ok}, {6, :ok}]
      for id <- [1, 2, 5, 6], do: assert_received({:posted, ^id, 1, [4]})
      refute_received {:posted, _, _, _}
    end

    test "a witness that has started says so, and signs; one out of reach is sent nothing more" do
      get = witnesses(%{1 => {:ok, seal(1, 3)}, 2 => {:ok, seal(2, 3)}, 3 => {:ok, seal(3, 3)}})

      answers = %{
        # The first refuses the start: it took it at an earlier round.
        {1, :start} => {:ok, refused()},
        # The fifth is out of reach.
        {5, :start} => {:error, :unreachable},
        # The sixth takes the start, and refuses to sign.
        {6, 1} => {:ok, refused()}
      }

      assert Witnesses.round(endpoint(answers), get) ==
               [{1, :ok}, {2, :ok}, {5, {:error, :unreachable}}, {6, {:error, :malformed}}]

      # Each is handed the start, and then asked to sign: all but the one out of reach.
      assert posted() ==
               [{1, :start}, {1, 1}, {2, :start}, {2, 1}, {5, :start}, {6, :start}, {6, 1}]

      assert length(fetched()) == 4

      # The next round hands the start again to the two that have not signed under the
      # manifest held, and to nobody else. A seal the centre holds is not fetched again.
      assert Witnesses.round(endpoint(), get) == [{5, :ok}, {6, :ok}]
      assert fetched() == ["https://w4.example/witness/1/seal/2"]
      assert posted() == [{5, :start}, {5, 1}, {6, :start}, {6, 1}]
    end

    test "after the start a witness is asked to sign from where it then stands" do
      # Two signed the third, and that is no quorum: the roster before stands behind the
      # second. The centre has published a fourth since.
      Repo.delete_all(from w in WitnessSignature, where: w.seq == 3 and w.witness_id == 3)
      {:ok, 4} = Layer5.publish(later(env(), 4 * 3600))

      get =
        witnesses(%{
          1 => {:ok, seal(1, 3)},
          2 => {:ok, seal(2, 3)},
          3 => {:ok, seal(3, 2)},
          4 => {:ok, seal(4, 2)}
        })

      assert Witnesses.round(endpoint(), get) == [{1, :ok}, {2, :ok}, {5, :ok}, {6, :ok}]
      assert {:ok, _start, 2} = Layer5.witness_start()
      # A new witness is moved to the second, and checks every step from there.
      for id <- [5, 6], do: assert_received({:posted, ^id, 1, [3, 4]})
      # One that signed the third keeps its own last snapshot, which is newer.
      for id <- [1, 2], do: assert_received({:posted, ^id, 1, [4]})
    end

    test "seals are addressed to one manifest, and are of the roster of the manifest before it" do
      old = seal(1, 3)
      assert :ok = Layer5.take_seal(old)

      :ok =
        Layer5.learn_manifest(
          TestGovernance.manifest_message(next(Layer5.manifest(), witnesses: [1, 4, 5]))
        )

      # The roster before the third manifest is the roster of the second: 1, 2, 5 and 6.
      assert {:ok, %{version: 3}, %{version: 2}} = Layer5.rosters()
      assert Layer5.seals(3) == []
      assert {:error, :too_few_seals} = Layer5.witness_start()
      assert {:error, :signature} = Layer5.take_seal(old)
      assert {:error, :not_a_witness} = Layer5.take_seal(seal(3, 3))
      assert :ok = Layer5.take_seal(seal(6, 3))
      assert [{6, _}] = Layer5.seals(3)
      assert [{1, ^old}] = Layer5.seals(2)
    end

    test "with too few seals the centre builds no start, and asks as it would have", ctx do
      %{manifest: manifest} = ctx
      # Two of the roster before serve a seal. That is no quorum of four.
      get = witnesses(%{1 => {:ok, seal(1, 3)}, 2 => {:ok, seal(2, 3)}})

      # No snapshot is signed under the manifest held, so there is none to start late on.
      # The witnesses are asked to sign all the same: one that was handed a start by another
      # road signs, and one that was not refuses.
      assert Witnesses.round(endpoint(%{{5, 1} => {:ok, refused()}}), get) ==
               [{1, :ok}, {2, :ok}, {5, {:error, :malformed}}, {6, :ok}]

      # Those that signed the third before are sent that one. The others signed nothing.
      for id <- [1, 2], do: assert_received({:posted, ^id, 1, [3]})
      for id <- [5, 6], do: assert_received({:posted, ^id, 1, [1, 2, 3]})
      refute_received {:posted, _, _, _}
      assert Layer5.holds_signature?(3, 1, manifest.version)
      assert length(fetched()) == 4
    end

    test "a witness that was handed no start starts late: it is asked to catch up to a snapshot its own roster signed",
         ctx do
      %{manifest: manifest} = ctx
      # Three of the new roster started and signed the third under the manifest held. The
      # sixth comes up later. The seals can no longer be had.
      held(3, [1, 2, 5], manifest.version)
      {:ok, 4} = Layer5.publish(later(env(), 4 * 3600))
      get = witnesses(%{})
      Application.put_env(:centre, :witnesses, %{6 => "https://w6.example"})

      assert Witnesses.round(endpoint(), get) == [{6, :ok}]
      # To the third, on the signatures of its own roster made under the manifest it holds.
      assert_received {:posted, 6, 2, [1, 2, 3]}
      assert_received {:posted, 6, 1, [4]}
      refute_received {:posted, _, _, _}

      {catch_up, _sign} = Layer5.witness_requests(0, :late)
      {_chain, [target]} = Enum.split(request(catch_up).snapshots, -1)
      assert {target.flags, ids(target)} == {3, [1, 2, 5]}
      # A witness that has started is asked to catch up only where leaves are gone.
      assert {nil, _sign} = Layer5.witness_requests(0)
    end
  end

  test "nobody seals for a first manifest, or after a manifest that named no witnesses", ctx do
    %{env: env, rand: rand} = ctx
    assert Layer5.rosters() == {:error, :no_manifest}
    :ok = TestGovernance.install()
    site(env, rand)
    {:ok, 1} = Layer5.publish(env)
    assert Layer5.rosters() == {:error, :not_needed}
    assert Layer5.witness_start() == {:error, :not_needed}

    # The manifest before named no witnesses: a witness of this one starts at once.
    :ok =
      Layer5.learn_manifest(
        TestGovernance.manifest_message(next(Layer5.manifest(), witnesses: [1, 2, 3]))
      )

    manifest = Layer5.manifest()
    assert Layer5.rosters() == {:error, :not_needed}
    seal = TestGovernance.witness_seal(1, 1, manifest.hash, {0, @zero64}, {0, @zero64})
    assert {:error, :not_needed} = Layer5.take_seal(seal)

    # So a round hands it no start and fetches no seal. It is asked to sign.
    test = self()
    Application.put_env(:centre, :witnesses, %{1 => "https://w1.example"})
    on_exit(fn -> Application.delete_env(:centre, :witnesses) end)

    post = fn _url, body ->
      send(test, {:asked, numbers(request(body))})
      {:ok, TestGovernance.witness_signature(1, snapshot(1).fields, manifest.hash)}
    end

    assert Witnesses.round(post, fn _url -> flunk("nobody sealed") end) == [{1, :ok}]
    assert_received {:asked, [1]}

    # The next manifest follows one that named witnesses and this centre.
    :ok = Layer5.learn_manifest(TestGovernance.manifest_message(next(manifest)))
    assert {:ok, %{version: 3}, %{version: 2}} = Layer5.rosters()
  end

  test "nobody seals for a centre the manifest before did not name" do
    :ok = TestGovernance.install(centres: [{2, 2, 1}], witnesses: [1, 2, 3])
    held = Layer5.manifest()

    :ok =
      Layer5.learn_manifest(
        TestGovernance.manifest_message(next(held, centres: [{1, 1, 1}, {2, 2, 1}]))
      )

    assert Layer5.rosters() == {:error, :not_needed}
  end

  # ------------------------------------------------------------------ 12.6: the fetch of the centre channel

  describe "a fetch in the centre channel (12.6)" do
    setup %{env: env, rand: rand} do
      :ok = TestGovernance.install()
      {:ok, site: site(env, rand), device: enrol(env, rand)}
    end

    defp fetch(env, device, kind, key) do
      case exchange(env, device, {:fetch, %{kind: kind, key: key}}) do
        {0, {:fetch, %{data: data}}, device} -> {data, device}
        {status, nil, device} -> {status, device}
      end
    end

    test "kinds 2 to 6 return what the centre holds, byte for byte", ctx do
      %{env: env, site: site, device: device} = ctx
      {:ok, 1} = Layer5.publish(env)

      {cert, device} = fetch(env, device, 2, site.cert_id)
      assert cert == site.certificate
      {answer, device} = fetch(env, device, 3, site.site_id)
      assert answer == Layer5.site_answer(site.site_id)
      {absent, device} = fetch(env, device, 3, <<5::128>>)
      assert absent == Layer5.site_answer(<<5::128>>)
      {policy, device} = fetch(env, device, 4, <<>>)
      assert policy == Layer5.policy_message()
      {snapshot, device} = fetch(env, device, 5, <<>>)
      assert snapshot == Layer5.snapshot_message()
      {manifest, _device} = fetch(env, device, 6, <<1::32>>)
      assert manifest == Layer5.manifest_message(1)
    end

    test "a key the centre holds nothing under is status 4", %{env: env, device: device} do
      {:ok, 1} = Layer5.publish(env)
      assert {4, device} = fetch(env, device, 2, <<9::128>>)
      assert {4, device} = fetch(env, device, 6, <<2::32>>)
      # Kind 1 is an issue record. This centre holds none.
      assert {4, device} = fetch(env, device, 1, <<9::128>>)
      assert Repo.get!(Centre.Store.Account, device.account_id).ck == device.ck
    end

    test "a suspended site's certificates are handed over as before (10.7)", ctx do
      %{env: env, site: site, device: device} = ctx
      {:ok, 1} = Layer5.publish(env)
      {cert, device} = fetch(env, device, 2, site.cert_id)
      {answer, device} = fetch(env, device, 3, site.site_id)
      assert cert == site.certificate
      assert [_] = ok!(Wire.decode(:site_answer, answer))."SignedRecord".certificates

      # "they are public"
      :ok = Registry.set_status(site.site_id, 2)
      assert {^cert, device} = fetch(env, device, 2, site.cert_id)
      assert {^answer, _device} = fetch(env, device, 3, site.site_id)
      assert Centre.Service.fetch(2, site.cert_id) == {:ok, site.certificate}
    end

    test "before the first snapshot, a snapshot and a site answer are status 5", ctx do
      %{env: env, site: site, device: device} = ctx
      assert {5, device} = fetch(env, device, 5, <<>>)
      assert {5, device} = fetch(env, device, 3, site.site_id)
      # The table and the manifest do not wait for a snapshot.
      assert {<<_::binary>>, _} = fetch(env, device, 4, <<>>)
    end

    test "a centre with no policy table answers status 5", %{env: env, device: device} do
      Repo.delete_all(Centre.Store.PolicyTable)
      assert {5, _} = fetch(env, device, 4, <<>>)
    end

    test "a snapshot with four witnesses' signatures fits the body, and comes whole", ctx do
      %{env: env, device: device} = ctx
      held = Layer5.manifest()

      :ok =
        Layer5.learn_manifest(
          TestGovernance.manifest_message(next(held, witnesses: [1, 2, 3, 4]))
        )

      manifest = Layer5.manifest()
      {:ok, 1} = Layer5.publish(env)

      for id <- 1..4 do
        :ok =
          Layer5.take_witness_signature(
            1,
            TestGovernance.witness_signature(id, snapshot(1).fields, manifest.hash)
          )
      end

      {message, _} = fetch(env, device, 5, <<>>)
      assert byte_size(message) == 149_292
      assert message == Layer5.snapshot_message()
    end

    test "the fetch is the same function the carrier serves a GET from" do
      assert Centre.Service.fetch(4, <<>>) == {:ok, Layer5.policy_message()}
      assert Centre.Service.fetch(5, <<>>) == {:error, 5}
      assert Centre.Service.fetch(7, <<>>) == {:error, 4}
      # A key of the wrong length for its kind is a key nothing is held under.
      assert Centre.Service.fetch(3, <<1, 2, 3>>) == {:error, 4}
      assert Centre.Service.fetch(5, <<1>>) == {:error, 4}
    end
  end

  # ------------------------------------------------------------------ the keys

  describe "the snapshot key" do
    @tag :tmp_dir
    test "is made from a seed of 96 bytes, given as it is, in a file, or in hex", %{tmp_dir: dir} do
      seed = :crypto.hash(:sha512, "a seed") <> <<3::256>>
      pair = Keys.from_seed(seed)
      assert pair == ok!(Core.sig_keygen(1, seed))
      old = Application.get_env(:centre, :snapshot_key)
      on_exit(fn -> Application.put_env(:centre, :snapshot_key, old) end)

      Application.put_env(:centre, :snapshot_key, {:seed, seed})
      assert Keys.snapshot_key() == pair

      File.write!(Path.join(dir, "raw"), seed)
      Application.put_env(:centre, :snapshot_key, {:file, Path.join(dir, "raw")})
      assert Keys.snapshot_key() == pair

      File.write!(Path.join(dir, "hex"), Base.encode16(seed, case: :lower) <> "\n")
      Application.put_env(:centre, :snapshot_key, {:file, Path.join(dir, "hex")})
      assert Keys.snapshot_key() == pair

      File.write!(Path.join(dir, "short"), "abcd")
      Application.put_env(:centre, :snapshot_key, {:file, Path.join(dir, "short")})
      assert_raise ArgumentError, fn -> Keys.snapshot_key() end

      Application.put_env(:centre, :snapshot_key, nil)
      assert Keys.snapshot_key() == nil
    end

    test "a signature the centre makes outside tests is hedged, and verifies" do
      old = Application.get_env(:centre, :layer5_signer)
      Application.delete_env(:centre, :layer5_signer)
      on_exit(fn -> Application.put_env(:centre, :layer5_signer, old) end)
      key = TestGovernance.key("hedged")
      one = Keys.sign(key.signing_key, "a message")
      two = Keys.sign(key.signing_key, "a message")
      assert one != two
      assert :ok = L5.verify(key.public_key, "a message", one)
      assert :ok = L5.verify(key.public_key, "a message", two)
    end
  end

  test "the registration the model driver and the page read is the entry of the leaf", %{
    env: env,
    rand: rand
  } do
    :ok = TestGovernance.install()
    site = site(env, rand)
    {:ok, 1} = Layer5.publish(env)
    assert entry_of(1, site.site_id) == Registration.entry(Repo.get!(Site, site.site_id))
  end
end
