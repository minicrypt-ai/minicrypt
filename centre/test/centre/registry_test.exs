defmodule Centre.RegistryTest do
  @moduledoc """
  The centre's registry of sites (section 10.7): a `SiteRegistration` for a new name and for
  a known one, the announcement of a new identity key, the owner's `Withdrawal`, and the one
  HTTPS request the centre makes to validate a name.

  Every message goes through `Centre.Service.handle/3`, as it would arrive. Every refusal is
  asserted with the reason the centre refused for.
  """
  use Centre.DataCase, async: false

  import Centre.Test.Peer

  alias Centre.Protocol.Registration
  alias Centre.Registry
  alias Centre.Service
  alias Centre.Store.{Site, SiteCert, SiteGrant}
  alias Minicrypt.Core
  alias Minicrypt.Core.{Layer5, Wire}

  @name "example.com"
  @day 86_400

  setup do
    env = env()
    identity = identity(@name)
    keys = site_keys(@name, 3, env.now - 60, env.now + @day)
    test = self()

    # Which identity key each name answers for over HTTPS. The real request is tested below.
    Application.put_env(:centre, :test_answers, %{@name => identity.public_key})

    Application.put_env(:centre, :validator, fn record ->
      send(test, {:validated, record.name})

      if Application.get_env(:centre, :test_answers)[record.name] == record.identity,
        do: %{method: 1},
        else: nil
    end)

    on_exit(fn ->
      Application.delete_env(:centre, :validator)
      Application.delete_env(:centre, :test_answers)
    end)

    {:ok, env: env, rand: peer_rand(), identity: identity, keys: keys}
  end

  defp handle(env, bytes), do: Service.handle(bytes, :plain, env)

  # A snapshot of a centre whose call is always answered: its manifest names no witness, or
  # a quorum has signed. `called/2` and `at_snapshot/4` say otherwise where a test needs it.
  defp at_snapshot(env, site), do: Registration.at_snapshot(env, site, answered())
  defp answered, do: fn _announced -> true end
  defp unanswered, do: fn _announced -> false end
  defp row(name \\ @name), do: Repo.get(Site, ok!(Core.site_id(name)))

  defp answers(name \\ @name, key),
    do: Application.put_env(:centre, :test_answers, %{name => key})

  # A record of the test site at a version, listing the certificates given.
  defp rec(identity, version, certs \\ [], opts \\ []) do
    record(
      opts[:name] || @name,
      identity,
      [version: version, cert_ids: Enum.map(certs, &ok!(Layer5.cert_id(&1)))] ++ opts
    )
  end

  defp register(env, identity, record, certs \\ [], opts \\ []),
    do: handle(env, registration(opts[:purpose] || 1, identity, record, certs, opts))

  # ------------------------------------------------------------------ 6.9

  describe "the canonical service name (6.9)" do
    test "lower case, no trailing dot, and a port only when it is not 443" do
      for name <- [
            "example.com",
            "example.com:8443",
            "xn--bcher-kva.example",
            "a.b.c",
            "localhost:1"
          ] do
        assert Registration.canonical?(name), name
      end
    end

    test "a receiver refuses a name that is not already in this form, and converts nothing" do
      for name <- [
            "Example.com",
            "example.com.",
            " example.com",
            "example.com:443",
            "example.com:08443",
            "example.com:0",
            "example.com:65536",
            "example.com:x",
            "https://example.com",
            "example.com/",
            "-a.example",
            "a..example",
            "",
            "bücher.example",
            "a:b:c",
            String.duplicate("a", 64) <> ".example"
          ] do
        refute Registration.canonical?(name), name
      end
    end

    test "a record whose name is not canonical is refused", %{env: env, identity: identity} do
      for name <- ["Example.com", "example.com:443", "example.com."] do
        answers(name, identity.public_key)
        record = rec(identity, 1, [], name: name)
        assert {:refused, :name} = register(env, identity, record)
      end

      assert Repo.aggregate(Site, :count) == 0
    end
  end

  # ------------------------------------------------------------------ a new name

  describe "a new name (10.7)" do
    test "a record whose name answers for its key is taken, with the certificate it lists",
         %{env: env, identity: identity, keys: keys} do
      record = rec(identity, 3, [keys.cert])
      assert :empty = register(env, identity, record, [keys.cert])
      assert_received {:validated, @name}

      site = row()
      assert site.site_id == ok!(Core.site_id(@name))
      assert {site.service_name, site.status, site.record_version} == {@name, 1, 3}
      assert site.record == ok!(Wire.encode(:site_record, record))
      assert site.identity_key == identity.public_key
      assert site.identity_hash == ok!(Core.identity_hash(1, identity.public_key))
      # The entry records when the name was validated, and how: over HTTPS.
      assert {site.validated_at, site.method} == {env.now, 1}
      assert {site.g, site.sc, site.announced} == {0, nil, nil}

      assert [%SiteCert{sig_alg: 3, cert_id: cert_id, online_key: online}] = Repo.all(SiteCert)
      assert cert_id == keys |> Map.fetch!(:certificate) |> Core.cert_id() |> ok!()
      assert online == keys.online.public_key
    end

    test "a registered site can fetch its first component (6.10)", ctx do
      %{env: env, rand: rand, identity: identity, keys: keys} = ctx
      assert :empty = register(env, identity, rec(identity, 1, [keys.cert]), [keys.cert])

      peer = %{
        site_id: ok!(Core.site_id(@name)),
        cert_id: ok!(Layer5.cert_id(keys.cert)),
        sig_alg: 3,
        online: keys.online
      }

      request = component_request(env, rand, peer)
      assert {:reply, <<_::binary-54>>} = Service.handle(request, {:ok, 1}, env)
    end

    test "the identity key of the record must have signed it", %{env: env, identity: identity} do
      record = rec(identity, 1)
      other = identity("someone else")

      assert {:refused, :signature} =
               register(env, identity, record, [], signature: sign_record(other, record))

      assert row() == nil
      refute_received {:validated, _}
    end

    test "a record dated more than 300 seconds ahead is refused", %{env: env, identity: identity} do
      ahead = rec(identity, 1, [], issued_at: env.now + 301)
      assert {:refused, :dated_ahead} = register(env, identity, ahead)
      assert row() == nil

      edge = rec(identity, 1, [], issued_at: env.now + 300)
      assert :empty = register(env, identity, edge)
    end

    test "a name that does not answer for the key is refused", %{env: env, identity: identity} do
      answers(identity("someone else").public_key)
      assert {:refused, :not_validated} = register(env, identity, rec(identity, 1))
      assert_received {:validated, @name}
      assert row() == nil
    end

    test "no new name is enrolled while a break is declared (11.3)", %{
      env: env,
      identity: identity
    } do
      assert {:refused, :break} = register(%{env | break: true}, identity, rec(identity, 1))
      assert row() == nil
      # The centre does not even ask the name.
      refute_received {:validated, _}
      assert :empty = register(env, identity, rec(identity, 1))
    end

    test "bytes that are no registration are refused", %{env: env, identity: identity} do
      bytes = registration(1, identity, rec(identity, 1))
      size = byte_size(bytes) - 1
      assert {:refused, :malformed} = handle(env, binary_part(bytes, 0, size))
      assert {:refused, :malformed} = handle(env, bytes <> <<0>>)
      assert row() == nil
    end
  end

  # ------------------------------------------------------------------ certificates

  describe "the certificates a record lists (10.8)" do
    defp cert(identity, env, fields \\ %{}) do
      online = ok!(Core.sig_keygen(3, :binary.copy(<<7>>, 48)))

      certificate(
        identity,
        Map.merge(
          %{
            site_id: ok!(Core.site_id(@name)),
            sig_alg: 3,
            online_key: online.public_key,
            not_before: env.now - 60,
            not_after: env.now + @day
          },
          fields
        )
      )
    end

    test "one made for another site is refused", %{env: env, identity: identity} do
      other = cert(identity, env, %{site_id: ok!(Core.site_id("other.example"))})

      assert {:refused, :certificate} =
               register(env, identity, rec(identity, 1, [other]), [other])

      assert row() == nil
    end

    test "one the identity key did not sign is refused", %{env: env, identity: identity} do
      forged = cert(identity("someone else"), env)

      assert {:refused, :certificate} =
               register(env, identity, rec(identity, 1, [forged]), [forged])
    end

    test "one that runs longer than 90 days is refused", %{env: env, identity: identity} do
      long = cert(identity, env, %{not_after: env.now - 60 + 90 * @day + 1})
      assert {:refused, :certificate} = register(env, identity, rec(identity, 1, [long]), [long])

      exact = cert(identity, env, %{not_after: env.now - 60 + 90 * @day})
      assert :empty = register(env, identity, rec(identity, 1, [exact]), [exact])
    end

    test "one that does not run from one time to a later one is refused", %{
      env: env,
      identity: identity
    } do
      still = cert(identity, env, %{not_before: env.now, not_after: env.now})

      assert {:refused, :certificate} =
               register(env, identity, rec(identity, 1, [still]), [still])
    end

    test "one out of date is refused, with 300 seconds allowed before its start", %{
      env: env,
      identity: identity
    } do
      early = cert(identity, env, %{not_before: env.now + 301})

      assert {:refused, :certificate} =
               register(env, identity, rec(identity, 1, [early]), [early])

      late = cert(identity, env, %{not_before: env.now - @day, not_after: env.now - 1})
      assert {:refused, :certificate} = register(env, identity, rec(identity, 1, [late]), [late])

      soon = cert(identity, env, %{not_before: env.now + 300})
      assert :empty = register(env, identity, rec(identity, 1, [soon]), [soon])
    end

    test "one the record does not list is ignored, even a bad one", %{
      env: env,
      identity: identity,
      keys: keys
    } do
      forged = cert(identity("someone else"), env)
      assert :empty = register(env, identity, rec(identity, 1, [keys.cert]), [forged, keys.cert])
      assert [%SiteCert{cert_id: cert_id}] = Repo.all(SiteCert)
      assert cert_id == ok!(Layer5.cert_id(keys.cert))
    end

    test "one carried twice is kept once, and one listed and not brought is not needed", %{
      env: env,
      identity: identity,
      keys: keys
    } do
      other = cert(identity, env)
      record = rec(identity, 1, [keys.cert, other])
      assert :empty = register(env, identity, record, [keys.cert, keys.cert])
      assert Repo.aggregate(SiteCert, :count) == 1
    end
  end

  # ------------------------------------------------------------------ a known name

  describe "a known name (10.7)" do
    setup %{env: env, identity: identity, keys: keys} do
      :empty = register(env, identity, rec(identity, 2, [keys.cert]), [keys.cert])
      assert_received {:validated, @name}
      :ok
    end

    test "a higher version under the same key takes the record's place", ctx do
      %{env: env, rand: rand, identity: identity} = ctx
      other = site(env, rand, "other.example")
      # The name need not answer again: the key the centre holds signed it.
      answers(nil)
      newer = rec(identity, 3, [], grants_from: 77)
      assert :empty = register(later(env, 500), identity, newer)
      refute_received {:validated, _}

      site = row()
      assert site.record_version == 3
      assert site.record == ok!(Wire.encode(:site_record, newer))
      assert Registration.grants_from(site) == 77
      assert site.validated_at == env.now
      # A certificate the record no longer lists is not kept: that is how a key is retired.
      # Another site's certificate is no part of this.
      assert [%SiteCert{site_id: kept}] = Repo.all(SiteCert)
      assert kept == other.site_id
    end

    test "the same record again is accepted, and may bring a certificate it lists", ctx do
      %{env: env, identity: identity, keys: keys} = ctx
      Repo.delete_all(SiteCert)
      record = rec(identity, 2, [keys.cert])
      assert :empty = register(env, identity, record)
      assert Repo.aggregate(SiteCert, :count) == 0
      assert :empty = register(env, identity, record, [keys.cert])
      assert Repo.aggregate(SiteCert, :count) == 1
    end

    test "a record that is not newer is refused", %{env: env, identity: identity} do
      before = row()
      assert {:refused, :not_newer} = register(env, identity, rec(identity, 1))
      # The same number with other contents is not the same record.
      assert {:refused, :not_newer} =
               register(env, identity, rec(identity, 2, [], grants_from: 5))

      assert row() == before
    end

    test "a record under another identity key is not an update", %{env: env} do
      other = identity("new owner")
      # Even if the name now answers for the other key.
      answers(other.public_key)
      before = row()
      assert {:refused, :another_key} = register(env, other, rec(other, 9))
      assert row() == before
    end

    test "the site's key at the centre is untouched by a newer record", ctx do
      %{env: env, rand: rand, identity: identity, keys: keys} = ctx

      peer = %{
        site_id: ok!(Core.site_id(@name)),
        cert_id: ok!(Layer5.cert_id(keys.cert)),
        sig_alg: 3,
        online: keys.online,
        sc: nil,
        g: 0,
        epoch: nil,
        change: nil
      }

      peer = associate(env, rand, peer)
      assert :empty = register(env, identity, rec(identity, 3, [keys.cert]))
      assert {row().sc, row().g} == {peer.sc, 1}
    end
  end

  # ------------------------------------------------------------------ a new identity key

  describe "a new identity key (10.7)" do
    setup %{env: env, identity: identity, keys: keys} do
      :empty = register(env, identity, rec(identity, 2, [keys.cert]), [keys.cert])
      assert_received {:validated, @name}
      claimant = identity("claimant")
      {:ok, claimant: claimant, claimant_hash: ok!(Core.identity_hash(1, claimant.public_key))}
    end

    defp announce(env, claimant, opts \\ []),
      do: register(env, claimant, rec(claimant, opts[:version] || 1, [], opts), [], purpose: 2)

    test "a record under a key the name answers for is announced, and replaces nothing yet",
         ctx do
      %{env: env, identity: identity, claimant: claimant, claimant_hash: hash} = ctx
      answers(claimant.public_key)
      assert :empty = announce(env, claimant)
      assert_received {:validated, @name}

      site = row()
      assert site.identity_key == identity.public_key
      assert site.record_version == 2
      assert %{identity_hash: ^hash, from: nil, method: 1, version: 1} = site.announced
      assert site.announced.validated_at == env.now
      assert Repo.aggregate(SiteCert, :count) == 1
    end

    test "the name must answer for the new key", %{env: env, claimant: claimant} do
      assert {:refused, :not_validated} = announce(env, claimant)
      assert row().announced == nil
    end

    test "none is asked for while a break is declared (11.3)", %{env: env, claimant: claimant} do
      answers(claimant.public_key)
      assert {:refused, :break} = announce(%{env | break: true}, claimant)
      refute_received {:validated, _}
      assert row().announced == nil
    end

    test "the key the centre already holds is not a new one", %{env: env, identity: identity} do
      assert {:refused, :same_key} = announce(env, identity, version: 5)
      assert row().announced == nil
    end

    test "it is for a name the centre holds", %{env: env, claimant: claimant} do
      answers("unheard.example", claimant.public_key)

      assert {:refused, :unknown_site} =
               announce(env, claimant, name: "unheard.example")

      assert row("unheard.example") == nil
    end

    test "the record is held to the same checks as any other", %{env: env, claimant: claimant} do
      answers(claimant.public_key)
      assert {:refused, :dated_ahead} = announce(env, claimant, issued_at: env.now + 301)
      record = rec(claimant, 1)

      assert {:refused, :signature} =
               register(env, claimant, record, [],
                 purpose: 2,
                 signature: sign_record(identity("someone else"), record)
               )

      assert row().announced == nil
    end

    test "a request for the key already announced changes nothing", ctx do
      %{env: env, claimant: claimant, claimant_hash: hash} = ctx
      answers(claimant.public_key)
      assert :empty = announce(env, claimant)
      shown = %{row() | announced: %{row().announced | from: env.now + 7 * @day}}
      Registry.replace!(shown)
      before = row()

      # The same record again, byte for byte, as anybody who has seen it can send it.
      assert :empty = announce(later(env, 60), claimant)
      assert row() == before

      # Another record under the same key: not the date, and not the record announced.
      assert :empty = announce(later(env, 120), claimant, version: 2)
      assert row() == before
      assert %{identity_hash: ^hash, version: 1} = row().announced
      assert row().announced.from == env.now + 7 * @day

      # It is held to every check all the same: a name that no longer answers for the key
      # is refused, and what is announced stays.
      answers(identity("somebody else").public_key)
      assert {:refused, :not_validated} = announce(later(env, 180), claimant)
      assert row() == before

      # The owner's certificates are not the request's to touch.
      assert Repo.aggregate(SiteCert, :count) == 1
    end

    test "whoever asked may ask again once the announcement is gone, and waits again", ctx do
      %{env: env, claimant: claimant, claimant_hash: hash} = ctx
      answers(claimant.public_key)
      assert :empty = announce(env, claimant)
      Registry.replace!(%{row() | announced: nil})

      assert :empty = announce(later(env, 60), claimant, version: 2)
      assert %{identity_hash: ^hash, from: nil, version: 2, dates: []} = row().announced
    end

    test "a second request for a site that has one announced takes its place", ctx do
      %{env: env, claimant: claimant, claimant_hash: hash} = ctx
      answers(claimant.public_key)
      assert :empty = announce(env, claimant)
      Registry.replace!(%{row() | announced: %{row().announced | from: env.now + 7 * @day}})

      # Another key, which the name now answers for. The first announcement is gone whole:
      # its key, its record, and the date a snapshot gave it.
      second = identity("second claimant")
      second_hash = ok!(Core.identity_hash(1, second.public_key))
      answers(second.public_key)
      asked = later(env, 3 * @day)
      assert :empty = announce(asked, second, version: 7, issued_at: asked.now)

      announced = row().announced
      assert %{identity_hash: ^second_hash, from: nil, version: 7} = announced
      assert announced.identity_key == second.public_key
      assert announced.validated_at == asked.now
      assert announced.identity_hash != hash
      assert Repo.aggregate(from(s in Site, where: not is_nil(s.announced)), :count) == 1
    end

    test "the record under the new key carries a version of its own", ctx do
      %{env: env, identity: identity, claimant: claimant} = ctx
      # The record held is version 2. One under the key held must be newer than that.
      assert {:refused, :not_newer} = register(env, identity, rec(identity, 1))
      # One under a new key need not: 1 is below it, and 2 is the same number.
      answers(claimant.public_key)
      assert :empty = announce(env, claimant, version: 1)
      assert row().announced.version == 1
      Registry.replace!(%{row() | announced: nil})
      assert :empty = announce(env, claimant, version: 2)
      assert row().announced.version == 2
      assert row().record_version == 2

      # And it is the version of the entry when the key takes over.
      Registry.replace!(%{row() | record_version: 40, announced: nil})
      assert :empty = announce(env, claimant, version: 3)
      {:shown, shown} = at_snapshot(env, row())
      {:replaced, new} = at_snapshot(at(env, shown.announced.from), shown)
      assert new.record_version == 3
    end

    test "a registry shows at most 32,767 announcements, and a full one takes no request for a site that has none",
         ctx do
      %{env: env, claimant: claimant} = ctx
      assert Centre.Protocol.Env.most_announced(env) == 32_767
      # A centre may allow itself fewer, and never more: no witness signs more.
      assert Centre.Protocol.Env.most_announced(%{env | max_announced: 40_000}) == 32_767
      few = %{env | max_announced: 2}

      for name <- ["b.example", "c.example"] do
        owner = identity(name)
        answers(name, owner.public_key)
        :empty = register(env, owner, rec(owner, 1, [], name: name))
      end

      ask = fn env, name, label ->
        new = identity(label)
        answers(name, new.public_key)
        register(env, new, rec(new, 1, [], name: name), [], purpose: 2)
      end

      assert :empty = ask.(few, @name, "claimant")
      assert :empty = ask.(few, "b.example", "claimant b")
      # Two are announced. The third name answers for its new key, and is refused all the same.
      assert {:refused, :full} = ask.(few, "c.example", "claimant c")
      assert row("c.example").announced == nil

      # A second request for a site that has one announced adds none, and is taken.
      assert :empty = ask.(few, "b.example", "another for b")
      assert row("b.example").announced.identity_key == identity("another for b").public_key
      assert row().announced.identity_key == claimant.public_key

      # One fewer, by a withdrawal or by a change that took effect, and there is room for one.
      Registry.replace!(%{row() | announced: nil})
      assert :empty = ask.(few, "c.example", "claimant c")
      assert {:refused, :full} = ask.(few, @name, "claimant")
      # With the allowance of the draft there is room.
      assert :empty = ask.(env, @name, "claimant")
    end
  end

  # ------------------------------------------------------------------ a withdrawal

  describe "the owner withdraws an announcement (10.7)" do
    setup %{env: env, identity: identity} do
      :empty = register(env, identity, rec(identity, 1))
      claimant = identity("claimant")
      answers(claimant.public_key)
      :empty = register(env, claimant, rec(claimant, 1), [], purpose: 2)
      # The next snapshot shows it, due seven days on.
      due = env.now + 7 * @day
      Registry.replace!(%{row() | announced: %{row().announced | from: due}})
      hash = ok!(Core.identity_hash(1, claimant.public_key))
      {:ok, due: due, hash: hash, site_id: ok!(Core.site_id(@name))}
    end

    test "a statement that names the key and the date drops that announcement", ctx do
      %{env: env, identity: identity, due: due, hash: hash, site_id: site_id} = ctx
      assert :empty = handle(env, withdrawal(identity, site_id, hash, due))
      assert row().announced == nil
      assert row().identity_key == identity.public_key
    end

    test "a suspended site's record, an announcement and a withdrawal are taken as before",
         ctx do
      %{env: env, identity: identity, due: due, hash: hash, site_id: site_id} = ctx
      :ok = Registry.set_status(site_id, 2)

      # The withdrawal of the announcement held.
      assert :empty = handle(env, withdrawal(identity, site_id, hash, due))
      assert row().announced == nil

      # A newer record under the key held.
      assert :empty = register(later(env, 10), identity, rec(identity, 2))
      assert row().record_version == 2

      # A new announcement, which the next snapshot would date.
      claimant = identity("claimant")
      assert :empty = register(later(env, 20), claimant, rec(claimant, 1), [], purpose: 2)
      assert %{identity_hash: ^hash, from: nil} = row().announced

      # None of it ends the suspension. Only the centre does.
      assert row().status == 2
      :ok = Registry.set_status(site_id, 1)
      assert row().status == 1
      assert {:error, :unknown_site} = Registry.set_status(<<9::128>>, 2)
    end

    test "it drops the announcement it names, and no other", ctx do
      %{env: env, identity: identity, due: due, hash: hash, site_id: site_id} = ctx

      assert {:refused, :no_such_announcement} =
               handle(env, withdrawal(identity, site_id, hash, due + 1))

      assert {:refused, :no_such_announcement} =
               handle(env, withdrawal(identity, site_id, <<9::256>>, due))

      assert %{identity_hash: ^hash, from: ^due} = row().announced

      # Before a snapshot has shown it, an announcement has no date to name: not 0, and not
      # the date the next snapshot is going to give it.
      Registry.replace!(%{row() | announced: %{row().announced | from: nil}})

      assert {:refused, :no_such_announcement} =
               handle(env, withdrawal(identity, site_id, hash, 0))

      assert {:refused, :no_such_announcement} =
               handle(env, withdrawal(identity, site_id, hash, due))

      assert %{identity_hash: ^hash, from: nil} = row().announced

      Registry.replace!(%{row() | announced: nil})

      assert {:refused, :no_such_announcement} =
               handle(env, withdrawal(identity, site_id, hash, due))
    end

    test "a statement names an announcement by any date the centre has given that request",
         ctx do
      %{env: env, identity: identity, due: due, hash: hash, site_id: site_id} = ctx
      # The centre announced the request again, twice: it has had three dates.
      announced = Map.merge(row().announced, %{from: due + 900, dates: [due, due + 400]})
      Registry.replace!(%{row() | announced: announced})
      assert Registration.dates(announced) == [due + 900, due, due + 400]

      # A date it never gave names nothing.
      for date <- [due - 1, due + 1, due + 401, due + 901, 0] do
        assert {:refused, :no_such_announcement} =
                 handle(env, withdrawal(identity, site_id, hash, date))
      end

      # Another key under a date it did give names nothing either.
      assert {:refused, :no_such_announcement} =
               handle(env, withdrawal(identity, site_id, <<9::256>>, due))

      assert row().announced == announced

      # Each date it gave names the announcement: the first, one between, and the one shown.
      for date <- [due, due + 400, due + 900] do
        Registry.replace!(%{row() | announced: announced})
        assert :empty = handle(env, withdrawal(identity, site_id, hash, date))
        assert row().announced == nil
      end
    end

    test "only the key the centre holds for the site withdraws", ctx do
      %{env: env, identity: identity, due: due, hash: hash, site_id: site_id} = ctx
      claimant = identity("claimant")

      # Under the claimant's own key.
      assert {:refused, :not_this_key} = handle(env, withdrawal(claimant, site_id, hash, due))

      # Naming the owner's key, and signed by another.
      forged = withdrawal(claimant, site_id, hash, due, identity_key: identity.public_key)
      assert {:refused, :signature} = handle(env, forged)

      # For a site the centre does not hold.
      other = ok!(Core.site_id("other.example"))
      assert {:refused, :not_this_key} = handle(env, withdrawal(identity, other, hash, due))
      assert %{identity_hash: ^hash, from: ^due} = row().announced
    end

    test "bytes that are no withdrawal are refused", ctx do
      %{env: env, identity: identity, due: due, hash: hash, site_id: site_id} = ctx
      bytes = withdrawal(identity, site_id, hash, due)
      assert {:refused, :malformed} = handle(env, bytes <> <<0>>)
      assert row().announced != nil
    end
  end

  # ------------------------------------------------------------------ at a snapshot

  describe "an announcement at a snapshot (10.7)" do
    setup %{env: env, rand: rand} do
      site = site(env, rand) |> then(&associate(env, rand, &1))
      claimant = identity("claimant")
      record = rec(claimant, 4)

      announced = %{
        record: ok!(Wire.encode(:site_record, record)),
        signature: sign_record(claimant, record),
        version: 4,
        identity_key: claimant.public_key,
        identity_hash: ok!(Core.identity_hash(1, claimant.public_key)),
        validated_at: env.now + 5,
        method: 1,
        from: nil
      }

      {:ok, site: site, row: %{row() | announced: announced}}
    end

    test "nothing announced, nothing done", %{env: env, row: row} do
      bare = %{row | announced: nil}
      assert {:none, ^bare} = at_snapshot(env, bare)
    end

    test "the first snapshot that shows it sets the date, seven days after its own time", ctx do
      %{env: env, row: row} = ctx
      assert {:shown, shown} = at_snapshot(env, row)
      assert shown.announced.from == env.now + 7 * @day
      assert shown.identity_key == row.identity_key
    end

    test "it takes effect at the first snapshot on or after that date", %{env: env, row: row} do
      {:shown, shown} = at_snapshot(env, row)
      due = shown.announced.from
      assert {:none, ^shown} = at_snapshot(at(env, due - 1), shown)
      assert {:replaced, _} = at_snapshot(at(env, due), shown)
      assert {:replaced, _} = at_snapshot(at(env, due + 5000), shown)
    end

    test "the new record takes the place of the old, and nothing of the old owner's is kept",
         ctx do
      %{env: env, row: row} = ctx
      assert row.sc != nil and row.comps != [] and row.accepted != nil
      {:shown, shown} = at_snapshot(env, row)
      {:replaced, new} = at_snapshot(at(env, shown.announced.from), shown)

      assert new.identity_key == row.announced.identity_key
      assert new.identity_hash == row.announced.identity_hash
      assert {new.record, new.record_sig} == {row.announced.record, row.announced.signature}
      assert new.record_version == 4
      assert {new.site_id, new.service_name, new.status} == {row.site_id, row.service_name, 1}
      # The name was validated against the new key when it was announced.
      assert {new.validated_at, new.method} == {env.now + 5, 1}
      assert new.announced == nil

      # Not its chain key there. The new owner starts as a new site does.
      assert {new.sc, new.g, new.epoch, new.e_eff} == {nil, 0, nil, nil}

      assert {new.comps, new.pending, new.change, new.last_act, new.last_tls} ==
               {[], nil, nil, nil, nil}

      assert {new.accepted, new.claim} == {nil, nil}
    end

    test "a replacement that falls due leaves the entry suspended", %{env: env, row: row} do
      {:shown, shown} = at_snapshot(env, %{row | status: 2})
      assert shown.status == 2
      {:replaced, new} = at_snapshot(at(env, shown.announced.from), shown)
      assert new.identity_key == row.announced.identity_key
      assert new.status == 2
    end

    test "an announcement that comes due during a break is dropped", %{env: env, row: row} do
      {:shown, shown} = at_snapshot(env, row)
      broken = %{at(env, shown.announced.from) | break: true}
      assert {:dropped, kept} = at_snapshot(broken, shown)
      assert kept.announced == nil
      assert {kept.identity_key, kept.sc} == {row.identity_key, row.sc}
      # Before its date a break changes nothing.
      early = %{at(env, shown.announced.from - 1) | break: true}
      assert {:none, ^shown} = at_snapshot(early, shown)
    end

    test "a new announcement has no date before the one its first snapshot gives", ctx do
      %{env: env, row: row} = ctx
      assert {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      assert %{from: from} = shown.announced
      assert from == env.now + 7 * @day
      assert Registration.dates(shown.announced) == [from]
      assert Registration.dates(row.announced) == [nil]
    end

    test "past the date it is shown once more, and the change waits for a quorum", ctx do
      %{env: env, row: row} = ctx
      {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      due = shown.announced.from

      # Before the date, and at it, nothing: a snapshot dated at the date is not past it.
      assert {:none, ^shown} = Registration.at_snapshot(at(env, due - 1), shown, unanswered())
      assert {:none, ^shown} = Registration.at_snapshot(at(env, due), shown, unanswered())

      # Past it, the last call: the announcement as it was, and the time of this snapshot.
      assert {:called, called} =
               Registration.at_snapshot(at(env, due + 1), shown, unanswered())

      assert called.announced == Map.put(shown.announced, :call, due + 1)
      assert called.identity_key == row.identity_key
      assert Registration.entry(called).pending_from == due

      # The first snapshot after a quorum has signed the call makes the change.
      assert {:replaced, new} = Registration.at_snapshot(at(env, due + 2), called, answered())
      assert new.identity_key == row.announced.identity_key

      # What is asked about is the announcement, with its date.
      test = self()

      asked = fn announced ->
        send(test, {:asked, announced.from})
        true
      end

      assert {:replaced, _} = Registration.at_snapshot(at(env, due + 2), called, asked)
      assert_received {:asked, ^due}
      # Before the date nobody is asked.
      assert {:none, _} = Registration.at_snapshot(at(env, due - 1), shown, asked)
      refute_received {:asked, _}
    end

    test "a call that has no quorum an hour on is announced again", ctx do
      %{env: env, row: row} = ctx
      {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      due = shown.announced.from
      {:called, called} = Registration.at_snapshot(at(env, due + 600), shown, unanswered())

      next = at(env, due + 4200)
      assert {:again, again} = Registration.at_snapshot(next, called, unanswered())

      # The same request, with a date seven days after this snapshot's time. The centre
      # keeps the date it gave before, and this announcement has had no call.
      assert again.announced ==
               Map.merge(shown.announced, %{
                 from: next.now + 7 * @day,
                 dates: [due],
                 again: false,
                 call: nil
               })

      assert again.identity_key == row.identity_key
      assert Registration.dates(again.announced) == [next.now + 7 * @day, due]

      # It waits its seven days as any announcement does, is called, and can be announced
      # again: every date is kept, oldest first.
      second = again.announced.from
      assert {:none, ^again} = Registration.at_snapshot(at(env, second - 1), again, answered())
      {:called, called} = Registration.at_snapshot(at(env, second + 1), again, unanswered())
      {:again, third} = Registration.at_snapshot(at(env, second + 3601), called, unanswered())
      assert third.announced.dates == [due, second]
      assert third.announced.from == second + 3601 + 7 * @day
    end

    test "a call stands for 3,600 seconds: a snapshot made sooner shows the announcement as it was",
         ctx do
      %{env: env, row: row} = ctx
      {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      due = shown.announced.from
      {:called, called} = Registration.at_snapshot(at(env, due + 600), shown, unanswered())
      assert called.announced.call == due + 600
      assert Centre.Protocol.Env.call_stands() == 3600

      # Fifteen seconds on, and a second short of the hour, no quorum has signed. The call
      # stands: the announcement as it was, its date and its call.
      for sooner <- [due + 615, due + 600 + 3599] do
        assert {:none, ^called} = Registration.at_snapshot(at(env, sooner), called, unanswered())
      end

      # A quorum on a snapshot dated later than the date serves, however soon it is found.
      assert {:replaced, _} = Registration.at_snapshot(at(env, due + 615), called, answered())

      # The first snapshot dated 3,600 seconds after the call announces again.
      assert {:again, again} =
               Registration.at_snapshot(at(env, due + 600 + 3600), called, unanswered())

      assert again.announced.from == due + 4200 + 7 * @day
      assert again.announced.dates == [due]
      assert again.announced.call == nil
    end

    test "a new manifest: what is not yet due is announced again in the next snapshot", ctx do
      %{env: env, row: row} = ctx
      {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      due = shown.announced.from

      # Not yet due when the manifest comes: marked, and nothing else changes.
      marked = Registration.new_manifest(shown, due - 1)
      assert marked.announced == Map.put(shown.announced, :again, true)
      assert Registration.entry(marked).pending_from == due

      # The next snapshot announces again, whatever its time and whoever has signed: before
      # the old date, at it, and after it.
      for now <- [due - 1000, due, due + 1000], called <- [answered(), unanswered()] do
        assert {:again, again} = Registration.at_snapshot(at(env, now), marked, called)
        assert %{from: from, dates: [^due], again: false, call: nil} = again.announced
        assert from == now + 7 * @day
      end

      # No snapshot has shown it yet: it has no date, and gets its first as it would have.
      fresh = Registration.new_manifest(row, env.now)
      refute Map.get(fresh.announced, :again, false)
      assert {:shown, first} = Registration.at_snapshot(env, fresh, unanswered())
      assert Registration.dates(first.announced) == [env.now + 7 * @day]

      # Nothing announced, nothing marked.
      bare = %{row | announced: nil}
      assert Registration.new_manifest(bare, due) == bare
    end

    test "a new manifest: what is past its date keeps it, and is called once more", ctx do
      %{env: env, row: row} = ctx
      {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      due = shown.announced.from
      {:called, called} = Registration.at_snapshot(at(env, due + 600), shown, unanswered())

      # At the date, and past it, with a call that stands or with none: the date stays, no
      # mark is set, and the call it had was to the roster that has gone.
      for site <- [shown, called], now <- [due, due + 700] do
        kept = Registration.new_manifest(site, now)
        assert kept.announced == Map.put(site.announced, :call, nil)
        refute Map.get(kept.announced, :again, false)
      end

      # So the next snapshot is a call again, under the new manifest, and not an announcement
      # made again.
      kept = Registration.new_manifest(called, due + 700)

      assert {:called, again} =
               Registration.at_snapshot(at(env, due + 4200), kept, unanswered())

      assert %{from: ^due, call: call} = again.announced
      assert call == due + 4200
      assert Map.get(again.announced, :dates, []) == []

      # If that call finds no quorum either, the centre announces again.
      assert {:again, _} = Registration.at_snapshot(at(env, due + 7800), again, unanswered())
    end

    test "a break drops what is due whether or not it was called, and not what is marked", ctx do
      %{env: env, row: row} = ctx
      {:shown, shown} = Registration.at_snapshot(env, row, unanswered())
      due = shown.announced.from
      {:called, called} = Registration.at_snapshot(at(env, due + 600), shown, unanswered())
      broken = %{at(env, due + 4200) | break: true}

      assert {:dropped, %{announced: nil}} =
               Registration.at_snapshot(broken, called, unanswered())

      assert {:dropped, %{announced: nil}} =
               Registration.at_snapshot(broken, called, answered())

      # What a new manifest marked, before its date, is announced again all the same, though
      # the snapshot comes after that date: under the date it then has it is not yet due.
      marked = Registration.new_manifest(shown, due - 600)
      assert marked.announced.again

      assert {:again, %{announced: again}} =
               Registration.at_snapshot(broken, marked, unanswered())

      assert again.from == due + 4200 + Centre.Protocol.Env.notice()
      assert again.dates == [due] and again.again == false
    end

    test "the certificates and the grants of the old owner are deleted, and no other site's",
         ctx do
      %{env: env, rand: rand, site: site} = ctx
      other = site(env, rand, "other.example")
      Repo.insert!(%SiteGrant{site_id: site.site_id, account_id: <<1::128>>, terms: %{}})
      Repo.insert!(%SiteGrant{site_id: other.site_id, account_id: <<1::128>>, terms: %{}})
      assert Repo.aggregate(SiteCert, :count) == 2
      :ok = Registry.forget_owner(site.site_id)
      assert [%SiteCert{site_id: kept}] = Repo.all(SiteCert)
      assert [%SiteGrant{site_id: ^kept}] = Repo.all(SiteGrant)
      assert kept == other.site_id
    end
  end

  # ------------------------------------------------------------------ the answer of the site's own URL

  describe "what validates a name (10.7)" do
    test "the site's own record, for this site, under this key, signed by it", %{
      identity: identity
    } do
      record = rec(identity, 1)
      {:ok, answer} = Registration.read_signed(signed_record(identity, record))
      assert Registration.answers_for?(answer, record)

      # Another version of the site's record is as good: the key is what is compared.
      {:ok, older} = Registration.read_signed(signed_record(identity, rec(identity, 9)))
      assert Registration.answers_for?(older, record)
    end

    test "a record under another key, for another site, or not signed by its key is no answer",
         %{identity: identity} do
      record = rec(identity, 1)
      other = identity("someone else")

      {:ok, another_key} = Registration.read_signed(signed_record(other, rec(other, 1)))
      refute Registration.answers_for?(another_key, record)

      elsewhere = rec(identity, 1, [], name: "other.example")
      {:ok, another_site} = Registration.read_signed(signed_record(identity, elsewhere))
      refute Registration.answers_for?(another_site, record)

      unsigned = signed_record(identity, record, [], signature: sign_record(other, record))
      {:ok, forged} = Registration.read_signed(unsigned)
      refute Registration.answers_for?(forged, record)
    end
  end

  describe "the HTTPS request" do
    defmodule SitePlug do
      @moduledoc "A site's server: its record at the well-known path, a redirect, and a flood."
      def init(opts), do: opts

      def call(%Plug.Conn{request_path: "/.well-known/minicrypt"} = conn, _opts) do
        case Application.get_env(:centre, :test_site_answer) do
          {:body, body} ->
            Plug.Conn.send_resp(conn, 200, body)

          {:status, status} ->
            Plug.Conn.send_resp(conn, status, "")

          :redirect ->
            conn
            |> Plug.Conn.put_resp_header("location", "/elsewhere")
            |> Plug.Conn.send_resp(302, "")
        end
      end

      def call(conn, _opts), do: Plug.Conn.send_resp(conn, 200, "elsewhere")
    end

    setup %{tmp_dir: dir} do
      files = Centre.Test.Tls.certificate(dir)
      port = Centre.Test.Tls.listen(SitePlug, files)
      # The real request, not the table above.
      Application.delete_env(:centre, :validator)

      Application.put_env(:centre, Centre.Registry.Fetch,
        allow_private: true,
        cacertfile: files.cacertfile
      )

      on_exit(fn ->
        Application.put_env(:centre, Centre.Registry.Fetch, [])
        Application.delete_env(:centre, :test_site_answer)
      end)

      {:ok, name: "localhost:#{port}", port: port}
    end

    @describetag :tmp_dir

    test "the record is fetched from the name, over TLS verified for the name", %{name: name} do
      Application.put_env(:centre, :test_site_answer, {:body, "a record"})
      assert Registry.Fetch.get(name, 1000) == {:ok, "a record"}
    end

    test "a site registers over a real connection", %{env: env, name: name} do
      identity = identity(name)
      record = record(name, identity, version: 1, issued_at: env.now)
      Application.put_env(:centre, :test_site_answer, {:body, signed_record(identity, record)})

      assert :empty = handle(env, registration(1, identity, record))
      assert %Site{service_name: ^name, method: 1, record_version: 1} = row(name)
    end

    test "a site that serves another key's record, or no record, is not registered", %{
      env: env,
      name: name
    } do
      identity = identity(name)
      record = record(name, identity, version: 1, issued_at: env.now)
      other = identity("someone else")

      Application.put_env(
        :centre,
        :test_site_answer,
        {:body, signed_record(other, record(name, other, version: 1, issued_at: env.now))}
      )

      assert {:refused, :not_validated} = handle(env, registration(1, identity, record))

      Application.put_env(:centre, :test_site_answer, {:body, "not a record"})
      assert {:refused, :not_validated} = handle(env, registration(1, identity, record))

      Application.put_env(:centre, :test_site_answer, {:status, 404})
      assert {:refused, :not_validated} = handle(env, registration(1, identity, record))
      assert row(name) == nil
    end

    test "a certificate the centre has no root for is no answer", %{name: name} do
      Application.put_env(:centre, Centre.Registry.Fetch, allow_private: true)
      Application.put_env(:centre, :test_site_answer, {:body, "a record"})
      assert Registry.Fetch.get(name, 1000) == {:error, :unreachable}
    end

    test "a certificate for another name is no answer", %{port: port, tmp_dir: dir} do
      # The same listener is reached under a second name of this machine, which its
      # certificate does not carry.
      Application.put_env(:centre, Centre.Registry.Fetch,
        allow_private: true,
        cacertfile: Path.join(dir, "ca.pem")
      )

      Application.put_env(:centre, :test_site_answer, {:body, "a record"})
      {:ok, host} = :inet.gethostname()

      case :inet.getaddr(host, :inet) do
        {:ok, _} ->
          assert Registry.Fetch.get("#{String.downcase(to_string(host))}:#{port}", 1000) ==
                   {:error, :unreachable}

        {:error, _} ->
          :ok
      end
    end

    test "a private address is not connected to", %{name: name} do
      Application.put_env(:centre, Centre.Registry.Fetch, [])
      assert Registry.Fetch.get(name, 1000) == {:error, :private_address}
    end

    test "a name that does not resolve", %{port: port} do
      assert Registry.Fetch.get("no-such-host.invalid:#{port}", 1000) == {:error, :unresolved}
    end

    test "a redirect is not followed, and another status is a failure", %{name: name} do
      Application.put_env(:centre, :test_site_answer, :redirect)
      assert Registry.Fetch.get(name, 1000) == {:error, :status}
      Application.put_env(:centre, :test_site_answer, {:status, 404})
      assert Registry.Fetch.get(name, 1000) == {:error, :status}
    end

    test "a body is read up to the size given and no further", %{name: name} do
      Application.put_env(:centre, :test_site_answer, {:body, :binary.copy("a", 1000)})
      assert {:ok, _} = Registry.Fetch.get(name, 1000)
      Application.put_env(:centre, :test_site_answer, {:body, :binary.copy("a", 1001)})
      assert Registry.Fetch.get(name, 1000) == {:error, :too_large}
    end

    test "nobody listening", %{tmp_dir: _} do
      assert Registry.Fetch.get("localhost:1", 1000) == {:error, :unreachable}
    end
  end
end
