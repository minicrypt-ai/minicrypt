defmodule Centre.DeviceTest do
  @moduledoc """
  A device's association with the centre: how long a component waits (6.2), activation (6.4),
  the centre channel (6.8), adding a component (6.6), moving to a new device (6.7), closing an
  account (6.5) and network components (6.2).

  Every refusal is asserted with the reason the centre refused for. The reason never leaves
  the centre: `CentreWeb.MinicryptPlugTest` checks that the wire shows six bytes for each.
  """
  use Centre.DataCase, async: false

  import Centre.Test.Peer

  alias Centre.Protocol.Device
  alias Centre.Service
  alias Centre.Store.{Account, Enrolment}
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  setup do
    {:ok, env: env(), rand: peer_rand()}
  end

  defp flip_last(bytes) do
    size = byte_size(bytes) - 1
    <<head::binary-size(^size), last>> = bytes
    head <> <<Bitwise.bxor(last, 1)>>
  end

  defp account(assoc), do: Repo.get!(Account, assoc.account_id)
  defp handle(env, bytes, carrier \\ :plain), do: Service.handle(bytes, carrier, env)

  # ------------------------------------------------------------------ 6.4

  describe "activation (6.4)" do
    test "a device activates, and both sides hold the same chain key", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, act} = activate_request(rand, enrol_id, seed)
      assert {:reply, response} = handle(env, bytes)
      assert byte_size(response) == 160
      assoc = activate_finish(act, response)

      stored = account(assoc)
      assert stored.ck == assoc.ck
      assert {stored.status, stored.n} == {"pending", 0}
      assert assoc.claim == %{level: 2, lineages: 0, kex_alts: 0}
      assert assoc.record.activated_on == div(env.now, 86_400)
      assert assoc.record.issued_at == env.now

      # Both delete s and AK: the seed has left the store.
      assert %Enrolment{state: "used", seed: nil} = Repo.get!(Enrolment, enrol_id)
    end

    test "while the account is pending, an identical request gets the identical response",
         %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, act} = activate_request(rand, enrol_id, seed)
      {:reply, first} = handle(env, bytes)
      assert {:reply, ^first} = handle(later(env, 3600), bytes)

      # Once the account is active, the stored response is gone and the entry is used.
      assoc = activate_finish(act, first)
      {0, _, _} = exchange(env, assoc, {:ping, %{}})
      assert {:refused, :entry_used} = handle(env, bytes)
      assert %Account{act_response: nil, act_request_hash: nil} = account(assoc)
    end

    test "a pending account is deleted after 24 hours, with its stored response", %{
      env: env,
      rand: rand
    } do
      {enrol_id, seed} = issue(env, rand)
      {bytes, act} = activate_request(rand, enrol_id, seed)
      {:reply, response} = handle(env, bytes)
      assoc = activate_finish(act, response)

      assert {:reply, ^response} = handle(later(env, 86_400), bytes)
      assert %Account{status: "pending"} = account(assoc)

      # Step 1 of 6.4: time removes the account before anything is looked at.
      assert {:refused, :entry_used} = handle(later(env, 86_401), bytes)
      assert Repo.get(Account, assoc.account_id) == nil
      assert {:refused, :no_account} = handle(later(env, 86_401), request(assoc, {:ping, %{}}))
    end

    test "an exchange that meets a pending account after 24 hours deletes it", %{
      env: env,
      rand: rand
    } do
      assoc = enrol(env, rand)
      ping = request(assoc, {:ping, %{}})
      assert {:refused, :no_account} = handle(later(env, 86_401), ping)
      assert Repo.get(Account, assoc.account_id) == nil

      # In its last second the account is served.
      other = enrol(env, rand)
      assert {:reply, _} = handle(later(env, 86_400), request(other, {:ping, %{}}))
    end

    test "time comes first: a wrong tag for an expired component is counted against nothing",
         %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, _} = activate_request(rand, enrol_id, seed)
      assert {:refused, :entry_expired} = handle(later(env, 601), flip_last(bytes))
      assert %Enrolment{state: "expired", fails: 0, seed: nil} = Repo.get!(Enrolment, enrol_id)
    end

    test "an entry the centre does not hold is refused", %{env: env, rand: rand} do
      {bytes, _} = activate_request(rand, rand.(16), rand.(32))
      assert {:refused, :unknown_entry} = handle(env, bytes)
    end

    test "a second claimant for a used entry is refused", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, _} = activate_request(rand, enrol_id, seed)
      {:reply, _} = handle(env, bytes)
      {other, _} = activate_request(rand, enrol_id, seed)
      assert {:refused, :entry_used} = handle(env, other)
    end

    test "a wrong tag is refused, and the third voids the entry and erases its seed",
         %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, _} = activate_request(rand, enrol_id, seed)
      bad = flip_last(bytes)

      assert {:refused, :bad_tag} = handle(env, bad)
      assert %Enrolment{state: "pending", fails: 1} = Repo.get!(Enrolment, enrol_id)
      assert {:refused, :bad_tag} = handle(env, bad)
      assert {:refused, :bad_tag} = handle(env, bad)
      assert %Enrolment{state: "void", fails: 3, seed: nil} = Repo.get!(Enrolment, enrol_id)
      assert {:refused, :entry_void} = handle(env, bytes)
    end

    test "the record names the day of activation, not the day of issue (6.1)", %{
      env: env,
      rand: rand
    } do
      # An offline batch waits what its issue record says.
      {enrol_id, seed} = issue(env, rand, subtype: 2, life: 3 * 86_400)
      {bytes, act} = activate_request(rand, enrol_id, seed, observed: {2, 2, 255})
      next_day = later(env, 86_400)
      {:reply, response} = handle(next_day, bytes)
      record = activate_finish(act, response).record
      assert record.issued_at == env.now
      assert record.activated_on == div(env.now, 86_400) + 1
    end

    test "two wrong tags leave the entry usable", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, _} = activate_request(rand, enrol_id, seed)
      assert {:refused, :bad_tag} = handle(env, flip_last(bytes))
      assert {:refused, :bad_tag} = handle(env, flip_last(bytes))
      assert {:reply, _} = handle(env, bytes)
    end

    test "a tag made with another seed is refused", %{env: env, rand: rand} do
      {enrol_id, _seed} = issue(env, rand)
      {bytes, _} = activate_request(rand, enrol_id, rand.(32))
      assert {:refused, :bad_tag} = handle(env, bytes)
    end

    test "each observed value must equal the record's", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand, channel: 3, kex: 1, store: "network")

      for observed <- [{2, 1, 255}, {3, 0, 0}, {3, 0, 15}, {1, 0, 255}] do
        {bytes, _} = activate_request(rand, enrol_id, seed, observed: observed)
        assert {:refused, :observed} = handle(env, bytes)
      end

      # A mismatch does not count against the entry: the sender holds the seed.
      assert %Enrolment{state: "pending", fails: 0} = Repo.get!(Enrolment, enrol_id)

      {optical, optical_seed} = issue(env, rand, channel: 2, subtype: 1)
      {bytes, _} = activate_request(rand, optical, optical_seed, observed: {2, 3, 255})
      assert {:refused, :observed} = handle(env, bytes)

      # The layout ties the three values together (12.3), so few triples differ in one value
      # alone. Above: the key exchange alone, and the subtype alone. Here: the channel alone.
      {direct, direct_seed} = issue(env, rand, channel: 1)
      {bytes, _} = activate_request(rand, direct, direct_seed, observed: {4, 0, 255})
      assert {:refused, :observed} = handle(env, bytes)

      {bytes, act} = activate_request(rand, enrol_id, seed, observed: {3, 0, 1})
      assert {:reply, response} = handle(env, bytes)
      assert activate_finish(act, response).claim == %{level: 1, lineages: 0, kex_alts: 2}
    end

    test "an expired entry is refused and its seed erased", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand, life: 600)
      {bytes, _} = activate_request(rand, enrol_id, seed)
      assert {:refused, :entry_expired} = handle(later(env, 601), bytes)
      assert %Enrolment{state: "expired", seed: nil} = Repo.get!(Enrolment, enrol_id)
      assert {:refused, :entry_expired} = handle(env, bytes)
    end

    test "an entry is good in its last second", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand, life: 600)
      {bytes, _} = activate_request(rand, enrol_id, seed)
      assert {:reply, _} = handle(later(env, 600), bytes)
    end

    test "a request for another centre is refused", %{env: env, rand: rand} do
      {enrol_id, seed} = issue(env, rand)
      {bytes, _} = activate_request(rand, enrol_id, seed, centre_id: 2)
      assert {:refused, :another_centre} = handle(env, bytes)
      assert %Enrolment{fails: 0} = Repo.get!(Enrolment, enrol_id)
    end

    test "an account identifier already in use is refused, and nothing is stored (5.7)",
         %{env: env, rand: rand} do
      {first, seed1} = issue(env, rand)
      {second, seed2} = issue(env, rand)
      {bytes1, _} = activate_request(rand, first, seed1)
      {bytes2, _} = activate_request(rand, second, seed2)

      # The same random stream twice: the centre draws the same account identifier.
      assert {:reply, _} = handle(env(seed: "same"), bytes1)
      assert {:refused, :store} = handle(env(seed: "same"), bytes2)
      assert %Enrolment{state: "pending", seed: ^seed2} = Repo.get!(Enrolment, second)
      assert Repo.aggregate(Account, :count) == 1
    end
  end

  # ------------------------------------------------------------------ 6.8

  describe "the centre channel (6.8)" do
    setup %{env: env, rand: rand} do
      {:ok, assoc: enrol(env, rand)}
    end

    test "an exchange steps both chains, and the account becomes active", ctx do
      %{env: env, assoc: assoc} = ctx
      {0, {:empty, %{}}, next} = exchange(env, assoc, {:ping, %{}})
      stored = account(next)
      assert {stored.n, stored.status} == {1, "active"}
      assert stored.ck == next.ck
      assert stored.ck == ok!(Core.ratchet(assoc.ck))
      {0, _, after_two} = exchange(env, next, {:ping, %{}})
      assert account(after_two).ck == after_two.ck
    end

    test "a lost response: the same request gets the same bytes, and nothing moves twice", ctx do
      %{env: env, assoc: assoc} = ctx
      bytes = request(assoc, {:ping, %{}})
      {:reply, first} = handle(env, bytes)
      assert {:reply, ^first} = handle(later(env, 5000), bytes)
      assert {:reply, ^first} = handle(env, bytes)
      assert account(assoc).n == 1
      {0, _, next} = response(assoc, first, 0)
      assert account(next).ck == next.ck
    end

    test "a request that does not open changes nothing", ctx do
      %{env: env, assoc: assoc} = ctx
      before = account(assoc)
      assert {:refused, :open} = handle(env, flip_last(request(assoc, {:ping, %{}})))
      assert {:refused, :open} = handle(env, request(assoc, {:ping, %{}}, ck: <<7::256>>))
      assert account(assoc) == before
    end

    test "an account the centre does not hold is refused", ctx do
      %{env: env, assoc: assoc} = ctx
      stranger = %{assoc | account_id: <<9::128>>}
      assert {:refused, :no_account} = handle(env, request(stranger, {:ping, %{}}))
    end

    test "a counter that is neither the centre's nor the one before is refused", ctx do
      %{env: env, assoc: assoc} = ctx
      first = request(assoc, {:ping, %{}})
      {:reply, r1} = handle(env, first)
      {0, _, a1} = response(assoc, r1, 0)
      {0, _, a2} = exchange(env, a1, {:ping, %{}})

      # An old request, two steps back.
      assert {:refused, :counter} = handle(env, first)
      # A counter ahead of the centre's.
      assert {:refused, :counter} = handle(env, request(a2, {:ping, %{}}, n: a2.n + 1))
      # The counter before, with other bytes than the stored request.
      assert {:refused, :counter} =
               handle(env, request(a1, {:rotate_revocation, %{revoke_commit: <<1::256>>}}))

      assert account(a2).ck == a2.ck
    end

    test "a request for another centre is refused", ctx do
      %{env: env, assoc: assoc} = ctx
      bytes = request(assoc, {:ping, %{}})
      {:ok, req} = Wire.decode(:exchange_request, bytes)
      {:ok, other} = Wire.encode(:exchange_request, %{req | centre_id: 2})
      assert {:refused, :another_centre} = handle(env, other)
    end

    test "a body that opens and does not decode is answered with status 4, and the exchange completes",
         ctx do
      %{env: env, assoc: assoc} = ctx
      # req_type 10 is not in the table of 12.6.
      body = <<10, 0::32>> <> :binary.copy(<<0>>, 251)
      {:reply, bytes} = handle(env, request(assoc, nil, body: body))
      assert {4, nil, next} = response(assoc, bytes, 0)
      assert account(next).ck == next.ck
      assert account(next).n == 1

      # Padding that is not zero is malformed too.
      body = <<0, 0::32, 1>> <> :binary.copy(<<0>>, 250)
      {:reply, bytes} = handle(env, request(next, nil, body: body))
      assert {4, nil, _} = response(next, bytes, 0)
    end

    test "a request type this centre does not serve is status 6, and the exchange completes",
         ctx do
      %{env: env, assoc: assoc} = ctx

      # No account here is an introducer, so the centre takes no issue record. The request
      # is a whole one: the centre reads it and answers that it does not serve the type.
      issue =
        {:issue,
         %{
           IssueRecord: %{
             sig_alg: 3,
             introducer_id: <<1::128>>,
             channel: 2,
             subtype: 1,
             expires_at: env.now + 600,
             centres: [1],
             entries: [%{enrol_id: <<2::128>>, C: [<<3::256>>]}]
           },
           issue_sig: :binary.copy(<<0>>, ok!(Wire.sig_len(3))),
           seeds: [<<4::256>>]
         }}

      {:reply, bytes} = handle(env, request(assoc, issue))
      assert {6, nil, next} = response(assoc, bytes, 2)
      assert account(next).ck == next.ck
      assert account(next).n == 1
    end

    test "a retirement closes the account and keeps its final response", ctx do
      %{env: env, assoc: assoc} = ctx
      bytes = request(assoc, {:retire, %{}})
      {:reply, final} = handle(env, bytes)
      {0, {:empty, %{}}, next} = response(assoc, final, 7)

      assert %Account{status: "retired", ck: nil, closed_at: closed_at} = account(assoc)
      assert closed_at == env.now
      assert {:reply, ^final} = handle(later(env, 3600), bytes)
      assert {:refused, :closed} = handle(env, request(next, {:ping, %{}}))

      # The final response is kept for 24 hours and no longer (6.8).
      assert {:reply, ^final} = handle(later(env, 86_400), bytes)
      assert {:refused, :closed} = handle(later(env, 86_401), bytes)
    end
  end

  # ------------------------------------------------------------------ 6.6

  describe "adding a component (6.6)" do
    setup %{env: env, rand: rand} do
      {:ok, assoc: enrol(env, rand, channel: 3, kex: 1, store: "network")}
    end

    test "the new chain key is the combination, and both claims are the account's new claim",
         ctx do
      %{env: env, rand: rand, assoc: assoc} = ctx
      assert assoc.claim.level == 1
      {enrol_id, seed} = issue(env, rand)
      {request, add} = add_request(rand, assoc, enrol_id, seed)
      {:reply, bytes} = handle(env, request(assoc, request))
      next = add_finish(assoc, add, bytes)

      assert account(next).ck == next.ck
      assert next.ck != ok!(Core.ratchet(assoc.ck))
      assert next.claim == %{level: 2, lineages: 0, kex_alts: 2}
      assert length(account(next).components) == 2
      assert %Enrolment{state: "used", seed: nil, account_id: id} = Repo.get!(Enrolment, enrol_id)
      assert id == assoc.account_id
      {0, _, _} = exchange(env, next, {:ping, %{}})
    end

    test "a wrong tag is an authenticated refusal: the exchange completes without mixing", ctx do
      %{env: env, rand: rand, assoc: assoc} = ctx
      {enrol_id, seed} = issue(env, rand)

      assoc =
        Enum.reduce(1..3, assoc, fn attempt, assoc ->
          {request, _} = add_request(rand, assoc, enrol_id, seed, tag_seed: rand.(32))
          assert {4, nil, next} = exchange(env, assoc, request)
          assert account(next).ck == next.ck
          assert next.claim.level == 1

          # The failure counts against the component as in an activation. The third voids it.
          state = if attempt == 3, do: "void", else: "pending"
          assert %Enrolment{state: ^state, fails: ^attempt} = Repo.get!(Enrolment, enrol_id)
          next
        end)

      {request, _} = add_request(rand, assoc, enrol_id, seed)
      assert {4, nil, _} = exchange(env, assoc, request)
    end

    test "an unknown, a used, an expired and a mismatched component are each status 4", ctx do
      %{env: env, rand: rand, assoc: assoc} = ctx
      {request, _} = add_request(rand, assoc, rand.(16), rand.(32))
      assert {4, nil, assoc} = exchange(env, assoc, request)

      {enrol_id, seed} = issue(env, rand)
      {request, _} = add_request(rand, assoc, enrol_id, seed, observed: {2, 2, 255})
      assert {4, nil, assoc} = exchange(env, assoc, request)
      assert %Enrolment{state: "pending", fails: 0} = Repo.get!(Enrolment, enrol_id)

      {request, _} = add_request(rand, assoc, enrol_id, seed)
      assert {4, nil, assoc} = exchange(later(env, 601), assoc, request)
      assert %Enrolment{state: "expired", seed: nil} = Repo.get!(Enrolment, enrol_id)

      {used, used_seed} = issue(env, rand)
      {request, add} = add_request(rand, assoc, used, used_seed)
      {:reply, bytes} = handle(env, request(assoc, request))
      assoc = add_finish(assoc, add, bytes)
      {request, _} = add_request(rand, assoc, used, used_seed)
      assert {4, nil, assoc} = exchange(env, assoc, request)
      assert account(assoc).ck == assoc.ck
    end

    test "a lost add response is answered again with the same bytes", ctx do
      %{env: env, rand: rand, assoc: assoc} = ctx
      {enrol_id, seed} = issue(env, rand)
      {request, add} = add_request(rand, assoc, enrol_id, seed)
      bytes = request(assoc, request)
      {:reply, first} = handle(env, bytes)
      assert {:reply, ^first} = handle(env, bytes)
      next = add_finish(assoc, add, first)
      assert account(next).ck == next.ck
    end
  end

  # ------------------------------------------------------------------ 6.2

  describe "how long an unused component waits (6.2)" do
    defp component(env, attrs) do
      Device.pending_component(
        env,
        Map.merge(%{enrol_id: <<1::128>>, seed: <<2::256>>}, Map.new(attrs))
      )
    end

    test "a network, a just-in-time, a transfer, a direct and a kiosk component wait 600 seconds",
         %{env: env} do
      for {channel, subtype} <- [{3, 0}, {2, 1}, {4, 0}, {1, 0}, {2, 4}] do
        assert {:ok, %Enrolment{expires_at: expires}} =
                 component(env, channel: channel, subtype: subtype)

        assert expires == env.now + 600
        assert {:ok, _} = component(env, channel: channel, subtype: subtype, life: 600)
        assert {:error, :life} = component(env, channel: channel, subtype: subtype, life: 601)
      end
    end

    test "an offline batch and a printed sheet wait what they ask, and 30 days at most", %{
      env: env
    } do
      for subtype <- [2, 3] do
        assert {:ok, %Enrolment{expires_at: expires}} =
                 component(env, channel: 2, subtype: subtype, life: 5 * 86_400)

        assert expires == env.now + 5 * 86_400
        assert {:ok, _} = component(env, channel: 2, subtype: subtype, life: 30 * 86_400)

        assert {:error, :life} =
                 component(env, channel: 2, subtype: subtype, life: 30 * 86_400 + 1)
      end
    end
  end

  # ------------------------------------------------------------------ 6.7

  describe "moving to a new device (6.7)" do
    setup %{env: env, rand: rand} do
      {:ok, old: enrol(env, rand)}
    end

    # The old device asks for a transfer. Returns the old association, the enrol_id and t.
    defp transfer(env, rand, old, close_old) do
      enrol_id = rand.(16)
      t = rand.(32)

      {0, {:empty, %{}}, old} =
        exchange(env, old, {:transfer, %{enrol_id: enrol_id, t: t, close_old: close_old}})

      {old, enrol_id, t}
    end

    # The new device activates the transfer component. Returns its association.
    defp arrive(env, rand, enrol_id, t) do
      {bytes, act} = activate_request(rand, enrol_id, t, observed: {4, 0, 255})
      {:reply, response} = handle(env, bytes)
      activate_finish(act, response)
    end

    test "the centre stores t as a pending component with channel 4, for 600 seconds", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, enrol_id, t} = transfer(env, rand, old, 1)

      assert %Enrolment{state: "pending", seed: ^t, channel: 4, subtype: 0, kex_bit: 255} =
               component = Repo.get!(Enrolment, enrol_id)

      assert component.expires_at == env.now + 600
      assert component.source == old.account_id
      assert component.close_old

      {bytes, _} = activate_request(rand, enrol_id, t, observed: {4, 0, 255})
      assert {:refused, :entry_expired} = handle(later(env, 601), bytes)
    end

    test "the new account's claim is the old account's, through its records (9.3)", ctx do
      %{env: env, rand: rand, old: old} = ctx
      assert old.claim == %{level: 2, lineages: 0, kex_alts: 0}
      {_old, enrol_id, t} = transfer(env, rand, old, 0)
      new = arrive(env, rand, enrol_id, t)
      assert new.record.channel == 4
      assert new.claim == %{level: 2, lineages: 0, kex_alts: 0}

      # A network account moves with the key exchange its component rode on.
      network = enrol(env, rand, channel: 3, kex: 1, store: "network")
      {_network, enrol_id, t} = transfer(env, rand, network, 0)
      assert arrive(env, rand, enrol_id, t).claim == %{level: 1, lineages: 0, kex_alts: 2}
    end

    test "a transfer never improves on its source, and a second move rests on the first", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, enrol_id, t} = transfer(env, rand, old, 0)
      second = arrive(env, rand, enrol_id, t)
      {0, _, second} = exchange(env, second, {:ping, %{}})

      # The second device moves again. The third rests on the first one's optical component.
      {_second, enrol_id, t} = transfer(env, rand, second, 0)
      third = arrive(env, rand, enrol_id, t)
      assert third.claim == %{level: 2, lineages: 0, kex_alts: 0}

      # A direct component added to the old account after the move does not reach the new one.
      {direct, seed} = issue(env, rand, channel: 1)
      {request, add} = add_request(rand, old, direct, seed, observed: {1, 0, 255})
      {:reply, bytes} = handle(env, request(old, request))
      assert add_finish(old, add, bytes).claim.level == 3
      {0, _, third} = exchange(env, third, {:ping, %{}})
      assert third.claim.level == 2
    end

    test "the old account closes at the new one's first exchange, if the move asked for it",
         ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, enrol_id, t} = transfer(env, rand, old, 1)
      new = arrive(env, rand, enrol_id, t)

      # Not at the activation: the transfer is finished at the first exchange.
      assert %Account{status: "active"} = account(old)
      {0, _, old} = exchange(env, old, {:ping, %{}})

      {0, _, new} = exchange(env, new, {:ping, %{}})
      assert %Account{status: "active"} = account(new)

      assert %Account{status: "moved", ck: nil, last_response: nil, last_request_hash: nil} =
               closed = account(old)

      assert closed.closed_at == env.now
      assert {:refused, :closed} = handle(env, request(old, {:ping, %{}}))
    end

    test "the old account stays if the move did not ask for it to close", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, enrol_id, t} = transfer(env, rand, old, 0)
      new = arrive(env, rand, enrol_id, t)
      {0, _, _new} = exchange(env, new, {:ping, %{}})
      assert %Account{status: "active"} = account(old)
      assert {0, _, _} = exchange(env, old, {:ping, %{}})
    end

    test "a transfer nobody has finished dies with the account it came from", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, unused, _t} = transfer(env, rand, old, 0)
      {old, enrol_id, t} = transfer(env, rand, old, 0)
      new = arrive(env, rand, enrol_id, t)

      # Another account's pending component is no part of this, nor is another pending account.
      {bystander, _} = issue(env, rand)
      stranger = enrol(env, rand)

      revoke =
        ok!(Wire.encode(:revoke_request, %{centre_id: 1, account_id: old.account_id, r: old.r}))

      assert :empty = handle(env, revoke)

      # The unused transfer component is deleted, and the account that made no exchange.
      assert Repo.get(Enrolment, unused) == nil
      assert Repo.get(Account, new.account_id) == nil
      assert {:refused, :no_account} = handle(env, request(new, {:ping, %{}}))
      assert %Enrolment{state: "pending"} = Repo.get!(Enrolment, bystander)
      assert %Account{status: "pending"} = account(stranger)
    end

    test "past its first exchange the new account stands on its own", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, enrol_id, t} = transfer(env, rand, old, 0)
      new = arrive(env, rand, enrol_id, t)
      {0, _, new} = exchange(env, new, {:ping, %{}})

      revoke =
        ok!(Wire.encode(:revoke_request, %{centre_id: 1, account_id: old.account_id, r: old.r}))

      assert :empty = handle(env, revoke)
      assert %Account{status: "revoked"} = account(old)
      assert %Account{status: "active"} = account(new)
      assert {0, _, _} = exchange(env, new, {:ping, %{}})
    end

    test "a retirement ends an unfinished transfer too", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {old, unused, _t} = transfer(env, rand, old, 0)
      {0, _, _} = exchange(env, old, {:retire, %{}})
      assert Repo.get(Enrolment, unused) == nil
    end

    test "a transfer that names a component the centre already holds is status 4", ctx do
      %{env: env, rand: rand, old: old} = ctx
      {held, seed} = issue(env, rand)

      assert {4, nil, old} =
               exchange(env, old, {:transfer, %{enrol_id: held, t: rand.(32), close_old: 0}})

      assert %Enrolment{seed: ^seed, channel: 2} = Repo.get!(Enrolment, held)
      assert account(old).ck == old.ck
    end
  end

  # ------------------------------------------------------------------ 6.5

  describe "revocation (6.5)" do
    setup %{env: env, rand: rand} do
      {:ok, assoc: enrol(env, rand)}
    end

    defp revoke_request(assoc, r, centre_id \\ 1) do
      ok!(
        Wire.encode(:revoke_request, %{centre_id: centre_id, account_id: assoc.account_id, r: r})
      )
    end

    test "the revocation secret closes the account, and the reply is empty", ctx do
      %{env: env, assoc: assoc} = ctx
      assert :empty = handle(env, revoke_request(assoc, assoc.r))
      assert %Account{status: "revoked", ck: nil, last_response: nil} = account(assoc)
      assert {:refused, :closed} = handle(env, request(assoc, {:ping, %{}}))
      assert :empty = handle(env, revoke_request(assoc, assoc.r))
    end

    test "a revoked account answers nothing, not even a repeat of its last request", ctx do
      %{env: env, assoc: assoc} = ctx
      ping = request(assoc, {:ping, %{}})
      {:reply, _} = handle(env, ping)
      assert :empty = handle(env, revoke_request(assoc, assoc.r))

      assert %Account{status: "revoked", ck: nil, last_response: nil, last_request_hash: nil} =
               account(assoc)

      # As for an account the centre never held (6.5).
      assert {:refused, :closed} = handle(env, ping)
    end

    test "the reply is empty whatever was sent, and only the secret closes", ctx do
      %{env: env, assoc: assoc} = ctx
      assert :empty = handle(env, revoke_request(assoc, <<0::256>>))
      assert :empty = handle(env, revoke_request(%{assoc | account_id: <<5::128>>}, assoc.r))
      assert :empty = handle(env, revoke_request(assoc, assoc.r, 2))
      assert :empty = handle(env, revoke_request(assoc, assoc.r) <> <<0>>)
      assert %Account{status: "pending"} = account(assoc)
      assert account(assoc).ck == assoc.ck
    end

    test "a request the store could not look at is not answered as one it did", ctx do
      %{env: env, assoc: assoc} = ctx
      # The table is away for this one request: no account can be read or closed.
      Repo.query!("ALTER TABLE accounts RENAME TO accounts_away")
      assert :unavailable = handle(env, revoke_request(assoc, assoc.r))
      assert :unavailable = handle(env, revoke_request(assoc, <<0::256>>))
      # A request that does not decode never reaches the store, and is answered as ever.
      assert :empty = handle(env, revoke_request(assoc, assoc.r) <> <<0>>)
      Repo.query!("ALTER TABLE accounts_away RENAME TO accounts")

      # The account is still open, and the same request closes it.
      assert %Account{status: "pending"} = account(assoc)
      assert :empty = handle(env, revoke_request(assoc, assoc.r))
      assert %Account{status: "revoked"} = account(assoc)
    end

    test "a rotated commitment replaces the old one", ctx do
      %{env: env, rand: rand, assoc: assoc} = ctx
      r2 = rand.(32)

      {0, {:empty, %{}}, assoc} =
        exchange(env, assoc, {:rotate_revocation, %{revoke_commit: ok!(Core.revoke_commit(r2))}})

      assert :empty = handle(env, revoke_request(assoc, assoc.r))
      assert %Account{status: "active"} = account(assoc)
      assert :empty = handle(env, revoke_request(assoc, r2))
      assert %Account{status: "revoked"} = account(assoc)
    end

    test "a retired account's final response survives a late revocation attempt with a wrong secret",
         ctx do
      %{env: env, assoc: assoc} = ctx
      bytes = request(assoc, {:retire, %{}})
      {:reply, final} = handle(env, bytes)
      assert :empty = handle(env, revoke_request(assoc, assoc.r))
      assert %Account{status: "retired"} = account(assoc)
      assert {:reply, ^final} = handle(env, bytes)
    end
  end

  # ------------------------------------------------------------------ 6.2

  describe "network components (6.2)" do
    defp component_request_bytes(centre_id \\ 1),
      do: ok!(Wire.encode(:component_request, %{centre_id: centre_id}))

    test "a request over TLS gets a component recorded with the connection's key exchange",
         %{env: env, rand: rand} do
      assert {:reply, reply} = handle(env, component_request_bytes(), {:ok, 1})
      %{enrol_id: enrol_id, s: seed} = ok!(Wire.decode(:component_reply, reply))

      assert %Enrolment{store: "network", channel: 3, subtype: 0, kex_bit: 1, expires_at: expires} =
               Repo.get!(Enrolment, enrol_id)

      assert expires == env.now + 600

      # The device reports the exchange it observed, and the centre rejects another.
      {bytes, _} = activate_request(rand, enrol_id, seed, observed: {3, 0, 0})
      assert {:refused, :observed} = handle(env, bytes)
      {bytes, act} = activate_request(rand, enrol_id, seed, observed: {3, 0, 1})
      {:reply, response} = handle(env, bytes)
      assert activate_finish(act, response).claim == %{level: 1, lineages: 0, kex_alts: 2}
    end

    test "a request on a plain connection is refused", %{env: env} do
      assert {:refused, :plain} = handle(env, component_request_bytes(), :plain)
      assert Repo.aggregate(Enrolment, :count) == 0
    end

    test "none is issued on a connection whose key exchange the centre cannot learn", %{
      env: env
    } do
      assert {:refused, :unknown_kex} = handle(env, component_request_bytes(), :unknown)
      assert Repo.aggregate(Enrolment, :count) == 0
    end

    test "none is issued while network components are suspended (11.3)", %{env: env} do
      assert {:refused, :suspended} =
               handle(%{env | break: true}, component_request_bytes(), {:ok, 1})

      assert Repo.aggregate(Enrolment, :count) == 0
      assert {:reply, _} = handle(env, component_request_bytes(), {:ok, 1})
    end

    test "a request for another centre is refused", %{env: env} do
      assert {:refused, :another_centre} = handle(env, component_request_bytes(2), {:ok, 1})
    end

    test "the store has a fixed size, and expiry makes room", %{env: env} do
      env = %{env | network_store_size: 2}

      # Components issued in person are in another store. They take no room in this one, and
      # nothing here pushes them out.
      in_person_rand = peer_rand("in person")
      {in_person, _} = issue(env, in_person_rand, subtype: 2, life: 30 * 86_400)
      issue(env, in_person_rand, subtype: 2, life: 30 * 86_400)

      assert {:reply, _} = handle(env, component_request_bytes(), {:ok, 1})
      assert {:reply, _} = handle(env, component_request_bytes(), {:ok, 1})
      assert {:refused, :store_full} = handle(env, component_request_bytes(), {:ok, 1})

      assert {:reply, _} = handle(later(env, 601), component_request_bytes(), {:ok, 1})

      assert Repo.aggregate(
               from(e in Enrolment, where: e.state == "expired" and is_nil(e.seed)),
               :count
             ) == 2

      assert %Enrolment{state: "pending"} = Repo.get!(Enrolment, in_person)
    end

    test "the centre answers so many in a minute and refuses the rest", %{env: env} do
      env = %{env | network_per_minute: 2}
      assert {:reply, _} = handle(env, component_request_bytes(), {:ok, 1})
      assert {:reply, _} = handle(later(env, 30), component_request_bytes(), {:ok, 1})
      assert {:refused, :rate} = handle(later(env, 59), component_request_bytes(), {:ok, 1})
      assert {:reply, _} = handle(later(env, 61), component_request_bytes(), {:ok, 1})
    end

    test "an unused network component expires after 600 seconds", %{env: env, rand: rand} do
      {:reply, reply} = handle(env, component_request_bytes(), {:ok, 0})
      %{enrol_id: enrol_id, s: seed} = ok!(Wire.decode(:component_reply, reply))
      {bytes, _} = activate_request(rand, enrol_id, seed, observed: {3, 0, 0})
      assert {:refused, :entry_expired} = handle(later(env, 601), bytes)
    end
  end

  # ------------------------------------------------------------------ 12.2

  describe "what the centre does not serve (12.2)" do
    test "a message of another type, a broken header and nothing at all", %{env: env} do
      assert {:refused, :not_served} = handle(env, refused())

      assert {:refused, :not_served} =
               handle(
                 env,
                 ok!(Wire.encode(:session_open, %{sid: <<0::128>>, device_nonce: <<0::256>>}))
               )

      assert {:refused, :malformed} = handle(env, "")
      # The header of Draft 0.7.
      assert {:refused, :malformed} = handle(env, <<"MC", 7, 0, 1, 0x03>>)
      assert {:refused, :malformed} = handle(env, <<"MC", 8, 0, 1, 0x99>>)
      assert {:refused, :malformed} = handle(env, <<"MC", 8, 0, 1, 0x03, 0, 1>>)
      # The advert of the provisional registry, type 0x4F, is not assigned (12.2).
      assert {:refused, :malformed} = handle(env, <<"MC", 8, 0, 1, 0x4F>>)
    end

    test "a message longer than an exchange at its limit is not read", %{env: env} do
      assert {:refused, :too_large} = handle(env, :binary.copy(<<0>>, Service.max_body() + 1))
    end
  end
end
