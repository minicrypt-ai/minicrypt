defmodule Centre.SweeperTest do
  @moduledoc "Deletion on time (5.10): what the draft says to delete goes when its time comes."
  use Centre.DataCase, async: false

  import Centre.Test.Peer

  alias Centre.Service
  alias Centre.Store.{Account, Enrolment, Site}
  alias Centre.Sweeper
  alias Minicrypt.Core.Wire

  setup do
    {:ok, env: env(), rand: peer_rand()}
  end

  test "the seed of an expired component is erased, and its row goes a day later", %{
    env: env,
    rand: rand
  } do
    {enrol_id, _seed} = issue(env, rand, life: 600)
    Sweeper.sweep(later(env, 600))
    assert %Enrolment{state: "pending", seed: <<_::256>>} = Repo.get!(Enrolment, enrol_id)
    Sweeper.sweep(later(env, 601))
    assert %Enrolment{state: "expired", seed: nil} = Repo.get!(Enrolment, enrol_id)
    Sweeper.sweep(later(env, 600 + 86_400))
    assert Repo.get(Enrolment, enrol_id) != nil
    Sweeper.sweep(later(env, 601 + 86_400))
    assert Repo.get(Enrolment, enrol_id) == nil
  end

  test "a pending account is deleted after 24 hours, and an active one is kept (6.4)", %{
    env: env,
    rand: rand
  } do
    pending = enrol(env, rand)
    active = enrol(env, rand)
    {0, _, active} = exchange(env, active, {:ping, %{}})

    Sweeper.sweep(later(env, 86_400))
    assert Repo.get(Account, pending.account_id) != nil
    Sweeper.sweep(later(env, 86_401))
    assert Repo.get(Account, pending.account_id) == nil
    assert Repo.get!(Account, active.account_id).ck == active.ck
  end

  test "a retired account's final response is kept 24 hours (6.8)", %{env: env, rand: rand} do
    assoc = enrol(env, rand)
    bytes = request(assoc, {:retire, %{}})
    {:reply, final} = Service.handle(bytes, :plain, env)

    Sweeper.sweep(later(env, 86_400))
    assert {:reply, ^final} = Service.handle(bytes, :plain, later(env, 86_400))
    Sweeper.sweep(later(env, 86_401))

    assert %Account{status: "retired", last_response: nil, last_request_hash: nil} =
             Repo.get!(Account, assoc.account_id)

    assert {:refused, :closed} = Service.handle(bytes, :plain, later(env, 86_401))
  end

  test "a site's chain key is stepped when its epoch ends, and a change applied (6.10)", %{
    env: env,
    rand: rand
  } do
    site = site(env, rand) |> then(&associate(env, rand, &1))
    e0 = div(env.now, 3600)
    old = Repo.get!(Site, site.site_id)

    {:reply, reply} = Service.handle(component_request(env, rand, site), {:ok, 1}, env)
    component = ok!(Wire.decode(:site_component_reply, reply))
    {bytes, act} = site_activate_request(env, rand, site, component.component_id, component.sk)
    {:reply, response} = Service.handle(bytes, :plain, env)
    site = site_activate_finish(site, act, response)

    Sweeper.sweep(later(env, 3600))
    row = Repo.get!(Site, site.site_id)
    assert row.epoch == e0 + 1 and row.sc != old.sc and row.g == 1
    assert %{sk: <<_::256>>, mix: <<_::256>>} = row.change

    Sweeper.sweep(later(env, 7200))
    row = Repo.get!(Site, site.site_id)
    stepped = site_step(site, e0 + 2)
    assert {row.g, row.epoch, row.sc, row.change} == {2, e0 + 2, stepped.sc, nil}
    assert row.e_eff == e0 + 2
    # m, sk and the transcript went with the change.
    refute :erlang.term_to_binary(Map.from_struct(row)) =~ component.sk
  end

  test "an unused site component, the reply that holds it and old nonces are dropped", %{
    env: env,
    rand: rand
  } do
    site = site(env, rand)
    {:reply, reply} = Service.handle(component_request(env, rand, site), {:ok, 1}, env)
    %{sk: sk} = ok!(Wire.decode(:site_component_reply, reply))

    Sweeper.sweep(later(env, 3600))
    row = Repo.get!(Site, site.site_id)
    assert row.pending != nil and row.last_tls != nil
    assert map_size(row.seen) == 0

    Sweeper.sweep(later(env, 3601))
    row = Repo.get!(Site, site.site_id)
    assert {row.pending, row.last_tls} == {nil, nil}
    refute :erlang.term_to_binary(Map.from_struct(row)) =~ sk
  end

  test "the same tick publishes a snapshot when one is due (10.2)", %{env: env, rand: rand} do
    # A centre with no manifest publishes nothing, and the tick goes on.
    assert :ok = Sweeper.publish(env)
    assert Repo.aggregate(Centre.Store.Snapshot, :count) == 0

    :ok = Centre.Layer5.TestGovernance.install()
    site(env, rand)
    assert :ok = Sweeper.publish(env)
    assert %{seq: 1, time: time} = Centre.Layer5.latest()
    assert time == env.now

    # A minute later none is due. Near the hour one is.
    assert :ok = Sweeper.publish(later(env, 60))
    assert Centre.Layer5.latest().seq == 1
    assert :ok = Sweeper.publish(later(env, 3500))
    assert Centre.Layer5.latest().seq == 2
  end

  test "the sweeper is not running in tests, and starts with the application otherwise" do
    assert Process.whereis(Sweeper) == nil
    assert Application.get_env(:centre, :sweep) == false
  end
end
