defmodule Centre.SiteTest do
  @moduledoc """
  A site's association with the centre (6.10): a component over TLS, activation, the hourly
  chain, a later component and its change of generation, operator relay, and tickets (7.3).
  """
  use Centre.DataCase, async: false

  import Centre.Test.Peer

  alias Centre.Protocol.Site, as: Protocol
  alias Centre.Service
  alias Centre.Store.Site
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @epoch 3600

  setup do
    env = env()
    rand = peer_rand()
    {:ok, env: env, rand: rand, site: site(env, rand)}
  end

  defp handle(env, bytes, carrier \\ :plain), do: Service.handle(bytes, carrier, env)
  defp row(site), do: Repo.get!(Site, site.site_id)

  defp flip_last(bytes) do
    size = byte_size(bytes) - 1
    <<head::binary-size(^size), last>> = bytes
    head <> <<Bitwise.bxor(last, 1)>>
  end

  defp fetch(env, rand, site, kex \\ 1) do
    {:reply, reply} = handle(env, component_request(env, rand, site), {:ok, kex})
    ok!(Wire.decode(:site_component_reply, reply))
  end

  # An operator's device asks for a component in its centre channel (req_type 4).
  defp relay(env, operator, site) do
    case exchange(env, operator, {:relay_site_component, %{site_id: site.site_id}}) do
      {0, {:relay_site_component, component}, operator} -> {component, operator}
      {status, nil, operator} -> {status, operator}
    end
  end

  defp activate(env, rand, site, component, observed) do
    {bytes, act} =
      site_activate_request(env, rand, site, component.component_id, component.sk,
        observed: observed
      )

    {:reply, response} = handle(env, bytes)
    site_activate_finish(site, act, response)
  end

  defp chains_agree?(env, site) do
    epoch = div(env.now, @epoch)
    centre = Protocol.step(row(site), epoch)
    mine = site_step(site, epoch)
    {centre.g, centre.epoch, centre.sc} == {mine.g, mine.epoch, mine.sc}
  end

  # ------------------------------------------------------------------ getting a component

  describe "a component over TLS (6.10)" do
    test "a signed, dated request gets a component_id and a secret", %{
      env: env,
      rand: rand,
      site: site
    } do
      %{component_id: id, sk: sk} = fetch(env, rand, site)
      assert byte_size(id) == 16 and byte_size(sk) == 32

      assert %{
               component_id: ^id,
               sk: ^sk,
               path: 1,
               kex: 1,
               operator: nil,
               operator_level: 0,
               fails: 0
             } =
               row(site).pending

      assert row(site).pending.created == env.now
    end

    test "a plain connection is refused", %{env: env, rand: rand, site: site} do
      assert {:refused, :plain} = handle(env, component_request(env, rand, site), :plain)
      assert row(site).pending == nil
    end

    test "none is issued on a connection whose key exchange the centre cannot learn", ctx do
      %{env: env, rand: rand, site: site} = ctx

      assert {:refused, :unknown_kex} =
               handle(env, component_request(env, rand, site), :unknown)

      assert row(site).pending == nil
    end

    test "none is issued over TLS while network components are suspended (11.3)", ctx do
      %{env: env, rand: rand, site: site} = ctx
      request = component_request(env, rand, site)
      assert {:refused, :suspended} = handle(%{env | break: true}, request, {:ok, 1})
      assert row(site).pending == nil
      assert {:reply, _} = handle(env, request, {:ok, 1})
    end

    test "a suspended site gets no component", %{env: env, rand: rand, site: site} do
      :ok = Centre.Registry.set_status(site.site_id, 2)

      assert {:refused, :inactive_site} =
               handle(env, component_request(env, rand, site), {:ok, 1})

      :ok = Centre.Registry.set_status(site.site_id, 1)
      assert {:reply, _} = handle(env, component_request(env, rand, site), {:ok, 1})
    end

    test "a component issued before a suspension is activated during it", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)
      :ok = Centre.Registry.set_status(site.site_id, 2)

      # 10.7: "A component issued before the suspension is activated as before".
      site = activate(env, rand, site, component, {1, 3, 1})
      assert {row(site).g, row(site).status} == {1, 2}
      assert chains_agree?(env, site)
    end

    test "an unregistered site is refused", %{env: env, rand: rand, site: site} do
      stranger = %{site | site_id: ok!(Core.site_id("other.example"))}

      assert {:refused, :unknown_site} =
               handle(env, component_request(env, rand, stranger), {:ok, 1})
    end

    test "a certificate the centre does not hold, or one out of date, is refused", ctx do
      %{env: env, rand: rand, site: site} = ctx
      request = component_request(env, rand, site, cert_id: <<3::128>>)
      assert {:refused, :certificate} = handle(env, request, {:ok, 1})

      # In date from 300 seconds before not_before until not_after.
      early = at(env, env.now - 60 - 301)

      assert {:refused, :certificate} =
               handle(early, component_request(early, rand, site), {:ok, 1})

      late = later(env, 86_401)

      assert {:refused, :certificate} =
               handle(late, component_request(late, rand, site), {:ok, 1})

      assert row(site).pending == nil
      first = at(env, env.now - 60 - 300)
      assert {:reply, _} = handle(first, component_request(first, rand, site), {:ok, 1})
      edge = later(env, 86_400)
      assert {:reply, _} = handle(edge, component_request(edge, rand, site), {:ok, 1})
    end

    test "a request signed under another sig_alg than the certificate's is refused", ctx do
      %{env: env, rand: rand, site: site} = ctx
      other = ok!(Core.sig_keygen(2, rand.(48)))
      forged = %{site | sig_alg: 2, online: other}

      assert {:refused, :certificate} =
               handle(env, component_request(env, rand, forged), {:ok, 1})
    end

    test "a signature by another key is refused", %{env: env, rand: rand, site: site} do
      other = ok!(Core.sig_keygen(3, rand.(48)))
      request = component_request(env, rand, site, signing_key: other.signing_key)
      assert {:refused, :signature} = handle(env, request, {:ok, 1})
      assert row(site).pending == nil
    end

    test "a request for another centre is refused", %{env: env, rand: rand, site: site} do
      request = component_request(env, rand, site, centre_id: 2)
      assert {:refused, :another_centre} = handle(env, request, {:ok, 1})
    end

    test "a time more than 300 seconds from the centre's clock is refused", ctx do
      %{env: env, rand: rand, site: site} = ctx

      for sent_at <- [env.now - 301, env.now + 301] do
        request = component_request(env, rand, site, sent_at: sent_at)
        assert {:refused, :stale} = handle(env, request, {:ok, 1})
      end

      request = component_request(env, rand, site, sent_at: env.now - 300)
      assert {:reply, _} = handle(env, request, {:ok, 1})
    end

    test "the same request gets the same reply while the component is unused", ctx do
      %{env: env, rand: rand, site: site} = ctx
      request = component_request(env, rand, site)
      {:reply, reply} = handle(env, request, {:ok, 1})
      assert {:reply, ^reply} = handle(later(env, 900), request, {:ok, 1})

      # Over a connection with another key exchange it is refused: the secret would cross two.
      assert {:refused, :kex_changed} = handle(env, request, {:ok, 0})
      assert {:refused, :plain} = handle(env, request, :plain)
    end

    test "one at a time: another request is refused while a component is unused", ctx do
      %{env: env, rand: rand, site: site} = ctx
      %{component_id: id} = fetch(env, rand, site)
      assert {:refused, :busy} = handle(env, component_request(env, rand, site), {:ok, 1})
      assert row(site).pending.component_id == id
    end

    test "a nonce is remembered until 600 seconds after the time its request names", ctx do
      %{env: env, rand: rand, site: site} = ctx
      nonce = rand.(32)
      {:reply, reply} = handle(env, component_request(env, rand, site, nonce: nonce), {:ok, 1})
      component = ok!(Wire.decode(:site_component_reply, reply))
      site = activate(env, rand, site, component, {1, 3, 1})

      # The component is used, so this is no repeat. Two epochs on, another may be asked for.
      # The nonce is refused for as long as a request that names it could be in date.
      for seconds <- [200, 599] do
        again = component_request(later(env, seconds), rand, site, nonce: nonce)
        assert {:refused, :nonce_seen} = handle(later(env, seconds), again, {:ok, 1})
      end

      assert Map.has_key?(row(site).seen, nonce)

      env = later(env, 601)
      assert {:reply, _} = handle(env, component_request(env, rand, site, nonce: nonce), {:ok, 1})
    end

    test "an unused component expires after 3,600 seconds, and its stored reply goes with it",
         ctx do
      %{env: env, rand: rand, site: site} = ctx
      request = component_request(env, rand, site)
      {:reply, reply} = handle(env, request, {:ok, 1})
      component = ok!(Wire.decode(:site_component_reply, reply))

      # Still good in its last second.
      assert {:reply, ^reply} = handle(later(env, 3600), request, {:ok, 1})

      # Past it, the activation finds nothing, and the reply that held the secret is gone.
      late = later(env, 3601)
      {bytes, _} = site_activate_request(late, rand, site, component.component_id, component.sk)
      assert {:refused, :no_such_component} = handle(late, bytes)
      assert %Site{pending: nil, last_tls: nil} = row(site)

      # Another may now be asked for.
      assert {:reply, other} = handle(late, component_request(late, rand, site), {:ok, 1})
      assert other != reply
    end
  end

  # ------------------------------------------------------------------ activation

  describe "activating a first component (6.10)" do
    test "the chain key is set at once, at generation 1", %{env: env, rand: rand, site: site} do
      site = associate(env, rand, site)
      stored = row(site)
      assert {stored.g, stored.epoch, stored.sc} == {1, div(env.now, @epoch), site.sc}
      assert stored.claim == %{level: 1, lineages: 0, kex_alts: 2}
      assert [%{path: 1, hop: 3, kex: 1, operator: nil, operator_level: 0} = comp] = stored.comps
      # What the next snapshot says of this site, and what a ticket states (10.2, 7.3).
      assert stored.accepted ==
               %{g: 1, e_eff: div(env.now, @epoch), component_id: comp.component_id}

      assert stored.e_eff == div(env.now, @epoch)
      # The secret and the reply that held it are deleted.
      assert %Site{pending: nil, last_tls: nil, change: nil} = stored
    end

    test "an identical request gets the identical response, however late", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)
      {bytes, act} = site_activate_request(env, rand, site, component.component_id, component.sk)
      {:reply, response} = handle(env, bytes)
      assert {:reply, ^response} = handle(later(env, 30 * 86_400), bytes)
      site = site_activate_finish(site, act, response)
      assert chains_agree?(env, site)
    end

    test "an unknown site and an unknown component are refused", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)
      stranger = %{site | site_id: ok!(Core.site_id("other.example"))}

      {bytes, _} =
        site_activate_request(env, rand, stranger, component.component_id, component.sk)

      assert {:refused, :unknown_site} = handle(env, bytes)

      {bytes, _} = site_activate_request(env, rand, site, <<7::128>>, component.sk)
      assert {:refused, :no_such_component} = handle(env, bytes)
      assert row(site).pending.fails == 0
    end

    test "a request for another centre is refused", %{env: env, rand: rand, site: site} do
      component = fetch(env, rand, site)
      {bytes, _} = site_activate_request(env, rand, site, component.component_id, component.sk)
      {:ok, req} = Wire.decode(:site_activate_request, bytes)
      {:ok, other} = Wire.encode(:site_activate_request, %{req | centre_id: 2})
      assert {:refused, :another_centre} = handle(env, other)
      assert row(site).pending.fails == 0
    end

    test "three wrong tags void the component", %{env: env, rand: rand, site: site} do
      component = fetch(env, rand, site)
      {bytes, _} = site_activate_request(env, rand, site, component.component_id, component.sk)
      bad = flip_last(bytes)
      assert {:refused, :bad_tag} = handle(env, bad)
      assert {:refused, :bad_tag} = handle(env, bad)
      assert row(site).pending.fails == 2
      assert {:refused, :bad_tag} = handle(env, bad)
      assert %Site{pending: nil, last_tls: nil} = row(site)
      assert {:refused, :no_such_component} = handle(env, bytes)
    end

    test "the observed path, and on the TLS path the key exchange, must equal the record", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site, 1)

      # The record is {1, 3, 1}. The first differs in the path alone, the next two in the
      # key exchange alone.
      for observed <- [{2, 3, 1}, {1, 3, 0}, {1, 3, 15}, {2, 1, 255}] do
        {bytes, _} =
          site_activate_request(env, rand, site, component.component_id, component.sk,
            observed: observed
          )

        assert {:refused, :observed} = handle(env, bytes)
      end

      assert row(site).pending.fails == 0
    end

    test "site_auth must be zero for a first component", %{env: env, rand: rand, site: site} do
      component = fetch(env, rand, site)

      {bytes, _} =
        site_activate_request(env, rand, site, component.component_id, component.sk,
          observed: {1, 3, 1},
          site_auth: <<1::256>>
        )

      assert {:refused, :site_auth} = handle(env, bytes)
      assert row(site).pending.fails == 0
    end

    test "a first component names the centre's epoch or the next, and a refusal does not count",
         ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)
      e0 = div(env.now, @epoch)

      for epoch <- [e0 - 1, e0 + 2, 5] do
        {bytes, _} =
          site_activate_request(env, rand, site, component.component_id, component.sk,
            epoch: epoch
          )

        assert {:refused, :epoch} = handle(env, bytes)
      end

      assert row(site).pending.fails == 0
      assert row(site).sc == nil

      # A site whose clock is ahead names the next epoch. E_eff is the centre's own.
      {bytes, act} =
        site_activate_request(env, rand, site, component.component_id, component.sk,
          epoch: e0 + 1
        )

      {:reply, response} = handle(env, bytes)
      assert site_activate_finish(site, act, response).epoch == e0
    end
  end

  describe "a later component and its change of generation (6.10)" do
    setup %{env: env, rand: rand, site: site} do
      {:ok, site: associate(env, rand, site)}
    end

    test "it is scheduled two epochs on, and until then the old generation carries on", ctx do
      %{env: env, rand: rand, site: site} = ctx
      e0 = div(env.now, @epoch)
      site = activate(env, rand, site, fetch(env, rand, site), {1, 3, 1})
      assert site.change.e_eff == e0 + 2

      stored = row(site)
      assert {stored.g, stored.epoch} == {1, e0}
      assert %{g: 2, e_eff: e_eff, sk: <<_::256>>, mix: <<_::256>>} = stored.change
      assert e_eff == e0 + 2
      assert stored.pending == nil
      assert %{g: 2, e_eff: ^e_eff, component_id: <<_::128>>} = stored.accepted
      # The generation in use took effect in e0, and says so until the change does.
      assert stored.e_eff == e0

      # Ten seconds before the change: generation 1, epoch e0 + 1.
      before = at(env, (e0 + 2) * @epoch - 10)
      assert chains_agree?(before, site)
      assert Protocol.step(row(site), div(before.now, @epoch)).g == 1

      # Five seconds after: generation 2, and the component secret is gone.
      after_change = at(env, (e0 + 2) * @epoch + 5)
      assert chains_agree?(after_change, site)
      stepped = Protocol.step(row(site), div(after_change.now, @epoch))
      assert {stepped.g, stepped.change, stepped.e_eff} == {2, nil, e0 + 2}
    end

    test "no third component while a change is scheduled", %{env: env, rand: rand, site: site} do
      _ = activate(env, rand, site, fetch(env, rand, site), {1, 3, 1})
      assert {:refused, :busy} = handle(env, component_request(env, rand, site), {:ok, 1})

      # After the change has taken effect, one may be asked for again.
      env = later(env, 2 * @epoch)
      assert {:reply, _} = handle(env, component_request(env, rand, site), {:ok, 1})
    end

    test "the epoch named must be the centre's or the next, and a refusal does not count", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)
      e0 = div(env.now, @epoch)

      for epoch <- [e0 - 1, e0 + 2] do
        wrong = %{site_step(site, max(epoch, e0)) | epoch: epoch}

        {bytes, _} =
          site_activate_request(env, rand, wrong, component.component_id, component.sk,
            epoch: epoch
          )

        assert {:refused, :epoch} = handle(env, bytes)
      end

      assert row(site).pending.fails == 0
    end

    test "a request built just after the hour is accepted by a centre just before it", ctx do
      %{env: env, rand: rand, site: site} = ctx
      e0 = div(env.now, @epoch)
      # The centre's clock is one second short of the hour. The site's has passed it.
      env = at(env, (e0 + 1) * @epoch - 1)
      component = fetch(env, rand, site)
      site_clock = later(env, 2)

      {bytes, act} =
        site_activate_request(site_clock, rand, site, component.component_id, component.sk)

      {:reply, response} = handle(env, bytes)
      site = site_activate_finish(site, act, response)
      assert site.change.e_eff == e0 + 2
      assert chains_agree?(later(env, 3 * @epoch), site)
    end

    test "site_auth must prove the chain key, and three failures void the component", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)

      # Someone who has only sk: the tag is right, and site_auth cannot be.
      for attempt <- 1..3 do
        {bytes, _} =
          site_activate_request(env, rand, site, component.component_id, component.sk,
            auth_sc: rand.(32)
          )

        assert {:refused, :site_auth} = handle(env, bytes)
        if attempt < 3, do: assert(row(site).pending.fails == attempt)
      end

      assert %Site{pending: nil, last_tls: nil, change: nil} = row(site)

      # A zero site_auth is no proof either.
      component = fetch(later(env, 1), rand, site)

      {bytes, _} =
        site_activate_request(env, rand, site, component.component_id, component.sk,
          site_auth: <<0::256>>
        )

      assert {:refused, :site_auth} = handle(env, bytes)
      assert row(site).pending.fails == 1
    end

    test "the response to the latest activation is kept until the next one", ctx do
      %{env: env, rand: rand, site: site} = ctx
      component = fetch(env, rand, site)
      {bytes, act} = site_activate_request(env, rand, site, component.component_id, component.sk)
      {:reply, response} = handle(env, bytes)

      # It arrives after the change took effect, and is still good (6.10, "Retrying").
      late = later(env, 5 * @epoch)
      assert {:reply, ^response} = handle(late, bytes)
      site = site_activate_finish(site, act, response)
      assert chains_agree?(late, site)
    end

    test "three components in a row, each taking effect in its turn", ctx do
      %{env: env, rand: rand, site: site} = ctx

      {env, site} =
        Enum.reduce(2..4, {env, site}, fn g, {env, site} ->
          site = activate(env, rand, site, fetch(env, rand, site), {1, 3, 1})
          env = later(env, 2 * @epoch + 7)
          assert chains_agree?(env, site)
          site = site_step(site, div(env.now, @epoch))
          assert site.g == g
          {env, site}
        end)

      assert Protocol.step(row(site), div(env.now, @epoch)).g == 4
    end
  end

  describe "the checks a row alone can show" do
    test "an activation is refused while a change is scheduled", %{
      env: env,
      rand: rand,
      site: site
    } do
      # The centre issues no component while a change is scheduled, so this row cannot be
      # reached through the service. The check is made because step 4 relies on it (6.10).
      site = associate(env, rand, site)
      site = activate(env, rand, site, fetch(env, rand, site), {1, 3, 1})

      pending = %{
        component_id: <<1::128>>,
        sk: <<2::256>>,
        path: 1,
        operator: nil,
        operator_level: 0,
        fails: 0,
        created: env.now,
        kex: 1
      }

      forced = %{row(site) | pending: pending}
      {bytes, _} = site_activate_request(env, rand, site, pending.component_id, pending.sk)
      {:ok, req} = Wire.decode(:site_activate_request, bytes)
      assert {{:refused, :change_scheduled}, _} = Protocol.activate(env, bytes, req, forced)
    end

    test "a stored reply answers a repeat only while its own component is the unused one", ctx do
      %{env: env, rand: rand, site: site} = ctx
      request = component_request(env, rand, site)
      {:reply, _} = handle(env, request, {:ok, 1})
      stored = row(site)
      other = %{stored | pending: %{stored.pending | component_id: <<9::128>>}}
      {:ok, req} = Wire.decode(:site_component_request, request)
      cert = Repo.get_by!(Centre.Store.SiteCert, site_id: site.site_id)

      assert {{:refused, :nonce_seen}, _} =
               Protocol.component_request(env, request, req, other, cert, 1)
    end
  end

  # ------------------------------------------------------------------ operator relay

  describe "relaying a component to an operator (6.10, 12.6)" do
    setup %{env: env, rand: rand, site: site} do
      # Two operators whose own legs are level 3: each holds a direct component.
      ops = for _ <- 1..2, do: enrol(env, rand, channel: 1)
      for op <- ops, do: operator(site, op)
      {:ok, ops: ops, site: site}
    end

    test "an operator carries a first component to a console: level 2", ctx do
      %{env: env, rand: rand, site: site, ops: [op | _]} = ctx
      {component, _} = relay(env, op, site)
      assert %{path: 2, operator_level: 3, kex: 255} = row(site).pending
      assert row(site).pending.operator == op.account_id
      site = activate(env, rand, site, component, {2, 1, 255})
      assert chains_agree?(env, site)
      assert row(site).claim == %{level: 2, lineages: 0, kex_alts: 0}
    end

    test "an account that is not this site's operator gets status 3", ctx do
      %{env: env, rand: rand, site: site} = ctx
      stranger = enrol(env, rand, channel: 1)
      assert {3, stranger} = relay(env, stranger, site)

      assert {3, nil, _} =
               exchange(env, stranger, {:relay_site_component, %{site_id: <<0::128>>}})

      assert row(site).pending == nil
    end

    test "a component waiting, or a change scheduled, gets status 5", ctx do
      %{env: env, rand: rand, site: site, ops: [op1, op2]} = ctx
      {first, op1} = relay(env, op1, site)
      assert {5, op2} = relay(env, op2, site)
      site = activate(env, rand, site, first, {2, 1, 255})
      {second, op2} = relay(env, op2, site)
      _ = activate(env, rand, site, second, {2, 1, 255})
      assert {5, _} = relay(env, op1, site)
      _ = op2
    end

    test "two operators at level 3, each at a console: level 3 when the change takes effect",
         ctx do
      %{env: env, rand: rand, site: site, ops: [op1, op2]} = ctx
      {first, _} = relay(env, op1, site)
      site = activate(env, rand, site, first, {2, 1, 255})
      {second, _} = relay(env, op2, site)
      site = activate(env, rand, site, second, {2, 1, 255})

      # The claim tickets carry changes when the generation does.
      assert row(site).claim.level == 2
      assert row(site).change.claim.level == 3
      env = later(env, 2 * @epoch)
      assert Protocol.step(row(site), div(env.now, @epoch)).claim.level == 3
      assert chains_agree?(env, site)
    end

    test "the same operator twice does not make level 3, nor does a component relayed over SSH count as a console's",
         ctx do
      %{env: env, rand: rand, site: site, ops: [op1, op2]} = ctx
      {first, op1} = relay(env, op1, site)
      site = activate(env, rand, site, first, {2, 1, 255})
      {second, _} = relay(env, op1, site)
      site = activate(env, rand, site, second, {2, 1, 255})
      env = later(env, 2 * @epoch)
      site = site_step(site, div(env.now, @epoch))
      assert Protocol.step(row(site), div(env.now, @epoch)).claim.level == 2

      # A third, relayed over SSH by the other operator. The site states the hop and the
      # exchange it crossed: the exchange is recorded in kex_alts.
      {third, _} = relay(env, op2, site)
      site = activate(env, rand, site, third, {2, 2, 3})
      env = later(env, 2 * @epoch)
      stepped = Protocol.step(row(site), div(env.now, @epoch))
      assert stepped.claim == %{level: 2, lineages: 0, kex_alts: 8}
      assert chains_agree?(env, site)
    end

    test "a component relayed over SSH alone is level 1", %{
      env: env,
      rand: rand,
      site: site,
      ops: [op | _]
    } do
      {component, _} = relay(env, op, site)
      _ = activate(env, rand, site, component, {2, 2, 4})
      assert row(site).claim == %{level: 1, lineages: 0, kex_alts: 16}
    end

    test "an operator whose own leg is level 2 makes level 2, and two of them do not make level 3",
         ctx do
      %{env: env, rand: rand, site: site} = ctx
      ops = for _ <- 1..2, do: enrol(env, rand, channel: 2)
      for op <- ops, do: operator(site, op)
      [op1, op2] = ops
      {first, _} = relay(env, op1, site)
      site = activate(env, rand, site, first, {2, 1, 255})
      {second, _} = relay(env, op2, site)
      _ = activate(env, rand, site, second, {2, 1, 255})
      assert row(site).change.claim.level == 2
    end
  end

  # ------------------------------------------------------------------ operators' grants

  describe "an operator's grant (10.8, request type 9)" do
    setup %{env: env, rand: rand} do
      {:ok, device: enrol(env, rand, channel: 1)}
    end

    defp present(env, device, grant) do
      {status, _, device} = exchange(env, device, {:present_grant, grant})
      {status, device}
    end

    defp held(site, device),
      do: Centre.Registry.grant(site.site_id, device.account_id)

    test "a grant the site's identity key signed for this account makes it an operator", ctx do
      %{env: env, site: site, device: device} = ctx
      assert {3, device} = relay(env, device, site)

      grant = grant(site, device.account_id, issued_at: env.now, not_after: env.now + 86_400)
      assert {0, device} = present(env, device, grant)
      assert held(site, device) == %{issued_at: env.now, not_after: env.now + 86_400}

      assert {%{component_id: <<_::128>>}, _} = relay(env, device, site)
    end

    test "the centre holds one grant for an account and a site, the last it accepted", ctx do
      %{env: env, site: site, device: device} = ctx
      first = grant(site, device.account_id, issued_at: env.now, not_after: env.now + 100)
      second = grant(site, device.account_id, issued_at: env.now, not_after: env.now + 900)
      {0, device} = present(env, device, first)
      {0, device} = present(env, device, second)
      assert held(site, device).not_after == env.now + 900
      assert Repo.aggregate(Centre.Store.SiteGrant, :count) == 1

      # A grant that is refused leaves the one held as it was.
      forged = grant(site, device.account_id, identity: identity("someone else"))
      assert {3, device} = present(env, device, forged)
      assert held(site, device).not_after == env.now + 900
    end

    test "a grant for a site the centre does not hold, or a suspended one, is status 3", ctx do
      %{env: env, site: site, device: device} = ctx
      stranger = %{site | site_id: ok!(Core.site_id("other.example"))}
      assert {3, device} = present(env, device, grant(stranger, device.account_id))

      :ok = Centre.Registry.set_status(site.site_id, 2)
      assert {3, device} = present(env, device, grant(site, device.account_id))
      assert held(site, device) == nil
    end

    test "a grant that names another centre or another account is status 3", ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      elsewhere = grant(site, device.account_id, centre_id: 2)
      assert {3, device} = present(env, device, elsewhere)

      # Another account's grant, presented by this one.
      other = enrol(env, rand, channel: 1)
      assert {3, device} = present(env, device, grant(site, other.account_id))
      assert held(site, device) == nil
      assert held(site, other) == nil
    end

    test "a grant another key signed is status 3", %{env: env, site: site, device: device} do
      forged = grant(site, device.account_id, identity: identity("someone else"))
      assert {3, device} = present(env, device, forged)

      # A grant changed after it was signed.
      altered = %{grant(site, device.account_id) | not_after: env.now + 5 * 86_400}
      assert {3, device} = present(env, device, altered)
      assert held(site, device) == nil
    end

    test "a grant out of date is status 3", %{env: env, site: site, device: device} do
      early = grant(site, device.account_id, issued_at: env.now + 301, not_after: env.now + 900)
      assert {3, device} = present(env, device, early)
      expired = grant(site, device.account_id, issued_at: env.now - 900, not_after: env.now - 1)
      assert {3, device} = present(env, device, expired)
      assert held(site, device) == nil

      # 300 seconds ahead is the clock's allowance, and the last second counts.
      soon = grant(site, device.account_id, issued_at: env.now + 300, not_after: env.now + 900)
      assert {0, device} = present(env, device, soon)
      last = grant(site, device.account_id, issued_at: env.now - 900, not_after: env.now)
      assert {0, _} = present(env, device, last)
    end

    test "a grant issued before the record's grants_from is void", ctx do
      %{env: env, rand: rand, device: device} = ctx
      site = site(env, rand, "strict.example", grants_from: env.now - 100)
      old = grant(site, device.account_id, issued_at: env.now - 101, not_after: env.now + 900)
      assert {3, device} = present(env, device, old)
      assert held(site, device) == nil
      new = grant(site, device.account_id, issued_at: env.now - 100, not_after: env.now + 900)
      assert {0, _} = present(env, device, new)
    end

    test "the centre checks the grant again whenever the operator asks for a component", ctx do
      %{env: env, site: site, device: device} = ctx
      grant = grant(site, device.account_id, issued_at: env.now, not_after: env.now + 1000)
      {0, device} = present(env, device, grant)

      # Past its date.
      assert {%{component_id: _}, device} = relay(later(env, 1000), device, site)
      Repo.update_all(Site, set: [pending: nil])
      assert {3, device} = relay(later(env, 1001), device, site)

      # The site suspended.
      :ok = Centre.Registry.set_status(site.site_id, 2)
      assert {3, device} = relay(env, device, site)
      :ok = Centre.Registry.set_status(site.site_id, 1)

      # A newer record whose grants_from voids it.
      newer =
        record(site.name, site.identity,
          version: 2,
          grants_from: env.now + 1,
          cert_ids: [site.cert_id]
        )

      :empty = Service.handle(registration(1, site.identity, newer), :plain, env)
      assert {3, _} = relay(env, device, site)
    end

    test "a break stops no relay: an operator's component crosses no public-key exchange", ctx do
      %{env: env, site: site, device: device} = ctx
      operator(site, device)
      assert {%{component_id: _}, _} = relay(%{env | break: true}, device, site)
    end
  end

  # ------------------------------------------------------------------ tickets

  describe "tickets (7.3)" do
    setup %{env: env, rand: rand, site: site} do
      {:ok, site: associate(env, rand, site), device: enrol(env, rand)}
    end

    defp ticket(env, device, site, bind) do
      exchange(env, device, {:ticket, %{site_id: site.site_id, bind: bind}})
    end

    test "a ticket opens under the site's key and says what the response says", ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      bind = rand.(32)
      {0, {:ticket, response}, device} = ticket(env, device, site, bind)
      ticket = response."Ticket"

      # The head, in the clear, names this centre and the site asked for.
      assert {ticket.centre_id, ticket.site_id} == {1, site.site_id}
      assert {ticket.g, ticket."E"} == {1, div(env.now, @epoch)}
      assert byte_size(ok!(Wire.encode(:ticket, ticket))) == 156

      body = open_ticket(site, ticket)
      assert body.bind == bind
      assert body.k_c == response.k_c

      # The response repeats every field of the body that the device needs.
      for field <- [:device_claim, :site_claim, :policy_version, :issued_at, :expires_at] do
        assert Map.fetch!(body, field) == Map.fetch!(response, field)
      end

      assert response.device_claim == device.claim
      assert response.site_claim == %{level: 1, lineages: 0, kex_alts: 2}
      assert response.policy_version == 1
      assert response.issued_at == env.now
      # expires_at is issued_at plus 600 seconds, exactly.
      assert response.expires_at == env.now + 600

      # Beside the ticket: the version of the site's record the centre holds, and the epoch
      # in which the site's key took the generation the ticket names (7.3).
      assert response.record_version == 1
      assert response."E_eff" == div(env.now, @epoch)
      assert byte_size(ok!(Wire.response_to_payload(3, {:ticket, response}))) == 224
    end

    test "the response states the record's version, and the epoch the generation took effect",
         ctx do
      %{env: env, rand: rand, device: device} = ctx
      site = associate(env, rand, site(env, rand, "versioned.example", version: 7))
      e0 = div(env.now, @epoch)
      site = activate(env, rand, site, fetch(env, rand, site), {1, 3, 1})

      # An epoch on, generation 1 is still in use: it took effect in e0.
      {0, {:ticket, old}, device} = ticket(later(env, @epoch), device, site, rand.(32))
      assert {old."Ticket".g, old.record_version, old."E_eff"} == {1, 7, e0}

      # Three epochs on, generation 2 is in use: it took effect in e0 + 2.
      {0, {:ticket, new}, _} = ticket(later(env, 3 * @epoch), device, site, rand.(32))
      assert {new."Ticket".g, new."Ticket"."E", new."E_eff"} == {2, e0 + 3, e0 + 2}
    end

    test "a suspended site gets status 2", %{env: env, rand: rand, site: site, device: device} do
      :ok = Centre.Registry.set_status(site.site_id, 2)
      assert {2, nil, device} = ticket(env, device, site, rand.(32))
      :ok = Centre.Registry.set_status(site.site_id, 1)
      assert {0, _, _} = ticket(env, device, site, rand.(32))
    end

    test "each ticket has its own identifier and its own contribution", ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      bind = rand.(32)
      {0, {:ticket, one}, device} = ticket(env, device, site, bind)
      {0, {:ticket, two}, _} = ticket(env, device, site, bind)
      assert one."Ticket".ticket_id != two."Ticket".ticket_id
      assert one.k_c != two.k_c
    end

    test "an unknown site, and a site with no association yet, get status 2", ctx do
      %{env: env, rand: rand, device: device} = ctx
      assert {2, nil, device} = ticket(env, device, %{site_id: <<0::128>>}, rand.(32))
      bare = site(env, rand, "bare.example")
      assert {2, nil, device} = ticket(env, device, bare, rand.(32))
      assert Repo.get!(Centre.Store.Account, device.account_id).ck == device.ck
    end

    test "a ticket names the epoch and generation of the moment it is issued", ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      e0 = div(env.now, @epoch)
      site = activate(env, rand, site, fetch(env, rand, site), {1, 3, 1})

      before = at(env, (e0 + 2) * @epoch - 10)
      {0, {:ticket, old}, device} = ticket(before, device, site, rand.(32))
      assert {old."Ticket".g, old."Ticket"."E"} == {1, e0 + 1}
      assert open_ticket(site, old."Ticket").k_c == old.k_c

      # The centre deletes SC_E when the epoch ends: the row has moved on.
      assert row(site).epoch == e0 + 1

      after_change = at(env, (e0 + 2) * @epoch + 5)
      {0, {:ticket, new}, _} = ticket(after_change, device, site, rand.(32))
      assert {new."Ticket".g, new."Ticket"."E"} == {2, e0 + 2}
      assert open_ticket(site, new."Ticket").k_c == new.k_c
      assert %Site{g: 2, change: nil} = row(site)
    end

    test "the centre limits tickets to one account in an epoch, and answers the rest with status 1",
         ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      env = %{env | tickets_per_account: 2}
      {0, _, device} = ticket(env, device, site, rand.(32))
      {0, _, device} = ticket(env, device, site, rand.(32))
      assert {1, nil, device} = ticket(env, device, site, rand.(32))

      # Another account is not affected, and the next epoch starts again.
      other = enrol(env, rand)
      assert {0, _, _} = ticket(env, other, site, rand.(32))
      assert {0, _, _} = ticket(later(env, @epoch), device, site, rand.(32))
    end

    test "the centre limits tickets for one site in an epoch", ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      env = %{env | tickets_per_site: 1}
      {0, _, device} = ticket(env, device, site, rand.(32))
      other = enrol(env, rand)
      assert {1, nil, _} = ticket(env, other, site, rand.(32))
      assert {0, _, _} = ticket(later(env, @epoch), device, site, rand.(32))
    end

    test "the centre keeps no row that links the account to the site", ctx do
      %{env: env, rand: rand, site: site, device: device} = ctx
      {0, {:ticket, response}, device} = ticket(env, device, site, rand.(32))
      account = Repo.get!(Centre.Store.Account, device.account_id)

      stored =
        :erlang.term_to_binary(
          {Map.from_struct(account) |> Map.delete(:last_response), Map.from_struct(row(site))}
        )

      for secret <- [site.site_id, response.k_c, response."Ticket".ticket_id] do
        assert :binary.match(stored, secret) == :nomatch or secret == site.site_id
      end

      # The account row does not name the site. The last response is sealed under a key the
      # centre has deleted.
      refute :binary.match(:erlang.term_to_binary(Map.from_struct(account)), site.site_id) !=
               :nomatch

      assert :binary.match(account.last_response, response.k_c) == :nomatch
    end
  end
end
