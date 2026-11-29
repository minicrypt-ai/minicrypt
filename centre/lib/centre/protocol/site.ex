defmodule Centre.Protocol.Site do
  @moduledoc """
  The centre's side of a site's association (section 6.10): issuing a component, activating
  it, the hourly chain and the change of generation, and the ticket key.

  A site's state is one `Centre.Store.Site` row. Every function takes the row and returns
  the row to store. None reads a clock, a database or randomness but through
  `Centre.Protocol.Env`. `Centre.Service` runs each inside one transaction with the row
  locked, which is what "one authoritative store" (6.10) and "one writer" (5.10) ask for.

  A site has an association only if it is in the centre's registry (10.7). The record, the
  certificates and the grants this module is handed are `Centre.Registry`'s.
  """

  alias Centre.Protocol.{Claims, Env}
  alias Centre.Store.Site
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @tls 1
  @relay 2

  # ------------------------------------------------------------------ the chain

  @doc """
  Steps the chain key to epoch `e_now`, applying a scheduled change of generation on the way.

      Each epoch:       SC_{E+1}    = Derive(SC_E, "MC1 site epoch", 32)
      Later component:  SC at E_eff = Combine(T, [(10, site_id, m), (3, component_id, sk)])

  Stepping replaces `SC_E`, so the old key is gone when the row is stored. When a change takes
  effect, `m`, `sk` and the transcript go with the `change` column, and the claim the new
  component earned replaces the old one.
  """
  @spec step(Site.t(), non_neg_integer) :: Site.t()
  def step(%Site{sc: nil} = site, _e_now), do: site
  def step(%Site{epoch: epoch} = site, e_now) when epoch >= e_now, do: site

  def step(%Site{} = site, e_now) do
    site =
      case site.change do
        %{e_eff: e_eff} = change when e_eff == site.epoch + 1 ->
          sc =
            ok!(
              Core.site_chain_later(
                change.t,
                site.site_id,
                change.mix,
                change.component_id,
                change.sk
              )
            )

          # The generation takes effect now: `e_eff` is what a ticket states beside it (7.3).
          %{
            site
            | sc: sc,
              epoch: e_eff,
              e_eff: e_eff,
              g: change.g,
              claim: change.claim,
              change: nil
          }

        _ ->
          %{site | sc: ok!(Core.site_epoch(site.sc)), epoch: site.epoch + 1}
      end

    step(site, e_now)
  end

  @doc "`TK_E = Derive(SC_E, \"MC1 ticket\" || g, 32)`, for the row's own epoch and generation."
  def ticket_key(%Site{sc: sc, g: g}) when is_binary(sc), do: ok!(Core.ticket_key(sc, g))

  # ------------------------------------------------------------------ getting a component

  @doc """
  Drops a pending component that has expired: 3,600 seconds after it was issued.

  The centre checks this whenever it looks at the component (6.10). The stored reply that
  holds the secret goes with it.
  """
  def expire(env, %Site{pending: %{created: created}} = site) do
    if env.now > created + Env.site_component_life(), do: drop_pending(site), else: site
  end

  def expire(_env, site), do: site

  @doc "Forgets a component that was used, voided or left to expire, and the reply that holds its secret."
  def drop_pending(site), do: %{site | pending: nil, last_tls: nil}

  @doc """
  Assigns a new component to a site: a `component_id` and a secret `sk`.

  One at a time (6.10): refused while a component is unused, or while a change of generation
  is scheduled. Returns `{:ok, site, component_id, sk}` or `{:busy, site}`.

  The chain is brought to the present epoch first, as before any step that reads it (6.10). A
  change whose epoch has come is no longer scheduled, whether or not a ticket happens to have
  been issued since.
  """
  def new_component(env, site, path, operator, operator_level, kex) do
    site = env |> expire(site) |> step(Env.epoch(env))

    if site.pending != nil or site.change != nil do
      {:busy, site}
    else
      # The model draws the identifier first and the secret second.
      component_id = env.rand.(16)
      sk = env.rand.(32)

      pending = %{
        component_id: component_id,
        sk: sk,
        path: path,
        operator: operator,
        operator_level: operator_level,
        fails: 0,
        created: env.now,
        kex: kex
      }

      {:ok, %{site | pending: pending}, component_id, sk}
    end
  end

  @doc """
  Handles a `SiteComponentRequest`: the TLS path of 6.10.

  `cert` is the certificate the request names, or `nil` if the centre holds none by that
  identifier that the site's record lists. `kex` is the key-exchange identifier of the
  connection the request arrived on (5.9).

  The checks, in order:

  0. Network components are not suspended (11.3).
  1. The site is registered and active, and the certificate is one its record lists, in date,
     for the request's `sig_alg` (10.8).
  2. An expired component is dropped.
  3. The signature, over `"MC1 site comp"` and every preceding byte.
  4. A repeat of the request that produced the unused component gets the same reply, over a
     connection with the same key-exchange identifier. Over another it is refused: the secret
     would cross two exchanges.
  5. The time is within 300 seconds of the centre's clock, and the nonce is new.
  6. One at a time.
  """
  def component_request(env, bytes, req, site, cert, kex) do
    cond do
      # 11.3: "Network components are suspended, for devices and sites."
      env.break ->
        refuse(:suspended, site)

      site == nil ->
        refuse(:unknown_site, nil)

      not active?(site) ->
        refuse(:inactive_site, site)

      cert == nil or cert.sig_alg != req.sig_alg or not cert_in_date?(env, cert) ->
        refuse(:certificate, site)

      true ->
        site = expire(env, site)
        signed = ok!(Core.site_comp_message(ok!(Wire.before_signature(req))))

        case Core.verify(req.sig_alg, cert.online_key, signed, req.signature) do
          :ok -> signed_component_request(env, bytes, req, site, kex)
          {:error, _} -> refuse(:signature, site)
        end
    end
  end

  defp signed_component_request(env, bytes, req, site, kex) do
    hash = h(bytes)
    seen = for {nonce, until} <- site.seen, until > env.now, into: %{}, do: {nonce, until}
    site = %{site | seen: seen}

    cond do
      repeat?(site, hash) and kex != site.pending.kex ->
        refuse(:kex_changed, site)

      repeat?(site, hash) ->
        {{:reply, site.last_tls.reply}, site}

      abs(env.now - req.sent_at) > Env.skew() ->
        refuse(:stale, site)

      Map.has_key?(seen, req.nonce) ->
        refuse(:nonce_seen, site)

      true ->
        case new_component(env, site, @tls, nil, 0, kex) do
          {:busy, site} ->
            refuse(:busy, site)

          {:ok, site, component_id, sk} ->
            reply = ok!(Wire.encode(:site_component_reply, %{component_id: component_id, sk: sk}))

            site = %{
              site
              | # A nonce is remembered until 600 seconds after the time the request names.
                seen: Map.put(seen, req.nonce, req.sent_at + 2 * Env.skew()),
                last_tls: %{hash: hash, component_id: component_id, reply: reply}
            }

            {{:reply, reply}, site}
        end
    end
  end

  # The stored reply answers a repeat only while the component it holds is the unused one.
  defp repeat?(
         %Site{last_tls: %{hash: stored, component_id: id}, pending: %{component_id: id}},
         hash
       ),
       do: eq?(stored, hash)

  defp repeat?(_site, _hash), do: false

  @doc """
  Whether a certificate is in date (10.8): the holder's clock is no more than 300 seconds
  before its start, and not after its end.
  """
  def cert_in_date?(env, cert),
    do: env.now >= cert.not_before - Env.skew() and env.now <= cert.not_after

  @doc "Whether a site's entry is active (10.2). A suspended site is served nothing."
  def active?(%Site{status: 1}), do: true
  def active?(_site), do: false

  # ------------------------------------------------------------------ activation

  @doc """
  Handles a `SiteActivateRequest` (6.10, 12.5).

  An identical request receives the identical response. Otherwise the checks run in the
  order the draft requires:

  1. `tag1`. A failure counts against the component.
  2. The observed path equals the recorded one. On the TLS path, so does `observed_kex`.
  3. `E` is the centre's epoch or the next. A refusal here does not count.
  4. `site_auth` under the chain key of the epoch named. A failure counts.

  Step 3 applies to every component, the first included. Step 4 applies to every component
  after the first. For the first there is no chain key, and `site_auth` is zero. Three counted
  failures void the component.

  On success the first component sets the chain key at once (`g = 1`, `E_eff` = now). A later
  one is scheduled: it takes effect two epochs on, and until then the old generation carries
  on.
  """
  def activate(env, bytes, req, site) do
    hash = h(bytes)

    cond do
      site == nil ->
        refuse(:unknown_site, nil)

      match?(%{hash: _}, site.last_act) and eq?(site.last_act.hash, hash) ->
        {{:reply, site.last_act.response}, site}

      true ->
        site = expire(env, site)
        pending = site.pending

        cond do
          pending == nil or pending.component_id != req.component_id ->
            refuse(:no_such_component, site)

          # Cannot happen: no component is issued while a change is scheduled. It is checked
          # because step 4 looks ahead one epoch, which is right only if no change takes
          # effect in between (6.10, "why step 4 may look ahead").
          site.change != nil ->
            refuse(:change_scheduled, site)

          true ->
            activate_pending(env, bytes, hash, req, site, pending)
        end
    end
  end

  defp activate_pending(env, bytes, hash, req, site, pending) do
    ak =
      ok!(Core.site_activation_key(pending.sk, env.centre_id, site.site_id, pending.component_id))

    tag1 = ok!(Core.act1(ak, ok!(Wire.before_tag(:site_activate_request, req))))

    cond do
      # Step 1.
      not eq?(tag1, req.tag1) ->
        refuse(:bad_tag, count_failure(site))

      # Step 2.
      req.observed_path != pending.path or
          (pending.path == @tls and req.observed_kex != pending.kex) ->
        refuse(:observed, site)

      site.sc == nil ->
        cond do
          # Step 3, for a first component: the centre's own epoch or the next.
          req."E" not in [Env.epoch(env), Env.epoch(env) + 1] ->
            refuse(:epoch, site)

          # 6.10: "For a first component there is no chain key yet, so the centre checks only
          # that `site_auth` is zero. It refuses a request where it is not, and does not count
          # that."
          req.site_auth != <<0::256>> ->
            refuse(:site_auth, site)

          true ->
            accept(env, bytes, hash, req, site, pending, ak, nil)
        end

      true ->
        site = step(site, Env.epoch(env))

        # Step 3. The next epoch's key is derived for this check only.
        sc =
          cond do
            req."E" == site.epoch -> site.sc
            req."E" == site.epoch + 1 -> ok!(Core.site_epoch(site.sc))
            true -> nil
          end

        cond do
          sc == nil ->
            refuse(:epoch, site)

          # Step 4.
          not eq?(ok!(Core.site_auth(sc, ok!(Wire.before_site_auth(req)))), req.site_auth) ->
            refuse(:site_auth, count_failure(site))

          true ->
            # m = Derive(SC_E, "MC1 site mix" || component_id, 32), for the epoch named.
            mix = ok!(Core.site_mix(sc, pending.component_id))
            accept(env, bytes, hash, req, site, pending, ak, mix)
        end
    end
  end

  defp accept(env, bytes, hash, req, site, pending, ak, mix) do
    first = site.sc == nil
    e_now = Env.epoch(env)

    comp = %{
      component_id: pending.component_id,
      path: req.observed_path,
      hop: req.observed_hop,
      kex: req.observed_kex,
      operator: pending.operator,
      operator_level: pending.operator_level
    }

    comps = site.comps ++ [comp]
    claim = Claims.site(comps)
    {g_new, e_eff} = if first, do: {1, e_now}, else: {site.g + 1, e_now + Env.gen_delay()}

    record = %{
      component_id: pending.component_id,
      site_id: site.site_id,
      path: req.observed_path,
      hop: req.observed_hop,
      kex_bit: req.observed_kex,
      operator_level: pending.operator_level,
      issued_at: env.now,
      g: g_new,
      E_eff: e_eff
    }

    response = %{
      centre_nonce: env.rand.(32),
      SiteComponentRecord: record,
      claim: claim,
      tag2: <<0::256>>
    }

    # T = SiteActivateRequest || SiteActivateResponse without tag2
    t = bytes <> ok!(Wire.before_tag(:site_activate_response, response))
    tag2 = ok!(Core.act2(ak, t))
    response_bytes = ok!(Wire.encode(:site_activate_response, %{response | tag2: tag2}))

    site =
      if first do
        # First component, g = 1: SC at E_eff = Derive(sk, "MC1 site chain" || H(T), 32).
        %{
          site
          | g: 1,
            epoch: e_now,
            e_eff: e_now,
            sc: ok!(Core.site_chain_first(pending.sk, t)),
            claim: claim
        }
      else
        # The centre keeps m, sk and T until the change takes effect, then deletes them.
        change = %{
          g: g_new,
          e_eff: e_eff,
          sk: pending.sk,
          t: t,
          component_id: pending.component_id,
          claim: claim,
          mix: mix
        }

        %{site | change: change}
      end

    # The response is kept until the site activates a later component (6.10, "Retrying").
    # What the centre's next snapshot says of this site: the generation, the epoch it takes
    # effect and the component of the last activation accepted (10.2, "Giving up" in 6.10).
    site = %{
      drop_pending(site)
      | comps: comps,
        last_act: %{hash: hash, response: response_bytes, at: env.now},
        accepted: %{g: g_new, e_eff: e_eff, component_id: pending.component_id}
    }

    {{:reply, response_bytes}, site}
  end

  # One more counted failure. The third voids the component.
  defp count_failure(%Site{pending: pending} = site) do
    fails = pending.fails + 1

    if fails >= Env.max_fails(),
      do: drop_pending(site),
      else: %{site | pending: %{pending | fails: fails}}
  end

  # ------------------------------------------------------------------ operator relay

  @doc """
  Executes a relay request (12.6, `req_type` 4): an operator's device asks for a component in
  its centre channel and carries it to the site's server (6.10).

  `grant` is the grant the centre holds for this account and this site, as
  `Centre.Registry.grant/2` gives it, or `nil`. `grants_from` is the time before which the
  record the centre now holds voids every grant.

  Each time the account asks, the centre checks again that the site is active, that the grant
  has not expired, and that the record it then holds has not voided it (10.8). Returns
  `{status, response, site}`: status 3 if the account may not act for this site, 5 if a
  component is already waiting or a change is scheduled.

  The centre records which account asked, and the level of that account's own leg.
  """
  def relay(_env, _account, nil, _grant, _grants_from), do: {3, nil, nil}

  def relay(env, account, site, grant, grants_from) do
    if granted?(env, site, grant, grants_from) do
      level = Claims.device(account.components, account.sources).level

      case new_component(env, site, @relay, account.account_id, level, 255) do
        {:busy, site} ->
          {5, nil, site}

        {:ok, site, component_id, sk} ->
          {0, {:relay_site_component, %{component_id: component_id, sk: sk}}, site}
      end
    else
      {3, nil, site}
    end
  end

  @doc "The three checks of 10.8 that are made again at each request."
  def granted?(_env, _site, nil, _grants_from), do: false

  def granted?(env, site, grant, grants_from) do
    active?(site) and env.now <= grant.not_after and grant.issued_at >= grants_from
  end

  # ------------------------------------------------------------------ shared

  defp refuse(reason, site), do: {{:refused, reason}, site}

  defp h(bytes), do: ok!(Core.h(bytes))

  # Tags and hashes are compared in constant time (5.10).
  defp eq?(a, b) when is_binary(a) and is_binary(b), do: ok!(Core.ct_eq(a, b))
  defp eq?(_, _), do: false

  defp ok!({:ok, value}), do: value
end
