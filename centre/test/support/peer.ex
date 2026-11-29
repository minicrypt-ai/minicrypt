defmodule Centre.Test.Stream do
  @moduledoc """
  The model's random source: `SHA-512(seed || u64(counter))`, block after block (`mc.rand`).
  A run with the same seed draws the same bytes in the same order.
  """

  def new(seed) when is_binary(seed) do
    counter = :counters.new(1, [])
    fn n -> take(seed, counter, n, <<>>) end
  end

  defp take(_seed, _counter, n, acc) when byte_size(acc) >= n, do: binary_part(acc, 0, n)

  defp take(seed, counter, n, acc) do
    :counters.add(counter, 1, 1)
    block = :crypto.hash(:sha512, seed <> <<:counters.get(counter, 1)::64>>)
    take(seed, counter, n, acc <> block)
  end
end

defmodule Centre.Test.Peer do
  @moduledoc """
  The other side of every exchange, for tests: a device and a site that build the messages of
  section 12 and check the centre's replies as sections 6.4, 6.6, 6.8 and 6.10 tell them to.

  It is written from the draft, with the core's own derivations. The model's `Device` and
  `Site` are the independent check: `model_driver/` runs them against the same centre.
  """

  import ExUnit.Assertions

  alias Centre.Protocol.Env
  alias Centre.Store.{Enrolment, SiteCert, SiteGrant}
  alias Centre.Test.Signer
  alias Minicrypt.Core.Layer5
  alias Centre.Store.Site, as: SiteRow
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @centre 1
  @start 1_800_000_000

  def start, do: @start

  @doc "An environment with a fixed clock and the model's random stream."
  def env(opts \\ []) do
    struct!(
      Env,
      [centre_id: @centre, now: @start, rand: Centre.Test.Stream.new(opts[:seed] || "centre")]
      |> Keyword.merge(Keyword.delete(opts, :seed))
    )
  end

  def at(env, now), do: %{env | now: now}
  def later(env, seconds), do: %{env | now: env.now + seconds}

  def ok!({:ok, value}), do: value
  def refused, do: ok!(Wire.encode(:refused, %{}))

  @doc "A random source for the peer's own nonces and secrets."
  def peer_rand(seed \\ "peer"), do: Centre.Test.Stream.new(seed)

  # ------------------------------------------------------------------ a device

  @doc """
  Puts a pending component into the centre's store, as an introducer's upload would: the
  model's `Centre.issue`. Returns `{enrol_id, seed}`.
  """
  def issue(env, rand, opts \\ []) do
    enrol_id = rand.(16)
    seed = rand.(32)
    channel = opts[:channel] || 2

    {:ok, %Enrolment{} = component} =
      Centre.Protocol.Device.pending_component(env, %{
        enrol_id: enrol_id,
        seed: seed,
        store: opts[:store] || "issued",
        channel: channel,
        subtype: opts[:subtype] || if(channel == 2, do: 1, else: 0),
        kex_bit: opts[:kex] || 255,
        introducer_id: opts[:introducer_id] || <<0::128>>,
        root_id: opts[:root_id] || <<0::128>>,
        life: opts[:life]
      })

    Centre.Repo.insert!(component)

    {enrol_id, seed}
  end

  @doc "Builds an `ActivateRequest` (6.4). Returns the bytes and what the device stores."
  def activate_request(rand, enrol_id, seed, opts \\ []) do
    {channel, subtype, kex} = opts[:observed] || {2, 1, 255}
    centre_id = opts[:centre_id] || @centre
    r = rand.(32)
    ak = ok!(Core.activation_key(seed, centre_id, enrol_id))

    req = %{
      centre_id: centre_id,
      enrol_id: enrol_id,
      device_nonce: rand.(32),
      observed_channel: channel,
      observed_subtype: subtype,
      observed_kex: kex,
      revoke_commit: ok!(Core.revoke_commit(r)),
      tag1: <<0::256>>
    }

    tag1 = ok!(Core.act1(ak, ok!(Wire.before_tag(:activate_request, req))))
    bytes = ok!(Wire.encode(:activate_request, %{req | tag1: tag1}))

    {bytes,
     %{
       request: bytes,
       ak: ak,
       seed: seed,
       enrol_id: enrol_id,
       r: r,
       observed: {channel, subtype, kex}
     }}
  end

  @doc "Checks an `ActivateResponse` as the device of 6.4 does. Returns the association."
  def activate_finish(act, response) do
    resp = ok!(Wire.decode(:activate_response, response))
    t = act.request <> ok!(Wire.before_tag(:activate_response, resp))
    assert resp.tag2 == ok!(Core.act2(act.ak, t))
    assert resp."R".enrol_id == act.enrol_id
    assert {resp."R".channel, resp."R".subtype, resp."R".kex_bit} == act.observed

    %{
      account_id: resp.account_id,
      n: 0,
      ck: ok!(Core.chain_0(act.seed, t)),
      claim: resp.claim,
      r: act.r,
      record: resp."R"
    }
  end

  @doc "A device with an active association, in one step. Returns the association."
  def enrol(env, rand, opts \\ []) do
    {enrol_id, seed} = issue(env, rand, opts)
    channel = opts[:channel] || 2
    observed = {channel, if(channel == 2, do: opts[:subtype] || 1, else: 0), opts[:kex] || 255}
    {bytes, act} = activate_request(rand, enrol_id, seed, observed: observed)
    {:reply, response} = Centre.Service.handle(bytes, :plain, env)
    activate_finish(act, response)
  end

  @doc "Builds an `ExchangeRequest` (6.8) for a request of 12.6."
  def request(assoc, request, opts \\ []) do
    body = opts[:body] || ok!(Wire.request_to_body(request))
    n = opts[:n] || assoc.n
    head = ok!(Wire.exchange_head(:exchange_request, @centre, assoc.account_id, n))
    sealed = ok!(Core.seal(ok!(Core.k_req(opts[:ck] || assoc.ck)), Core.z12(), head, body))

    ok!(
      Wire.encode(:exchange_request, %{
        centre_id: @centre,
        account_id: assoc.account_id,
        n: n,
        sealed: sealed
      })
    )
  end

  @doc """
  Opens an `ExchangeResponse` with the head the device expects (6.8) and steps the chain.
  Returns `{status, response, association}`.
  """
  def response(assoc, bytes, req_type) do
    resp = ok!(Wire.decode(:exchange_response, bytes))
    head = ok!(Wire.exchange_head(:exchange_response, @centre, assoc.account_id, assoc.n))
    body = ok!(Core.open(ok!(Core.k_resp(assoc.ck)), Core.z12(), head, resp.sealed))
    {fields, response} = ok!(Wire.response_from_body(req_type, body))
    assoc = %{assoc | n: assoc.n + 1, ck: ok!(Core.ratchet(assoc.ck)), claim: fields.claim}
    {fields.status, response, assoc}
  end

  @doc "One whole exchange. Returns `{status, response, association}`."
  def exchange(env, assoc, request) do
    {:reply, bytes} = Centre.Service.handle(request(assoc, request), :plain, env)
    response(assoc, bytes, ok!(Wire.req_type(request)))
  end

  @doc "Builds an add-component request (6.6). Returns the request and what the device keeps."
  def add_request(rand, assoc, enrol_id, seed, opts \\ []) do
    {channel, subtype, kex} = opts[:observed] || {2, 1, 255}
    ak = ok!(Core.activation_key(opts[:tag_seed] || seed, @centre, enrol_id))

    fields = %{
      enrol_id: enrol_id,
      device_nonce: rand.(32),
      observed_channel: channel,
      observed_subtype: subtype,
      observed_kex: kex,
      tag1: <<0::256>>
    }

    preceding = binary_part(ok!(Wire.request_to_payload({:add_component, fields})), 0, 51)
    tag1 = ok!(Core.add1(ak, @centre, assoc.account_id, assoc.n, preceding))
    fields = %{fields | tag1: tag1}
    {{:add_component, fields}, %{ak: ak, seed: seed, enrol_id: enrol_id, fields: fields}}
  end

  @doc "Checks a successful add response as 6.6 tells the device to, and mixes the seed in."
  def add_finish(assoc_before, add, bytes) do
    resp = ok!(Wire.decode(:exchange_response, bytes))

    head =
      ok!(
        Wire.exchange_head(:exchange_response, @centre, assoc_before.account_id, assoc_before.n)
      )

    body = ok!(Core.open(ok!(Core.k_resp(assoc_before.ck)), Core.z12(), head, resp.sealed))
    {outer, {:add_component, inner}} = ok!(Wire.response_from_body(1, body))
    request = ok!(Wire.request_to_payload({:add_component, add.fields}))
    payload = ok!(Wire.response_to_payload(1, {:add_component, inner}))

    t_add =
      ok!(
        Core.t_add(
          @centre,
          assoc_before.account_id,
          assoc_before.n,
          request,
          binary_part(payload, 0, 106)
        )
      )

    assert inner.tag2 == ok!(Core.add2(add.ak, t_add))
    assert inner."R".enrol_id == add.enrol_id
    assert inner.claim == outer.claim

    ck =
      ok!(
        Core.chain_after_add(
          t_add,
          assoc_before.account_id,
          ok!(Core.ratchet(assoc_before.ck)),
          add.enrol_id,
          add.seed
        )
      )

    %{assoc_before | n: assoc_before.n + 1, ck: ck, claim: outer.claim}
  end

  # ------------------------------------------------------------------ a site

  @doc """
  A site with an identity key, an online key and its certificate, registered at the centre as
  `Centre.Registry` would leave it. Returns what the site holds.

  Options: `sig_alg`, `not_before` and `not_after` of the certificate, `version` and
  `grants_from` of the record, `status` of the entry.
  """
  def site(env, rand, name \\ "example.com", opts \\ []) do
    _ = rand
    site_id = ok!(Core.site_id(name))
    sig_alg = opts[:sig_alg] || 3
    not_before = opts[:not_before] || env.now - 60
    not_after = opts[:not_after] || env.now + 86_400

    %{identity: identity, online: online, certificate: certificate, cert: cert} =
      site_keys(name, sig_alg, not_before, not_after)

    cert_id = ok!(Core.cert_id(certificate))

    record =
      record(name, identity,
        version: opts[:version] || 1,
        issued_at: opts[:issued_at] || env.now,
        grants_from: opts[:grants_from] || 0,
        cert_ids: [cert_id]
      )

    Centre.Repo.insert!(%SiteRow{
      site_id: site_id,
      service_name: name,
      status: opts[:status] || 1,
      record: ok!(Wire.encode(:site_record, record)),
      record_sig: sign_record(identity, record),
      record_version: record.version,
      identity_key: identity.public_key,
      identity_hash: ok!(Core.identity_hash(1, identity.public_key)),
      validated_at: env.now,
      method: 1,
      claim: Centre.Protocol.Claims.none()
    })

    Centre.Repo.insert!(%SiteCert{
      site_id: site_id,
      cert_id: cert_id,
      sig_alg: sig_alg,
      online_key: online.public_key,
      not_before: not_before,
      not_after: not_after,
      certificate: certificate
    })

    %{
      site_id: site_id,
      name: name,
      sig_alg: sig_alg,
      identity: identity,
      online: online,
      certificate: certificate,
      cert: cert,
      cert_id: cert_id,
      record: record,
      g: 0,
      epoch: nil,
      sc: nil,
      change: nil
    }
  end

  @doc "An identity key (`sig_alg` 1) made from a name. Made once for a run and kept."
  def identity(name) do
    Centre.Layer5.Keys.from_seed(:crypto.hash(:sha512, "identity " <> name) <> <<0::256>>)
  end

  @doc """
  The keys and the certificate of a test site: the identity key, an online key, and the
  `OnlineKeyCert` as fields (`cert`) and as bytes (`certificate`).
  """
  def site_keys(name, sig_alg, not_before, not_after, opts \\ []) do
    site_id = ok!(Core.site_id(name))
    identity = opts[:identity] || identity(name)
    seed = :crypto.hash(:sha512, "online " <> (opts[:online] || name))
    online = ok!(Core.sig_keygen(sig_alg, binary_part(seed, 0, 48)))

    cert =
      certificate(identity, %{
        site_id: site_id,
        sig_alg: sig_alg,
        online_key: online.public_key,
        not_before: not_before,
        not_after: not_after
      })

    %{
      identity: identity,
      online: online,
      cert: cert,
      certificate: ok!(Wire.encode(:online_key_cert, cert))
    }
  end

  @zero_signature :binary.copy(<<0>>, 29_792)

  @doc "An `OnlineKeyCert` (12.10) with these fields, signed by an identity key."
  def certificate(identity, fields) do
    fields = Map.put(fields, :signature, @zero_signature)
    message = ok!(Layer5.signed_message(:online_key_cert, fields))
    %{fields | signature: Signer.sign(identity.signing_key, message)}
  end

  @doc "The fields of a `SiteRecord` (12.10) for a name under an identity key."
  def record(name, identity, opts \\ []) do
    %{
      site_id: ok!(Core.site_id_of(name)),
      version: opts[:version] || 1,
      issued_at: opts[:issued_at] || @start,
      name: name,
      sig_alg: 1,
      identity: identity.public_key,
      tolerance_f: 1,
      tolerance_t: 0,
      min_centres: 1,
      min_assurance: 1,
      max_age_days: 0,
      modes: 3,
      carriers: 1,
      grants_from: opts[:grants_from] || 0,
      cert_ids: Enum.sort(opts[:cert_ids] || [])
    }
  end

  @doc "The identity key's signature on a record."
  def sign_record(identity, record),
    do: Signer.sign(identity.signing_key, ok!(Layer5.signed_message(:site_record, record)))

  @doc "A `SignedRecord` (12.11): the record, its signature and certificates, as bytes."
  def signed_record(identity, record, certificates \\ [], opts \\ []) do
    ok!(
      Wire.encode(:signed_record, %{
        SiteRecord: record,
        signature: opts[:signature] || sign_record(identity, record),
        certificates: certificates
      })
    )
  end

  @doc "A `SiteRegistration` (12.11), as bytes. `purpose` 1 registers, 2 announces a new key."
  def registration(purpose, identity, record, certificates \\ [], opts \\ []) do
    ok!(
      Wire.encode(:site_registration, %{
        purpose: purpose,
        SignedRecord: %{
          SiteRecord: record,
          signature: opts[:signature] || sign_record(identity, record),
          certificates: certificates
        }
      })
    )
  end

  @doc "A `Withdrawal` (12.10) of the announcement of `pending`, due at `pending_from`, as bytes."
  def withdrawal(identity, site_id, pending, pending_from, opts \\ []) do
    fields = %{
      site_id: site_id,
      identity: opts[:identity_key] || identity.public_key,
      pending: pending,
      pending_from: pending_from,
      signature: @zero_signature
    }

    message = ok!(Layer5.signed_message(:withdrawal, fields))

    ok!(
      Wire.encode(:withdrawal, %{fields | signature: Signer.sign(identity.signing_key, message)})
    )
  end

  @doc "The fields of an `OperatorGrant` (12.10) for an account, signed by the site's identity key."
  def grant(site, account_id, opts \\ []) do
    fields = %{
      site_id: site.site_id,
      centre_id: opts[:centre_id] || @centre,
      account_id: account_id,
      issued_at: opts[:issued_at] || @start,
      not_after: opts[:not_after] || @start + 30 * 86_400,
      signature: @zero_signature
    }

    identity = opts[:identity] || site.identity
    message = ok!(Layer5.signed_message(:operator_grant, fields))
    %{fields | signature: Signer.sign(identity.signing_key, message)}
  end

  @doc """
  Makes an account an operator of a site, as a grant the centre accepted would leave it. A
  test of the grant itself presents one in the centre channel.
  """
  def operator(site, assoc, opts \\ []) do
    Centre.Repo.insert!(%SiteGrant{
      site_id: site.site_id,
      account_id: assoc.account_id,
      terms: %{
        issued_at: opts[:issued_at] || @start,
        not_after: opts[:not_after] || @start + 30 * 86_400
      }
    })
  end

  @doc "Builds a `SiteComponentRequest` (6.10, 12.5), signed with the online key."
  def component_request(env, rand, site, opts \\ []) do
    req = %{
      centre_id: opts[:centre_id] || @centre,
      site_id: site.site_id,
      cert_id: opts[:cert_id] || site.cert_id,
      nonce: opts[:nonce] || rand.(32),
      sent_at: opts[:sent_at] || env.now,
      sig_alg: site.sig_alg,
      signature: :binary.copy(<<0>>, ok!(Wire.sig_len(site.sig_alg)))
    }

    message = ok!(Core.site_comp_message(ok!(Wire.before_signature(req))))

    signature =
      ok!(Core.sign(site.sig_alg, opts[:signing_key] || site.online.signing_key, message, nil))

    ok!(Wire.encode(:site_component_request, %{req | signature: signature}))
  end

  @doc """
  Builds a `SiteActivateRequest` (6.10) for a component in hand. Returns the bytes and what the
  site keeps until the response: the request, `sk`, and `m` for a later component.
  """
  def site_activate_request(env, rand, site, component_id, sk, opts \\ []) do
    {path, hop, kex} = opts[:observed] || {1, 3, 1}
    epoch = opts[:epoch] || div(env.now, 3600)
    ak = ok!(Core.site_activation_key(opts[:tag_sk] || sk, @centre, site.site_id, component_id))

    req = %{
      centre_id: @centre,
      site_id: site.site_id,
      component_id: component_id,
      site_nonce: rand.(32),
      observed_path: path,
      observed_hop: hop,
      observed_kex: kex,
      E: epoch,
      site_auth: <<0::256>>,
      tag1: <<0::256>>
    }

    # For every component after the first, site_auth proves the chain key of the epoch named.
    sc = site.sc && chain_at(site, epoch)
    auth_sc = opts[:auth_sc] || sc

    site_auth =
      cond do
        opts[:site_auth] -> opts[:site_auth]
        auth_sc == nil -> <<0::256>>
        true -> ok!(Core.site_auth(auth_sc, ok!(Wire.before_site_auth(req))))
      end

    req = %{req | site_auth: site_auth}
    tag1 = ok!(Core.act1(ak, ok!(Wire.before_tag(:site_activate_request, req))))
    bytes = ok!(Wire.encode(:site_activate_request, %{req | tag1: tag1}))
    mix = sc && ok!(Core.site_mix(sc, component_id))

    {bytes,
     %{
       request: bytes,
       ak: ak,
       sk: sk,
       component_id: component_id,
       mix: mix,
       observed: {path, hop, kex}
     }}
  end

  @doc "Checks a `SiteActivateResponse` as the site of 6.10 does, and takes the key it leads to."
  def site_activate_finish(site, act, response) do
    resp = ok!(Wire.decode(:site_activate_response, response))
    t = act.request <> ok!(Wire.before_tag(:site_activate_response, resp))
    assert resp.tag2 == ok!(Core.act2(act.ak, t))
    record = resp."SiteComponentRecord"
    assert record.component_id == act.component_id
    assert record.site_id == site.site_id
    assert {record.path, record.hop, record.kex_bit} == act.observed

    if site.sc == nil do
      %{site | g: 1, epoch: record."E_eff", sc: ok!(Core.site_chain_first(act.sk, t))}
    else
      assert record.g == site.g + 1

      change = %{
        g: record.g,
        e_eff: record."E_eff",
        sc: ok!(Core.site_chain_later(t, site.site_id, act.mix, act.component_id, act.sk))
      }

      %{site | change: change}
    end
  end

  @doc "The site's chain stepped to an epoch, applying a change that has fallen due."
  def site_step(%{change: %{e_eff: e_eff} = change} = site, epoch) when epoch >= e_eff,
    do: site_step(%{site | g: change.g, epoch: e_eff, sc: change.sc, change: nil}, epoch)

  def site_step(%{epoch: at} = site, epoch) when at < epoch,
    do: site_step(%{site | epoch: at + 1, sc: ok!(Core.site_epoch(site.sc))}, epoch)

  def site_step(site, _epoch), do: site

  defp chain_at(site, epoch), do: site_step(site, epoch).sc

  @doc "Fetches a first component over TLS and activates it. Returns the site."
  def associate(env, rand, site, kex \\ 1) do
    {:reply, reply} = Centre.Service.handle(component_request(env, rand, site), {:ok, kex}, env)
    %{component_id: id, sk: sk} = ok!(Wire.decode(:site_component_reply, reply))
    {bytes, act} = site_activate_request(env, rand, site, id, sk, observed: {1, 3, kex})
    {:reply, response} = Centre.Service.handle(bytes, :plain, env)
    site_activate_finish(site, act, response)
  end

  @doc "Opens a ticket with the site's own key for the ticket's generation and epoch."
  def open_ticket(site, ticket) do
    site = site_step(site, ticket."E")
    assert {site.g, site.epoch} == {ticket.g, ticket."E"}
    k_tkt = ok!(Core.k_tkt(ok!(Core.ticket_key(site.sc, site.g)), ticket.ticket_id))
    body = ok!(Core.open(k_tkt, Core.z12(), ok!(Wire.head(:ticket, ticket)), ticket.sealed))
    ok!(Wire.decode(:ticket_body, body))
  end
end
