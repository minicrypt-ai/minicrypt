defmodule Centre.Test.ModelWorld do
  @moduledoc """
  The clock and the randomness of a centre that the Python model drives (`model_driver/`).

  The clock is whatever the driver last set. The randomness is the model's own stream,
  `SHA-512(seed || u64(counter))`, so that a centre given the same seed as the reference
  centre in the driver draws the same bytes in the same order.
  """
  use Agent

  def start_link(_opts \\ []) do
    Agent.start_link(
      fn -> %{now: 1_800_000_000, seed: "centre", counter: 0, answers: %{}} end,
      name: __MODULE__
    )
  end

  def reset(seed, now),
    do: Agent.update(__MODULE__, fn _ -> %{now: now, seed: seed, counter: 0, answers: %{}} end)

  @doc "Says which identity key a name answers for over HTTPS, or `nil` for none."
  def answer(name, key),
    do: Agent.update(__MODULE__, &%{&1 | answers: Map.put(&1.answers, name, key)})

  @doc """
  Stands in for the fetch of a site's own URL (`config :centre, :validator`): the model's
  sites serve none. The name is validated if the driver said it answers for this key.
  """
  def validate(record) do
    if Agent.get(__MODULE__, & &1.answers[record.name]) == record.identity,
      do: %{method: 1},
      else: nil
  end

  def set_clock(now), do: Agent.update(__MODULE__, &%{&1 | now: now})

  # The two functions `Centre.Runtime` asks a clock and an entropy module for.
  def now, do: Agent.get(__MODULE__, & &1.now)

  def bytes(n) do
    Agent.get_and_update(__MODULE__, fn state ->
      blocks = div(n + 63, 64)

      out =
        for i <- 1..blocks, into: <<>> do
          :crypto.hash(:sha512, state.seed <> <<state.counter + i::64>>)
        end

      {binary_part(out, 0, n), %{state | counter: state.counter + blocks}}
    end)
  end
end

defmodule Centre.Test.ModelControl do
  @moduledoc """
  The out-of-band half of the model driver: what the Python model does to its own `Centre` by
  calling a method, done to this centre by `POST /__model__/<operation>` with a JSON body.
  Binary values are hex.

  It exists in the test environment only, and answers only when `model_driver/server.exs` has
  switched it on. It is not part of the centre.

  | Operation | The model's counterpart |
  | --- | --- |
  | `reset` | `mc.reset`: empty the store, seed the centre's random stream, set the clock |
  | `clock` | `Env.now = ...` |
  | `issue` | `Centre.issue`: a pending device component, put in out of band |
  | `site` | `Centre.register_site`: a site, its online key and certificate |
  | `operators` | The `operators` of `Centre.register_site` |
  | `sign`, `verify` | SLH-DSA, which Python does not have: the site's online key signs here |
  | `state` | Reading `Centre.accounts` and `Centre.sites` |
  | `governance` | `Governance`: a first manifest and policy table of test keys |
  | `policy` | `Governance.issue_policy` and `Publisher.learn`: a newer table |
  | `answers` | The `validate` argument of `Publisher.register`: which key a name answers for |
  | `registration`, `withdrawal`, `grant` | `record_of`, `withdrawal_bytes`, `grant_bytes`: the identity key signs here, and the driver sends the bytes |
  | `identity` | `identity_hash` of a named test identity key, so that the driver can say whose key an entry shows |
  | `sign_online` | The online key of a named site signs a request of the TLS path |
  | `publish` | `Publisher.publish` |
  | `suspend` | `Publisher.suspend`: the centre suspends a site, or ends its suspension |
  | `allowance` | `l5.MAX_ANNOUNCED`: how many announcements the registry may show |
  | `witness` | A test witness signs a snapshot, and the centre takes the signature |
  | `manifest` | `Governance.issue_manifest` and `Publisher.learn`: the next manifest, with the witnesses named |
  | `witnesses` | Where the centre reaches each witness: the driver's own listener stands in for them |
  | `hear` | `Publisher.hear`: the centre asks each witness what objection it holds |
  | `announced` | Reading the `pending` of the `Publisher`'s site: the date shown, and the dates before it |
  """
  @behaviour Plug

  import Plug.Conn

  alias Centre.Layer5.TestGovernance
  alias Centre.Protocol.{Claims, Env}
  alias Centre.Repo
  alias Centre.Store.{Account, SiteGrant}
  alias Centre.Store.Site, as: SiteRow
  alias Centre.Test.{ModelWorld, Peer}
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @tables ~w(enrolments accounts sites site_certs site_grants manifests policy_tables snapshots
             witness_signatures witness_seals)

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%Plug.Conn{path_info: ["__model__", operation], method: "POST"} = conn, _opts) do
    if Application.get_env(:centre, :model_control_on, false) do
      {:ok, body, conn} = read_body(conn, length: 1_000_000)
      result = run(operation, Jason.decode!(body))

      conn
      |> put_resp_content_type("application/json")
      |> send_resp(200, Jason.encode!(result))
      |> halt()
    else
      conn
    end
  end

  def call(conn, _opts), do: conn

  defp env, do: %Env{centre_id: 1, now: ModelWorld.now(), rand: &ModelWorld.bytes/1}

  defp run("reset", %{"seed" => seed, "now" => now}) do
    Repo.query!("TRUNCATE #{Enum.join(@tables, ", ")}")
    ModelWorld.reset(unhex(seed), now)
    allow(nil)
    Application.delete_env(:centre, :witnesses)
    %{}
  end

  defp run("allowance", %{"max_announced" => most}) do
    allow(most)
    %{}
  end

  defp run("clock", %{"now" => now}) do
    ModelWorld.set_clock(now)
    %{}
  end

  defp run("issue", args) do
    component =
      Centre.Protocol.Device.pending_component(env(), %{
        enrol_id: unhex(args["enrol_id"]),
        seed: unhex(args["seed"]),
        channel: args["channel"],
        subtype: args["subtype"],
        kex_bit: args["kex"],
        life: args["life"]
      })

    case component do
      {:ok, row} ->
        Repo.insert!(row)
        %{}

      {:error, :life} ->
        %{refused: true}
    end
  end

  defp run("site", %{"name" => name}) do
    site = Peer.site(env(), nil, name, not_before: 1_700_000_000, not_after: 1_900_000_000)

    %{
      site_id: hex(site.site_id),
      cert_id: hex(site.cert_id),
      sig_alg: site.sig_alg,
      identity_hash: hex(Repo.get!(SiteRow, site.site_id).identity_hash)
    }
  end

  defp run("operators", %{"site_id" => site_id, "accounts" => accounts}) do
    for account <- accounts do
      Repo.insert!(%SiteGrant{
        site_id: unhex(site_id),
        account_id: unhex(account),
        terms: %{issued_at: 0, not_after: 0xFFFFFFFFFFFFFFFF}
      })
    end

    %{}
  end

  defp run("sign", %{"name" => name, "message" => message}) do
    keys = Peer.site_keys(name, 3, 1_700_000_000, 1_900_000_000)
    {:ok, signature} = Core.sign(3, keys.online.signing_key, unhex(message), nil)
    %{signature: hex(signature)}
  end

  defp run("verify", %{"name" => name, "message" => message, "signature" => signature}) do
    keys = Peer.site_keys(name, 3, 1_700_000_000, 1_900_000_000)
    %{ok: Core.verify(3, keys.online.public_key, unhex(message), unhex(signature)) == :ok}
  end

  # ---------------------------------------------------------------- layer 5

  defp run("governance", args) do
    TestGovernance.install(witnesses: args["witnesses"] || [], issued_at: ModelWorld.now() - 10)
    %{manifest_hash: hex(Centre.Layer5.manifest().hash)}
  end

  defp run("policy", %{"version" => version, "flags" => flags}) do
    message =
      TestGovernance.policy_message(
        TestGovernance.policy(
          version: version,
          flags: flags,
          issued_at: ModelWorld.now(),
          # 10.4: a policy table is issued under the manifest in force.
          manifest_version: Centre.Layer5.manifest().version
        )
      )

    outcome(Centre.Layer5.learn_policy(message))
  end

  defp run("answers", %{"name" => name, "key" => key}) do
    ModelWorld.answer(name, key && Peer.identity(key).public_key)
    %{}
  end

  # The site's record, signed by the identity key `key` names, as a SiteRegistration. With
  # `certs`, the record lists the certificate of one online key and brings it.
  defp run("registration", %{"name" => name} = args) do
    now = ModelWorld.now()
    identity = Peer.identity(args["key"] || name)

    keys =
      Peer.site_keys(name, 3, now - 60, now + 30 * 86_400,
        identity: identity,
        online: args["online"] || name
      )

    certificates = if args["certs"], do: [keys.cert], else: []

    record =
      Peer.record(name, identity,
        version: args["version"] || 1,
        issued_at: args["issued"] || now,
        grants_from: args["grants_from"] || 0,
        cert_ids: Enum.map(certificates, &ok!(Core.Layer5.cert_id(&1)))
      )

    bring = if args["purpose"] == 2, do: [], else: certificates

    %{
      message: hex(Peer.registration(args["purpose"] || 1, identity, record, bring)),
      identity_hash: hex(ok!(Core.identity_hash(1, identity.public_key))),
      record_hash: hex(ok!(Core.Layer5.hash(:site_record, record))),
      cert_id: hex(List.first(record.cert_ids)),
      site_id: hex(record.site_id)
    }
  end

  defp run("identity", %{"key" => key}) do
    %{identity_hash: hex(ok!(Core.identity_hash(1, Peer.identity(key).public_key)))}
  end

  defp run("withdrawal", %{"name" => name} = args) do
    identity = Peer.identity(args["key"] || name)
    site_id = ok!(Core.site_id(name))

    %{
      message:
        hex(Peer.withdrawal(identity, site_id, unhex(args["pending"]), args["pending_from"]))
    }
  end

  defp run("grant", %{"name" => name, "account" => account} = args) do
    identity = Peer.identity(args["key"] || name)

    grant =
      Peer.grant(%{site_id: ok!(Core.site_id(name)), identity: identity}, unhex(account),
        centre_id: args["centre"] || 1,
        issued_at: args["issued"],
        not_after: args["not_after"]
      )

    %{grant: hex(ok!(Wire.encode(:operator_grant, grant)))}
  end

  defp run("publish", _args) do
    case Centre.Layer5.publish(Centre.Runtime.env()) do
      {:ok, seq} -> %{seq: seq}
      {:error, reason} -> %{refused: to_string(reason)}
    end
  end

  defp run("suspend", %{"name" => name, "suspended" => suspended}) do
    outcome(Centre.Registry.set_status(ok!(Core.site_id(name)), if(suspended, do: 2, else: 1)))
  end

  defp run("witness", %{"witness_id" => witness_id, "seq" => seq}) do
    snapshot = Repo.get!(Centre.Store.Snapshot, seq)

    signature =
      TestGovernance.witness_signature(
        witness_id,
        ok!(Wire.decode(:snapshot, snapshot.snapshot)),
        Centre.Layer5.manifest().hash
      )

    outcome(Centre.Layer5.take_witness_signature(seq, signature))
  end

  # The next manifest, as governance would issue it now: the centres of the one held, and the
  # witnesses named. The centre takes it by its own clock.
  defp run("manifest", %{"witnesses" => witnesses}) do
    held = Centre.Layer5.manifest()

    fields =
      TestGovernance.manifest(
        version: held.version + 1,
        issued_at: ModelWorld.now(),
        prev: held.hash,
        witnesses: witnesses,
        centres: Enum.map(held.fields.centres, &{&1.centre_id, &1.operator_id, &1.status})
      )

    outcome(Centre.Layer5.learn_manifest(TestGovernance.manifest_message(fields)))
  end

  defp run("witnesses", %{"urls" => urls}) do
    Application.put_env(
      :centre,
      :witnesses,
      Map.new(urls, fn {witness_id, url} -> {String.to_integer(witness_id), url} end)
    )

    %{}
  end

  # The centre asks, over HTTP, as it does before a snapshot.
  defp run("hear", _args) do
    heard =
      for {witness_id, {reached, taken}} <- Centre.Layer5.Witnesses.hear(Centre.Runtime.env()),
          do: %{witness_id: witness_id, reached: reached == :ok, taken: taken}

    %{heard: heard}
  end

  defp run("announced", %{"name" => name}) do
    case Repo.get(SiteRow, ok!(Core.site_id(name))) do
      %SiteRow{announced: %{} = announced} ->
        [date | before] = Centre.Protocol.Registration.dates(announced)

        %{
          date: date,
          dates: before,
          again: Map.get(announced, :again, false),
          called: Map.get(announced, :call) != nil
        }

      _ ->
        %{}
    end
  end

  defp run("sign_online", %{"name" => name, "online" => online, "message" => message}) do
    now = ModelWorld.now()
    keys = Peer.site_keys(name, 3, now - 60, now + 30 * 86_400, online: online)
    {:ok, signature} = Core.sign(3, keys.online.signing_key, unhex(message), nil)
    %{signature: hex(signature)}
  end

  defp run("state", _args) do
    env = env()
    epoch = div(env.now, 3600)

    accounts =
      for a <- Repo.all(Account),
          # 6.4: time has removed a pending account after 24 hours, whether or not a request
          # has come to delete the row.
          a.status != "pending" or Centre.Protocol.Device.pending_live?(env, a),
          into: %{} do
        status = if a.status in ["pending", "active"], do: a.status, else: "closed"

        {hex(a.account_id),
         %{
           n: a.n,
           ck: hex(a.ck),
           status: status,
           claim: Claims.device(a.components, a.sources)
         }}
      end

    sites =
      for row <- Repo.all(SiteRow), into: %{} do
        # Stepped to the present here, as the reference is in the driver, so that a row
        # nobody has touched since the hour changed compares equal.
        s = Centre.Protocol.Site.step(row, epoch)

        {hex(s.site_id),
         %{
           g: s.g,
           epoch: s.epoch,
           sc: hex(s.sc),
           claim: s.claim,
           comps: length(s.comps),
           pending: s.pending != nil,
           fails: s.pending && s.pending.fails,
           change: s.change && %{g: s.change.g, e_eff: s.change.e_eff, claim: s.change.claim},
           since: s.e_eff,
           accepted:
             s.accepted &&
               %{
                 g: s.accepted.g,
                 e_eff: s.accepted.e_eff,
                 component: hex(s.accepted.component_id)
               }
         }}
      end

    %{accounts: accounts, sites: sites}
  end

  # How many announcements the registry may show (10.7). `nil` is the centre's own setting.
  defp allow(most) do
    settings = Keyword.delete(Application.get_env(:centre, :protocol, []), :max_announced)
    settings = if most, do: Keyword.put(settings, :max_announced, most), else: settings
    Application.put_env(:centre, :protocol, settings)
  end

  defp outcome(:ok), do: %{}
  defp outcome({:error, reason}), do: %{refused: to_string(reason)}

  defp ok!({:ok, value}), do: value

  defp hex(nil), do: nil
  defp hex(bytes), do: Base.encode16(bytes, case: :lower)
  defp unhex(text), do: Base.decode16!(text, case: :mixed)
end
