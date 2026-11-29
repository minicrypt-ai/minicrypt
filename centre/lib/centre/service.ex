defmodule Centre.Service do
  @moduledoc """
  The centre: one message in, one reply out, one transaction in between.

  `handle/3` takes the bytes of one Minicrypt message and what is known of the connection it
  arrived on. It tells messages apart by the type byte of the header (section 12.2) and
  serves eight:

  | Message | Section | Reply |
  | --- | --- | --- |
  | `ActivateRequest` | 6.4 | `ActivateResponse`, or `Refused` |
  | `ExchangeRequest` | 6.8 | `ExchangeResponse`, or `Refused` |
  | `RevokeRequest` | 6.5 | Nothing, whatever it held |
  | `ComponentRequest`, TLS only | 6.2 | `ComponentReply`, or `Refused` |
  | `SiteComponentRequest`, TLS only | 6.10 | `SiteComponentReply`, or `Refused` |
  | `SiteActivateRequest` | 6.10 | `SiteActivateResponse`, or `Refused` |
  | `SiteRegistration` | 10.7 | Nothing, or `Refused` |
  | `Withdrawal` | 10.7 | Nothing, or `Refused` |

  Each message is one database transaction. The rows it touches are locked with
  `SELECT ... FOR UPDATE`, so an account, a component and a site each have one writer at a
  time (5.10). The reply leaves this module only after the commit: store before send (5.10),
  "send only after commit" (6.8). If the commit fails, the reply is `Refused` and nothing
  happened.

  A refusal is `{:refused, reason}`. The reason is for tests. The carrier sends six bytes
  that say nothing (12.2).

  One result is not a reply: `:unavailable`, for a `RevokeRequest` that the store could not
  look at. Its sender goes on until it is answered, so it must not be told it was.
  """

  import Ecto.Query, only: [from: 2]

  alias Centre.Protocol.{Device, Env, Registration, Site, Ticket}
  alias Centre.Repo
  alias Centre.Store.{Account, Enrolment}
  alias Centre.Store.Site, as: SiteRow
  alias Minicrypt.Core.Wire

  @typedoc """
  What is known of the connection a message arrived on. `{:ok, kex}` is a connection a secret
  may cross, with its key-exchange identifier (5.9). `:unknown` is one whose key exchange the
  centre cannot learn. `:plain` is no protection at all.
  """
  @type carrier :: {:ok, 0..15} | :unknown | :plain
  @type result :: {:reply, binary} | :empty | {:refused, atom} | :unavailable

  # 12.6: an ExchangeRequest at its limit. 32 bytes of head, 4 of length, 1 MiB + 16 sealed.
  @max_body 1_048_576 + 52

  # 12.6: a padded response body is at most 1 MiB. Beside the `data` of a fetch it holds a
  # status, a claim, a count of notices, and two lengths of four bytes.
  @max_fetch 1_048_576 - 14

  @doc "The largest message the centre reads (section 3.3 of the HTTP profile)."
  def max_body, do: @max_body

  @doc """
  Handles one message.

  A `ComponentRequest` and a `SiteComponentRequest` are answered only on a connection whose
  key exchange the centre knows (6.2). Every other message is served on any carrier.
  """
  @spec handle(binary, carrier, Env.t()) :: result
  def handle(bytes, carrier, env \\ Centre.Runtime.env())

  def handle(bytes, _carrier, _env) when byte_size(bytes) > @max_body, do: {:refused, :too_large}

  def handle(bytes, carrier, %Env{} = env) do
    case Wire.message_type(bytes) do
      {:ok, :revoke_request} ->
        # 6.5: "A centre answers every revoke request alike, with nothing."
        #
        # UNSAID: what a centre answers where its store failed, and it does not know whether
        # the secret was right. Section 8 of the profile has the device "send it until the
        # centre answers 200", so an empty 200 there would end the sending with the account
        # still open. Here that one case is `:unavailable`, which the carrier answers with a
        # status that is no answer.
        with {:ok, req} <- Wire.decode(:revoke_request, bytes),
             {:refused, :store} <- revoke(env, req) do
          :unavailable
        else
          _ -> :empty
        end

      {:ok, type}
      when type in [
             :activate_request,
             :exchange_request,
             :component_request,
             :site_activate_request,
             :site_component_request
           ] ->
        case Wire.decode(type, bytes) do
          {:ok, %{centre_id: id}} when id != env.centre_id -> {:refused, :another_centre}
          {:ok, req} -> serve(type, env, bytes, req, carrier)
          {:error, _} -> {:refused, :malformed}
        end

      # 12.11: the reply to either says nothing that can be relied on. The centre says what
      # it accepted in its next snapshot.
      {:ok, :site_registration} ->
        answered(Centre.Registry.register(env, bytes))

      {:ok, :withdrawal} ->
        answered(Centre.Registry.withdraw(env, bytes))

      # A type this party does not serve gets Refused (HTTP profile, section 3).
      {:ok, _type} ->
        {:refused, :not_served}

      {:error, _} ->
        {:refused, :malformed}
    end
  end

  defp answered(:ok), do: :empty
  defp answered({:error, reason}), do: {:refused, reason}

  # ------------------------------------------------------------------ 6.4

  defp serve(:activate_request, env, bytes, req, _carrier) do
    transact(fn ->
      enrolment = lock(Enrolment, req.enrol_id)
      account = enrolment && enrolment.account_id && lock(Account, enrolment.account_id)
      {reply, effects} = Device.activate(env, bytes, req, enrolment, account)
      store(effects)
      reply
    end)
  end

  # ------------------------------------------------------------------ 6.8

  defp serve(:exchange_request, env, bytes, req, _carrier) do
    transact(fn ->
      account = lock(Account, req.account_id)

      case Device.open(env, bytes, req, account) do
        {:refused, reason} ->
          {:refused, reason}

        # 6.4: time has removed the account. It is deleted with its stored response.
        :lapsed ->
          Repo.delete!(account)
          {:refused, :no_account}

        {:replay, response} ->
          {:reply, response}

        {:opened, request} ->
          # In one transaction: execute, seal the response, store H(Request), the response,
          # CK_{n+1} and n+1, delete CK_n (6.8).
          {req_type, status, response, executed, next_ck, effects} =
            execute(env, account, request)

          {response_bytes, stored} =
            Device.close(env, bytes, executed, req_type, status, response, next_ck)

          store(effects ++ [update: stored])

          # 6.7, step 5: the account this one was moved from closes at this one's first
          # exchange, if the move asked for it. The centre keeps nothing of it.
          if account.status == "pending" and account.closes != nil do
            old = lock(Account, account.closes)
            if old != nil and old.status in ["pending", "active"], do: close(env, old, "moved")
          end

          # 6.8: the account closes when this exchange commits. Its final response is kept.
          if request == {:retire, %{}}, do: close(env, stored, "retired")

          {:reply, response_bytes}
      end
    end)
  end

  # ------------------------------------------------------------------ 6.2: network components

  defp serve(:component_request, _env, _bytes, _req, :plain), do: {:refused, :plain}

  # 6.2: "A party that cannot learn the key exchange of a connection neither asks for a
  # network component on it nor issues one."
  defp serve(:component_request, _env, _bytes, _req, :unknown), do: {:refused, :unknown_kex}

  defp serve(:component_request, env, _bytes, _req, {:ok, kex}) do
    case issue_network_component(env, kex) do
      {:ok, enrolment} ->
        {:ok, reply} =
          Wire.encode(:component_reply, %{enrol_id: enrolment.enrol_id, s: enrolment.seed})

        {:reply, reply}

      {:error, reason} ->
        {:refused, reason}
    end
  end

  # ------------------------------------------------------------------ 6.10

  defp serve(:site_component_request, _env, _bytes, _req, :plain), do: {:refused, :plain}

  # 6.2: "The same holds for a site's component on the TLS path: such a site uses the relay
  # path."
  defp serve(:site_component_request, _env, _bytes, _req, :unknown),
    do: {:refused, :unknown_kex}

  defp serve(:site_component_request, env, bytes, req, {:ok, kex}) do
    transact(fn ->
      site = lock(SiteRow, req.site_id)
      # 10.8: the certificate is one the record the centre holds lists. It keeps no other.
      cert = site && Centre.Registry.certificate(req.site_id, req.cert_id)
      {reply, site} = Site.component_request(env, bytes, req, site, cert, kex)
      store(if(site, do: [update: site], else: []))
      reply
    end)
  end

  defp serve(:site_activate_request, env, bytes, req, _carrier) do
    transact(fn ->
      site = lock(SiteRow, req.site_id)
      {reply, site} = Site.activate(env, bytes, req, site)
      store(if(site, do: [update: site], else: []))
      reply
    end)
  end

  # ------------------------------------------------------------------ 12.6: what a request asks for

  # Returns {req_type, status, response, account, CK_{n+1}, effects}.
  defp execute(_env, account, :malformed), do: {0, 4, nil, account, Device.ratchet(account), []}

  defp execute(_env, account, {:ping, _}), do: plain(0, 0, {:empty, %{}}, account)

  defp execute(env, account, {:add_component, fields}) do
    enrolment = lock(Enrolment, fields.enrol_id)

    {status, response, account, next_ck, effects} =
      Device.add_component(env, account, fields, enrolment)

    {1, status, response, account, next_ck, effects}
  end

  defp execute(env, account, {:ticket, fields}) do
    site = lock(SiteRow, fields.site_id)
    {status, response, account, site} = Ticket.issue(env, account, site, fields)

    {3, status, response, account, Device.ratchet(account),
     if(site, do: [update: site], else: [])}
  end

  defp execute(env, account, {:relay_site_component, fields}) do
    site = lock(SiteRow, fields.site_id)
    grant = site && Centre.Registry.grant(site.site_id, account.account_id)
    grants_from = site && Registration.grants_from(site)
    {status, response, site} = Site.relay(env, account, site, grant, grants_from)

    {4, status, response, account, Device.ratchet(account),
     if(site, do: [update: site], else: [])}
  end

  # 6.7: the old device hands the centre `t` for a new device to activate.
  defp execute(env, account, {:transfer, fields}) do
    held = lock(Enrolment, fields.enrol_id)
    {status, response, effects} = Device.transfer(env, account, fields, held)
    {5, status, response, account, Device.ratchet(account), effects}
  end

  # 6.5: a device may replace the commitment.
  defp execute(_env, account, {:rotate_revocation, fields}),
    do: plain(6, 0, {:empty, %{}}, %{account | revoke_commit: fields.revoke_commit})

  # 6.8: the account closes when this exchange commits. Its final response is kept 24 hours.
  defp execute(_env, account, {:retire, _}), do: plain(7, 0, {:empty, %{}}, account)

  # 12.6: a layer 5 structure, the same bytes the carrier serves to anyone.
  defp execute(_env, account, {:fetch, %{kind: kind, key: key}}) do
    case fetch(kind, key) do
      {:ok, data} when byte_size(data) <= @max_fetch ->
        plain(8, 0, {:fetch, %{data: data}}, account)

      # 12.6: "A fetch the centre cannot answer gets status 4: a key under which it holds
      # nothing, a kind it does not serve, or a structure too large."
      {:ok, _too_large} ->
        plain(8, 4, nil, account)

      {:error, status} ->
        plain(8, status, nil, account)
    end
  end

  # 10.8: an operator's device presents a grant. A grant the centre does not take is status 3.
  defp execute(env, account, {:present_grant, grant}) do
    site = lock(SiteRow, grant.site_id)

    case Centre.Registry.present_grant(env, site, account.account_id, grant) do
      :ok -> plain(9, 0, {:empty, %{}}, account)
      {:error, _reason} -> plain(9, 3, nil, account)
    end
  end

  # 6.8: "A request type a centre does not serve is answered with status 6, not served."
  # This centre takes no issue record: no account here is an introducer (10.9).
  defp execute(_env, account, {:issue, _}), do: plain(2, 6, nil, account)

  defp plain(req_type, status, response, account),
    do: {req_type, status, response, account, Device.ratchet(account), []}

  @doc """
  What a fetch returns (12.6): `{:ok, data}`, or `{:error, status}`.

  | Kind | Returns |
  | --- | --- |
  | 2 | An `OnlineKeyCert` the centre holds |
  | 3 | A `SiteAnswer` under the latest snapshot |
  | 4 | The `PolicyMessage` the centre holds |
  | 5 | A `SnapshotMessage`: the latest snapshot with its signatures |
  | 6 | The `ManifestMessage` for a version |

  The carrier serves the same bytes to a `GET` (profile, section 7.1).

  12.6: "A fetch the centre cannot answer gets status 4: a key under which it holds nothing,
  a kind it does not serve, or a structure too large. A centre that has no policy table yet
  answers a fetch of it with status 5. One that has no snapshot yet answers so to a fetch of a
  snapshot and of a site answer."

  | Fetch | Status |
  | --- | --- |
  | Kind 2, and the centre holds no such certificate | 4 |
  | Kind 6, and the centre holds no manifest of that version | 4 |
  | Kind 1, which this centre does not serve: it holds no issue record. Any kind outside the table. | 4 |
  | A key of the wrong length for its kind | 4 |
  | A structure larger than a response body holds | 4 |
  | Kind 4, and no policy table yet | 5 |
  | Kind 5, and no snapshot yet | 5 |
  | Kind 3, and no snapshot yet | 5 |
  """
  @spec fetch(integer, binary) :: {:ok, binary} | {:error, 4 | 5}
  def fetch(2, <<cert_id::binary-16>>), do: found(Centre.Registry.certificate_bytes(cert_id), 4)
  def fetch(3, <<site_id::binary-16>>), do: found(Centre.Layer5.site_answer(site_id), 5)
  def fetch(4, <<>>), do: found(Centre.Layer5.policy_message(), 5)
  def fetch(5, <<>>), do: found(Centre.Layer5.snapshot_message(), 5)
  def fetch(6, <<version::32>>), do: found(Centre.Layer5.manifest_message(version), 4)
  def fetch(_kind, _key), do: {:error, 4}

  defp found(nil, status), do: {:error, status}
  defp found(data, _status), do: {:ok, data}

  # ------------------------------------------------------------------ 6.5

  defp revoke(env, req) do
    transact(fn ->
      account = lock(Account, req.account_id)

      if req.centre_id == env.centre_id and account != nil and
           account.status in ["pending", "active"] and Device.revokes?(account, req.r) do
        close(env, account, "revoked")
      end

      :empty
    end)
  end

  # Closes an account in one of the three ways of 6.5. A retirement keeps the final response.
  #
  # 6.7: "A transfer nobody has finished dies with the account it came from. When the old
  # account closes, the centre deletes the unused transfer component, and any account made
  # from it that has made no exchange."
  defp close(env, account, status) do
    replace!(Device.closed(env, account, status, status == "retired"))

    Repo.delete_all(
      from e in Enrolment, where: e.source == ^account.account_id and e.state == "pending"
    )

    Repo.delete_all(
      from a in Account, where: a.source == ^account.account_id and a.status == "pending"
    )
  end

  # ------------------------------------------------------------------ 6.2: the network store

  @doc """
  Issues a network component (6.2): an `enrol_id` and a seed for a device that asked over a
  connection with key-exchange identifier `kex`.

  Unused network components wait in a store of fixed size, apart from every other pending
  component. When it is full, or when the centre has answered its share for the minute, the
  answer is a refusal. The component is recorded with channel 3 and expires after 600
  seconds.

  A device asks for one itself, over its own TLS connection (6.2). Nothing else issues one.
  """
  @spec issue_network_component(Env.t(), 0..15) :: {:ok, Enrolment.t()} | {:error, atom}
  def issue_network_component(env, kex) when kex in 0..15 do
    result =
      Repo.transaction(fn ->
        # One issuer at a time, so that the count below is the count.
        Repo.query!("SELECT pg_advisory_xact_lock(hashtext('centre.network_store'))")
        erase_expired_enrolments(env)

        waiting =
          Repo.aggregate(
            from(e in Enrolment, where: e.store == "network" and e.state == "pending"),
            :count
          )

        recent =
          Repo.aggregate(
            from(e in Enrolment, where: e.store == "network" and e.issued_at > ^(env.now - 60)),
            :count
          )

        cond do
          # 11.3: "Network components are suspended, for devices and sites."
          env.break ->
            Repo.rollback(:suspended)

          waiting >= env.network_store_size ->
            Repo.rollback(:store_full)

          recent >= env.network_per_minute ->
            Repo.rollback(:rate)

          true ->
            {:ok, component} =
              Device.pending_component(env, %{
                enrol_id: env.rand.(16),
                seed: env.rand.(32),
                store: "network",
                channel: 3,
                kex_bit: kex
              })

            # A duplicate identifier fails the insert, and the request is refused (5.7).
            Repo.insert!(component)
        end
      end)

    case result do
      {:ok, enrolment} -> {:ok, enrolment}
      {:error, reason} when is_atom(reason) -> {:error, reason}
      {:error, _} -> {:error, :store}
    end
  rescue
    _ in [Ecto.ConstraintError, Postgrex.Error, DBConnection.ConnectionError] -> {:error, :store}
  end

  @doc "Erases the seed of every pending component that has expired (6.2, 5.10)."
  def erase_expired_enrolments(env) do
    from(e in Enrolment, where: e.state == "pending" and e.expires_at < ^env.now)
    |> Repo.update_all(set: [state: "expired", seed: nil])
  end

  # ------------------------------------------------------------------ the transaction

  # Runs one step. The function returns the reply, which is returned only after the commit.
  defp transact(fun) do
    case Repo.transaction(fun) do
      {:ok, reply} -> reply
      {:error, _} -> {:refused, :store}
    end
  rescue
    _ in [
      Ecto.ConstraintError,
      Ecto.StaleEntryError,
      Postgrex.Error,
      DBConnection.ConnectionError
    ] ->
      {:refused, :store}
  end

  defp lock(schema, id) when is_binary(id) do
    [key] = schema.__schema__(:primary_key)
    Repo.one(from r in schema, where: field(r, ^key) == ^id, lock: "FOR UPDATE")
  end

  # Writes the rows of a step.
  defp store(effects) do
    Enum.each(effects, fn
      # A plain insert: a duplicate identifier raises, and the step is refused (5.7).
      {:insert, row} -> Repo.insert!(row)
      {:update, row} -> replace!(row)
      {:delete, row} -> Repo.delete!(row)
    end)
  end

  defp replace!(row), do: Centre.Registry.replace!(row)
end
