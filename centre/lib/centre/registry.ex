defmodule Centre.Registry do
  @moduledoc """
  The centre's registry of sites (section 10.7): what a `SiteRegistration` and a `Withdrawal`
  do, the certificates and the grants the centre keeps for a site, and the validation of a
  name over HTTPS.

  The rules are `Centre.Protocol.Registration`'s. This module runs each message as one
  transaction on the site's row, locked.

  **Validating a name.** The centre makes one `GET` of `https://` + name +
  `/.well-known/minicrypt` (profile, section 7.1) and reads the `SignedRecord` it returns. The
  name answers for an identity key if that record is for the same site, carries that key, and
  is signed by it. `Centre.Registry.Fetch` makes the request.

  The centre does not reply to a registration with anything that can be relied on. It says
  what it accepted in its next snapshot (12.11).
  """

  import Ecto.Query, only: [from: 2]

  alias Centre.Protocol.{Env, Registration}
  alias Centre.Repo
  alias Centre.Store.{SiteCert, SiteGrant}
  alias Centre.Store.Site, as: SiteRow
  alias Minicrypt.Core.Wire

  # The largest `SignedRecord`: a record with a name of 255 bytes and eight certificates.
  @max_signed_record 6 + 2 + 117 + 255 + 16 * 8 + 29_792 + 1 + 8 * 29_863

  @https 1

  # ------------------------------------------------------------------ 10.7: registration

  @doc """
  Handles a `SiteRegistration`. `:ok` if the centre took it, or `{:error, reason}`.

  The fetch of the site's own URL is made before the transaction, so that a slow site holds
  no row. The decision is made again under the lock.
  """
  @spec register(Env.t(), binary) :: :ok | {:error, atom}
  def register(%Env{} = env, bytes) do
    with {:ok, reg} <- Registration.read(bytes),
         :ok <- Registration.check(env, reg) do
      held = Repo.get(SiteRow, reg.record.site_id)

      validated =
        if Registration.validates?(held, reg) and not env.break,
          do: validate(reg.record),
          else: nil

      transact(fn ->
        site = lock(reg.record.site_id)

        case Registration.decide(env, site, reg, validated, announced(site, reg)) do
          {:new, site} ->
            Repo.insert!(site)
            keep_certificates(site, reg)

          {:update, site} ->
            replace!(site)
            keep_certificates(site, reg)

          {:same, site} ->
            keep_certificates(site, reg)

          {:announce, site} ->
            replace!(site)

          # 10.7: "A request for the key already announced changes nothing."
          {:unchanged, _site} ->
            :ok

          {:error, reason} ->
            Repo.rollback(reason)
        end
      end)
    end
  end

  # How many sites have a new key announced (10.7), for a request that announces one. Such
  # requests are counted one at a time, so that two at once cannot both take the last place
  # of the allowance. No test runs two at once: this lock is not exercised by one.
  defp announced(%SiteRow{}, %{purpose: 2}) do
    Repo.query!("SELECT pg_advisory_xact_lock(hashtext('centre.announcements'))")
    Repo.aggregate(from(s in SiteRow, where: not is_nil(s.announced)), :count)
  end

  defp announced(_site, _reg), do: 0

  # 10.7: "It keeps only certificates that the record lists."
  defp keep_certificates(site, reg) do
    Repo.delete_all(
      from c in SiteCert,
        where: c.site_id == ^site.site_id and c.cert_id not in ^reg.record.cert_ids
    )

    for %{cert_id: cert_id, fields: fields} <- reg.certificates do
      Repo.insert!(
        %SiteCert{
          site_id: site.site_id,
          cert_id: cert_id,
          sig_alg: fields.sig_alg,
          online_key: fields.online_key,
          not_before: fields.not_before,
          not_after: fields.not_after,
          certificate: ok!(Wire.encode(:online_key_cert, fields))
        },
        on_conflict: :nothing
      )
    end

    :ok
  end

  @doc """
  Validates a record's name against its identity key, over HTTPS. `%{method: 1}`, or `nil`.

  `config :centre, :validator` names a function of the record that stands in for the fetch.
  The model driver names one, because the model's sites serve no URL.
  """
  def validate(record) do
    case Application.get_env(:centre, :validator) do
      nil -> validate_over_https(record)
      validator -> validator.(record)
    end
  end

  defp validate_over_https(record) do
    with {:ok, body} <- Centre.Registry.Fetch.get(record.name, @max_signed_record),
         {:ok, answer} <- Registration.read_signed(body),
         true <- Registration.answers_for?(answer, record) do
      %{method: @https}
    else
      _ -> nil
    end
  end

  # ------------------------------------------------------------------ 10.7: withdrawal

  @doc """
  Handles a `Withdrawal`. `:ok` if the centre dropped the announcement it names.

  The statement has force by the identity key's signature, whoever hands it over: the owner
  at the centre's endpoint, or a witness that the centre asked what it holds (10.7).
  """
  @spec withdraw(Env.t(), binary) :: :ok | {:error, atom}
  def withdraw(%Env{}, bytes) do
    with {:ok, withdrawal} <- decode(:withdrawal, bytes) do
      transact(fn ->
        case Registration.withdraw(lock(withdrawal.site_id), withdrawal) do
          {:ok, site} -> replace!(site)
          {:error, reason} -> Repo.rollback(reason)
        end
      end)
    end
  end

  @doc """
  The `site_id` of every site that has a new identity key announced, in order. These are the
  sites a centre asks each witness about before a snapshot (10.7, "Asking the witnesses").
  """
  def announced do
    Repo.all(
      from s in SiteRow, where: not is_nil(s.announced), order_by: s.site_id, select: s.site_id
    )
  end

  @doc """
  What taking a new manifest at `now` does to every announcement (10.7, "A new manifest"):
  what is not yet due is marked to be announced again in the next snapshot, and what is due
  has had no call under the new manifest. Inside the caller's transaction.
  """
  def new_manifest(now) do
    for site <- Repo.all(from s in SiteRow, where: not is_nil(s.announced), lock: "FOR UPDATE") do
      replace!(Registration.new_manifest(site, now))
    end

    :ok
  end

  # ------------------------------------------------------------------ 10.8: certificates and grants

  @doc "The certificate a site's record lists under `cert_id`, if the centre holds it."
  def certificate(site_id, cert_id), do: Repo.get_by(SiteCert, site_id: site_id, cert_id: cert_id)

  @doc """
  The bytes of the `OnlineKeyCert` with this `cert_id`, as the centre serves them to anyone,
  or `nil`. A suspended site's certificate is served as any other (10.7).
  """
  def certificate_bytes(cert_id) do
    Repo.one(from c in SiteCert, where: c.cert_id == ^cert_id, select: c.certificate, limit: 1)
  end

  @doc "The grant the centre holds for an account and a site: `%{issued_at: _, not_after: _}`, or `nil`."
  def grant(site_id, account_id) do
    case Repo.get_by(SiteGrant, site_id: site_id, account_id: account_id) do
      nil -> nil
      row -> row.terms
    end
  end

  @doc """
  An operator's device presents a grant (10.8). Inside the caller's transaction, with the
  site's row locked. `:ok` and the grant is the one held for that account and site, or
  `{:error, reason}` and nothing changed.
  """
  def present_grant(env, site, account_id, grant) do
    with :ok <- Registration.grant(env, site, account_id, grant) do
      # "A centre holds one grant for an account and a site, the last one it accepted."
      Repo.insert!(
        %SiteGrant{
          site_id: site.site_id,
          account_id: account_id,
          terms: %{issued_at: grant.issued_at, not_after: grant.not_after}
        },
        on_conflict: {:replace, [:terms]},
        conflict_target: [:site_id, :account_id]
      )

      :ok
    end
  end

  @doc "Deletes what a replaced identity key leaves behind: certificates and grants (10.7)."
  def forget_owner(site_id) do
    Repo.delete_all(from c in SiteCert, where: c.site_id == ^site_id)
    Repo.delete_all(from g in SiteGrant, where: g.site_id == ^site_id)
    :ok
  end

  # ------------------------------------------------------------------ the operator of the centre

  @doc """
  Suspends a site (`status` 2), or ends its suspension (`status` 1). The next snapshot shows it
  (10.2).

  10.7: "A centre sets an entry to suspended, and back. This draft gives no rule for when it
  does." So this function is the operator's, and nothing in the centre calls it. What follows
  from a suspension, in the words of that paragraph, and where each part is:

  | While an entry is suspended | Where |
  | --- | --- |
  | "the centre issues no ticket for the site, which it answers with status 2" | `Centre.Protocol.Ticket.issue/4` |
  | "and no component" | `Centre.Protocol.Site.component_request/6` over TLS, and `granted?/4` for an operator |
  | "It takes no request signed under one of the site's online keys" | The same `component_request/6`: no other request is signed under one |
  | "and no grant for it" | `Centre.Protocol.Registration.grant/4` |
  | "The site's record, an announcement and a withdrawal are taken as before" | `Centre.Protocol.Registration.decide/4` and `withdraw/2` read no status |
  | "A component issued before the suspension is activated as before" | `Centre.Protocol.Site.activate/4` reads no status |
  | "the site's certificates are handed over as before: they are public" | `certificate_bytes/1` and `signed_record/1` here read no status |
  """
  def set_status(site_id, status) when status in [1, 2] do
    transact(fn ->
      case lock(site_id) do
        nil -> Repo.rollback(:unknown_site)
        site -> replace!(%{site | status: status})
      end
    end)
  end

  @doc """
  The `SignedRecord` the centre serves for a site it holds (12.11): the record, its signature
  and the certificates it lists, for a suspended site too (10.7).
  """
  def signed_record(%SiteRow{} = site) do
    certificates =
      Repo.all(
        from c in SiteCert,
          where: c.site_id == ^site.site_id,
          order_by: c.cert_id,
          select: c.certificate
      )

    %{
      SiteRecord: Registration.record(site),
      signature: site.record_sig,
      certificates: Enum.map(certificates, &ok!(Wire.decode(:online_key_cert, &1)))
    }
  end

  # ------------------------------------------------------------------ shared

  defp decode(structure, bytes) do
    case Wire.decode(structure, bytes) do
      {:ok, fields} -> {:ok, fields}
      {:error, _} -> {:error, :malformed}
    end
  end

  defp lock(site_id),
    do: Repo.one(from s in SiteRow, where: s.site_id == ^site_id, lock: "FOR UPDATE")

  defp transact(fun) do
    case Repo.transaction(fun) do
      {:ok, _} -> :ok
      {:error, reason} when is_atom(reason) -> {:error, reason}
      {:error, _} -> {:error, :store}
    end
  rescue
    _ in [
      Ecto.ConstraintError,
      Ecto.StaleEntryError,
      Postgrex.Error,
      DBConnection.ConnectionError
    ] ->
      {:error, :store}
  end

  @doc "Writes every column of a loaded row. A column set to nil is written as null."
  def replace!(%schema{} = row) do
    fields = schema.__schema__(:fields) -- schema.__schema__(:primary_key)

    fields
    |> Enum.reduce(Ecto.Changeset.change(row), fn field, changeset ->
      Ecto.Changeset.force_change(changeset, field, Map.fetch!(row, field))
    end)
    |> Repo.update!()
  end

  defp ok!({:ok, value}), do: value
end
