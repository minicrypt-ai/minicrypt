defmodule Centre.Sweeper do
  @moduledoc """
  Deletes, once a minute, what the draft says to delete and no request has come to delete.

  Every protocol step checks expiry itself, so nothing here is needed for a refusal to be
  right. It is needed for deletion to be on time: a key the draft says to delete is erased when
  its time comes, not when somebody next asks (section 5.10).

  | What | When | Section |
  | --- | --- | --- |
  | The seed of an unused device component | When it expires | 6.2 |
  | A pending account | After 24 hours | 6.4 |
  | A retired account's final response | After 24 hours | 6.8 |
  | A site's chain key and ticket key for an epoch | When the epoch ends | 6.10 |
  | `m` and `sk` of a later component | When its generation takes effect | 6.10 |
  | An unused site component, and the reply that holds its secret | After 3,600 seconds | 6.10 |
  | A nonce of a dated request | 600 seconds after the time the request names | 6.10 |
  | Rows of voided and expired components, which hold no secret | After 24 hours | |
  | The leaves of a snapshot | When it is seven days old and older than the newest one witnessed under the manifest held | 10.5 |

  The same tick publishes a snapshot when the last one is nearly an hour old (10.2). Before
  it does, it asks the witnesses what objections they hold to what the centre announces
  (10.7). After it, it asks them for their signatures on the snapshot (10.5).
  """
  use GenServer

  import Ecto.Query, only: [from: 2]

  alias Centre.Protocol.{Env, Site}
  alias Centre.Repo
  alias Centre.Store.{Account, Enrolment}
  alias Centre.Store.Site, as: SiteRow

  @every :timer.seconds(60)

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, name: __MODULE__)

  @impl true
  def init(_opts) do
    schedule()
    {:ok, nil}
  end

  @impl true
  def handle_info(:sweep, state) do
    try do
      env = Centre.Runtime.env()
      sweep(env)
      publish(env)
    rescue
      # The database may be away. The next minute tries again.
      _ in [Postgrex.Error, DBConnection.ConnectionError] -> :ok
    end

    schedule()
    {:noreply, state}
  end

  defp schedule, do: Process.send_after(self(), :sweep, @every)

  @doc """
  Publishes a snapshot if one is due, and asks the witnesses for what the centre lacks. A
  centre with no manifest or no snapshot key publishes nothing.

  10.7: "Before each snapshot a centre MUST ask every witness of the manifest it holds that
  it can reach for the objection it holds to each announcement the centre shows". So when a
  snapshot is due the witnesses are heard first, and the snapshot states what the centre
  holds after that.
  """
  def publish(%Env{} = env) do
    if Centre.Layer5.due?(env), do: Centre.Layer5.Witnesses.hear(env)
    Centre.Layer5.publish_if_due(env)
    Centre.Layer5.Witnesses.round()
    :ok
  end

  @doc "One pass, at the time of `env`."
  def sweep(%Env{} = env) do
    Centre.Service.erase_expired_enrolments(env)

    Repo.delete_all(
      from e in Enrolment,
        where: e.state in ["void", "expired"] and e.expires_at < ^(env.now - 86_400)
    )

    Repo.delete_all(
      from a in Account,
        where: a.status == "pending" and a.created_at < ^(env.now - Env.pending_account_life())
    )

    Repo.update_all(
      from(a in Account,
        where:
          a.status == "retired" and not is_nil(a.last_response) and
            a.closed_at < ^(env.now - Env.retired_response_life())
      ),
      set: [last_response: nil, last_request_hash: nil]
    )

    epoch = Env.epoch(env)

    due =
      Repo.all(
        from s in SiteRow,
          where: (not is_nil(s.sc) and s.epoch < ^epoch) or not is_nil(s.pending),
          select: s.site_id
      )

    for site_id <- due, do: sweep_site(env, site_id, epoch)
    Centre.Layer5.drop_old_leaves(env)
    :ok
  end

  # One site, in one transaction with the row locked: the same writer as every other step.
  defp sweep_site(env, site_id, epoch) do
    Repo.transaction(fn ->
      case Repo.one(from s in SiteRow, where: s.site_id == ^site_id, lock: "FOR UPDATE") do
        nil ->
          :ok

        site ->
          swept = env |> Site.expire(site) |> Site.step(epoch)
          seen = for {nonce, until} <- swept.seen, until > env.now, into: %{}, do: {nonce, until}
          swept = %{swept | seen: seen}

          if swept != site do
            site
            |> Ecto.Changeset.change(Map.take(swept, [:g, :epoch, :claim, :e_eff]))
            |> Ecto.Changeset.force_change(:sc, swept.sc)
            |> Ecto.Changeset.force_change(:change, swept.change)
            |> Ecto.Changeset.force_change(:pending, swept.pending)
            |> Ecto.Changeset.force_change(:last_tls, swept.last_tls)
            |> Ecto.Changeset.force_change(:seen, swept.seen)
            |> Repo.update!()
          end
      end
    end)
  end
end
