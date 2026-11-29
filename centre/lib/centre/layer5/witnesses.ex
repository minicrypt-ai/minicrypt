defmodule Centre.Layer5.Witnesses do
  @moduledoc """
  The centre's half of what passes between it and the witnesses (sections 10.5 to 10.7,
  profile sections 7.1 and 7.2).

  **Before a snapshot** the centre asks every witness of the manifest it holds that it can
  reach for the objection it holds for each site the centre has an announcement for, and
  takes each as the owner's `Withdrawal` (`hear/3`, 10.7 "Asking the witnesses"). An owner
  may have gone to the witnesses and not to the centre.

  **After a snapshot** the centre sends each witness of that manifest a `WitnessRequest` and
  takes back a `WitnessSignature` (`round/2`). It checks the signature before it keeps it
  (`Centre.Layer5.take_witness_signature/2`). A witness that refuses, or is out of reach,
  leaves nothing behind, and is asked again at the next round.

  A witness that was away for longer than the centre kept its leaves is first sent a request
  to catch up (`Centre.Layer5.witness_requests/2`).

  **After a change of manifest** a witness that has signed nothing for this centre under the
  manifest held is first sent a `WitnessStart`: the centre fetches the seals of the roster
  before, and `Centre.Layer5.witness_start/0` builds the message (10.6). Then it is asked to
  sign from the snapshot the start moves it to. The first signature it gives is on the
  newest snapshot, signed again under the new manifest. Where the centre can build no start,
  the witness is asked to start late, by catching up (10.6, "Starting late").

  Where a witness is reached is configuration: the manifest names no host (10.11).
  `config :centre, :witnesses` maps a `witness_id` to the URL of that witness's endpoint. For
  a change of manifest it names the witnesses of both rosters.

  This module is the asking side only. A witness is another program.
  """

  alias Centre.Layer5
  alias Centre.Protocol.Env
  alias Minicrypt.Core.Wire

  @media_type "application/vnd.minicrypt"

  # How long the centre goes on asking one witness before a snapshot, and how long it waits
  # for one answer, in milliseconds. A witness that takes longer is one the centre could not
  # reach: it "does not hold the snapshot up" (10.7). The two together are less than the
  # minute the sweeper keeps in hand, so that the hour between snapshots is never passed
  # (`Centre.Layer5.publish_if_due/2`).
  @ask_for 40_000
  @answer_within 5_000

  # ------------------------------------------------------------------ 10.7: asking the witnesses

  @doc """
  Asks every witness of the manifest held for the objection it holds for each site the centre
  has an announcement for, and takes each as the owner's withdrawal. The centre does this
  before each snapshot.

  10.7: "Before each snapshot a centre MUST ask every witness of the manifest it holds that
  it can reach for the objection it holds to each announcement the centre shows, and takes
  each as the owner's withdrawal".
  Profile, 7.1: "A centre fetches each witness's objection for every site it shows an
  announcement for, before each snapshot".

  `get` fetches a URL: `{:ok, body}`, `:none` for a witness that answered and holds nothing,
  or `{:error, reason}` for one that could not be reached. Returns, for each witness asked,
  `{witness_id, {:ok, taken}}` or `{witness_id, {:unreachable, taken}}`, where `taken` is how
  many announcements were dropped on what it held. `patience` is how long the centre goes on
  asking one witness, and how long it waits for one answer, in milliseconds.

  - The witnesses asked are those the manifest held names, and that the centre has an
    address for. No earlier roster is asked, and a centre that holds no manifest asks nobody.
  - The witnesses are asked side by side, each for one site after another.
  - A witness that cannot be reached is asked nothing more before this snapshot, and does
    not hold it up. What it had already answered is taken.
  - Nor does a slow one hold it up. A witness is asked about no further site once the time
    for asking it is spent, and one that is still silent a single answer's time after that
    is left unanswered: what it had answered is not known, and nothing of it is taken.
  - Nor does one that cannot be asked at all: where the asking itself fails, the witness is
    one the centre could not reach.
  - The answer is a `WitnessWithdrawal`. The centre takes the `Withdrawal` in it as it takes
    one sent to its own endpoint: it has force by the identity key's signature, and the
    centre drops the announcement it names and no other (`Centre.Registry.withdraw/2`).
    An answer that is no `WitnessWithdrawal` is silence (profile, 7.1).
  """
  def hear(%Env{} = env, get \\ &get/1, {ask_for, answer_within} \\ {@ask_for, @answer_within}) do
    witnesses = named(Layer5.manifest())

    case Centre.Registry.announced() do
      [] ->
        []

      site_ids ->
        until = System.monotonic_time(:millisecond) + ask_for

        witnesses
        |> Enum.map(fn {_id, url} ->
          Task.async(fn -> objections(url, env.centre_id, site_ids, get, until) end)
        end)
        |> Task.yield_many(ask_for + answer_within)
        |> Enum.zip(witnesses)
        |> Enum.map(fn {{task, result}, {witness_id, _url}} ->
          case result do
            {:ok, {reached, held}} ->
              {witness_id, {reached, taken(env, held)}}

            _ ->
              Task.shutdown(task, :brutal_kill)
              {witness_id, {:unreachable, 0}}
          end
        end)
    end
  end

  # The witnesses a manifest names that the centre has an address for, in order.
  defp named(nil), do: []

  defp named(manifest) do
    for {witness_id, url} <- Enum.sort(Application.get_env(:centre, :witnesses, %{})),
        Layer5.Reader.witness(manifest.fields, witness_id) != nil,
        do: {witness_id, url}
  end

  # What one witness holds for these sites: `{:ok | :unreachable, [Withdrawal]}`.
  defp objections(url, centre_id, site_ids, get, until) do
    Enum.reduce_while(site_ids, {:ok, []}, fn site_id, {:ok, held} ->
      if System.monotonic_time(:millisecond) > until do
        {:halt, {:unreachable, held}}
      else
        case asked(get, objection_url(url, centre_id, site_id)) do
          {:ok, body} -> {:cont, {:ok, held ++ withdrawal(body)}}
          :none -> {:cont, {:ok, held}}
          {:error, _} -> {:halt, {:unreachable, held}}
        end
      end
    end)
  end

  # One question to one witness. Whatever goes wrong in the asking, the centre did not reach
  # it: an address that is no address stops no snapshot.
  defp asked(get, url) do
    get.(url)
  catch
    # An error, an exit or a throw.
    _, _ -> {:error, :unreachable}
  end

  @doc """
  Where a witness serves the objection it holds for a site at a centre (profile, 7.1):
  `/witness/` + `centre_id`, in decimal, + `/objection/` + `site_id`, 32 lower-case hex
  digits, below the witness's endpoint.
  """
  def objection_url(url, centre_id, <<site_id::binary-16>>) do
    "#{String.trim_trailing(url, "/")}/witness/#{centre_id}/objection/#{Base.encode16(site_id, case: :lower)}"
  end

  # The `Withdrawal` of a `WitnessWithdrawal`, as its own bytes. The `centre_id` beside it is
  # not under the owner's signature, and says nothing the centre acts on.
  defp withdrawal(body) do
    with {:ok, %{Withdrawal: withdrawal}} <- Wire.decode(:witness_withdrawal, body),
         {:ok, bytes} <- Wire.encode(:withdrawal, withdrawal) do
      [bytes]
    else
      _ -> []
    end
  end

  defp taken(env, held), do: Enum.count(held, &(Centre.Registry.withdraw(env, &1) == :ok))

  # ------------------------------------------------------------------ 10.5, 10.6: the round

  @doc """
  One round: asks every witness of the manifest held, of those the centre has an address for,
  whose signature on the latest snapshot it does not hold under that manifest. Returns `{witness_id, outcome}` for each one
  asked. `post` sends a request body to a URL and returns `{:ok, body}` or `{:error, reason}`.
  `get` fetches a URL, as in `hear/3`.
  """
  def round(post \\ &post/2, get \\ &get/1) do
    with %{seq: seq} <- Layer5.latest(),
         %{} = manifest <- Layer5.manifest() do
      asked =
        for {witness_id, url} <- named(manifest),
            not Layer5.holds_signature?(seq, witness_id, manifest.version),
            do: {witness_id, url}

      # A witness that has signed nothing under this manifest may not have started this
      # centre under it (10.6).
      new = Enum.reject(asked, fn {id, _url} -> Layer5.signed_under?(id, manifest.version) end)
      start = if new != [], do: start(manifest, get)

      for {witness_id, url} <- asked do
        start = if {witness_id, url} in new, do: start
        {witness_id, ask(witness_id, url, seq, start, post)}
      end
    else
      nil -> []
    end
  end

  # What a witness that has not started this centre is sent first: `{:start, bytes, base}`,
  # `:late` where the roster before has something to hand over and the centre cannot build
  # the start, or `nil` where a witness starts at once.
  defp start(manifest, get) do
    with {:ok, _held, before} <- Layer5.rosters() do
      fetch_seals(manifest, before, get)

      case Layer5.witness_start() do
        {:ok, bytes, base} -> {:start, bytes, base}
        {:error, _} -> :late
      end
    else
      _ -> nil
    end
  end

  # Profile, 7.2: "A witness's seals for a new manifest are fetched with a `GET` of
  # `/witness/` + `centre_id` + `/seal/` + the new manifest's version. The body is one
  # `WitnessSeal`." Each witness of the roster before is asked until the centre holds its seal.
  defp fetch_seals(manifest, before, get) do
    held = for {witness_id, _seal} <- Layer5.seals(manifest.version), do: witness_id

    for {witness_id, url} <- Application.get_env(:centre, :witnesses, %{}),
        Layer5.Reader.witness(before.fields, witness_id) != nil,
        witness_id not in held do
      with {:ok, body} <- get.(seal_url(url, Centre.Runtime.centre_id(), manifest.version)) do
        Layer5.take_seal(body)
      end
    end
  end

  @doc "Where a witness serves its seal for a centre, addressed to a manifest (profile, 7.2)."
  def seal_url(url, centre_id, manifest_version),
    do: "#{String.trim_trailing(url, "/")}/witness/#{centre_id}/seal/#{manifest_version}"

  defp ask(witness_id, url, seq, start, post) do
    signed = Layer5.last_signed(witness_id)

    # 10.6: a witness whose own last snapshot is older than the base is moved to the base,
    # and "from there it checks every step to the first snapshot it signs".
    {sent, from, late} =
      case start do
        {:start, bytes, base} -> {sent(bytes, url, post), max(signed, base), :started}
        :late -> {:ok, signed, :late}
        nil -> {:ok, signed, :started}
      end

    # Every snapshot the witness has not signed goes with the request. A witness asked again
    # for the one it last signed, under a new manifest, is sent that one alone.
    since = min(from, seq - 1)

    with :ok <- sent do
      case Layer5.witness_requests(since, late) do
        # The witness missed a snapshot whose leaves are dropped, or has not started and
        # cannot be handed a start, and the centre holds none it could catch up to.
        nil ->
          {:error, :needs_a_start}

        {catch_up, sign} ->
          with :ok <- sent(catch_up, url, post),
               {:ok, body} <- post.(url, sign) do
            Layer5.take_witness_signature(seq, body)
          end
      end
    end
  end

  defp sent(nil, _url, _post), do: :ok

  # The answer to a `WitnessStart` and to a request to catch up is empty, or `Refused`
  # (profile, 7.2). A witness that started or caught up at an earlier round refuses the same
  # message now, and can sign all the same. So the request to sign follows either answer,
  # and the signature says what came of both.
  defp sent(message, url, post) do
    with {:ok, _answer} <- post.(url, message), do: :ok
  end

  # ------------------------------------------------------------------ the connection

  @doc "Sends one message to a witness's endpoint (profile, section 3)."
  def post(url, body) do
    request =
      Req.new(
        url: url,
        headers: [{"content-type", @media_type}],
        body: body,
        redirect: false,
        retry: false,
        decode_body: false,
        compressed: false,
        receive_timeout: 30_000
      )

    case Req.post(request) do
      {:ok, %Req.Response{status: 200, body: body}} when is_binary(body) -> {:ok, body}
      {:ok, %Req.Response{}} -> {:error, :status}
      {:error, _} -> {:error, :unreachable}
    end
  end

  @doc """
  Fetches what a witness serves at a URL (profile, 7.1): `{:ok, body}`, `:none`, or
  `{:error, :unreachable}`. "The answer is status 200 with the structure as the body, or
  status 404 with an empty body." A witness that answers anything else has answered, and
  said nothing. The answer is not cached, and nothing particular to the centre is sent.
  """
  def get(url) do
    request =
      Req.new(
        url: url,
        headers: [{"accept", @media_type}, {"cache-control", "no-cache"}],
        redirect: false,
        retry: false,
        decode_body: false,
        compressed: false,
        receive_timeout: @answer_within
      )

    case Req.get(request) do
      {:ok, %Req.Response{status: 200, body: body}} when is_binary(body) -> {:ok, body}
      {:ok, %Req.Response{}} -> :none
      {:error, _} -> {:error, :unreachable}
    end
  end
end
