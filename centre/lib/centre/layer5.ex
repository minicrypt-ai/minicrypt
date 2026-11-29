defmodule Centre.Layer5 do
  @moduledoc """
  The centre's own part of layer 5 (section 10): the manifest and the policy table it holds,
  its snapshots, what it answers when asked for a site, and its half of a witness's round.

  **Governance's objects.** The manifest and the policy table are governance's. The centre
  starts from a manifest it is given out of band (`pin_manifest/1`), takes the next manifest
  and a newer table by the rules of a reader (`learn_manifest/2`, `learn_policy/1`, 10.3), and
  serves the messages as it was given them, byte for byte.

  **Snapshots.** `publish/1` states the registry as it is now: every site's entry as a leaf,
  between the two fixed leaves, under a root (10.4). The snapshot is numbered one above the
  one before, names its hash, and is signed by the centre's snapshot key (10.2). The leaves
  are kept with it, so that a proof and a `WitnessRequest` are made from what was signed.

  **An announced identity key.** `publish/1` gives an announcement its date, shows it once
  more past that date, and makes the change only in the first snapshot after a quorum of the
  roster of the manifest held has signed that last call under that manifest. A call that
  has stood for 3,600 seconds and found no quorum, and whatever was not yet due when the
  centre took a new manifest, is announced again with a date seven days on (10.7). The rules are
  `Centre.Protocol.Registration.at_snapshot/3`.

  **What is kept.** Every snapshot and the signatures on it, for good. The leaves of every
  snapshot of the last seven days, and of every snapshot from the newest one witnessed under
  the manifest held onward. Until one is witnessed under that manifest, from the newest one
  witnessed under the manifest before. `drop_old_leaves/1` drops the leaves older than both
  (10.5).

  **Witnesses.** `witness_request/2` builds what the centre sends a witness, and
  `take_witness_signature/2` checks what comes back. A `SnapshotMessage` carries the
  signatures the centre holds that were made under the manifest it now holds (10.3).

  **A change of witnesses.** `take_seal/1` keeps a `WitnessSeal` of the roster before, checked
  as a witness of the new roster checks it, and `witness_start/0` builds the `WitnessStart`
  that hands a witness of the new roster what it needs to start this centre (10.6, 12.11).
  """

  import Ecto.Query, only: [from: 2]

  alias Centre.Layer5.{Keys, Reader}
  alias Centre.Protocol.{Env, Registration}
  alias Centre.Repo
  alias Centre.Store.{Manifest, PolicyTable, Snapshot, WitnessSeal, WitnessSignature}
  alias Centre.Store.Site, as: SiteRow
  alias Minicrypt.Core.{Layer5, Wire}

  @zero64 <<0::512>>
  @sites 1

  # ------------------------------------------------------------------ 10.3: the manifest

  @doc "The manifest the centre holds, as `Centre.Layer5.Reader` reads one, or `nil`."
  def manifest do
    case Repo.one(from m in Manifest, order_by: [desc: m.version], limit: 1) do
      nil -> nil
      row -> held(row)
    end
  end

  @doc "The `ManifestMessage` for a version, or `nil` (fetch kind 6)."
  def manifest_message(version) when is_integer(version) do
    Repo.one(from m in Manifest, where: m.version == ^version, select: m.message)
  end

  @doc """
  Gives a centre that holds no manifest its first one. A reader starts from a manifest it was
  given out of band (10.3), and so does a centre. The signatures beside it are not checked:
  "the signatures beside a manifest a reader begins from prove nothing". Its form is: a
  manifest numbered 1 that names one before it, or one numbered higher that names none, is
  refused.
  """
  def pin_manifest(message) do
    with {:ok, new} <- Reader.manifest(message),
         :ok <- Reader.first_manifest(new) do
      transact(fn ->
        lock()
        if Repo.exists?(Manifest), do: Repo.rollback(:held)
        Repo.insert!(row(Manifest, new))
      end)
    end
  end

  @doc """
  Takes the next manifest, by the rules of a reader (10.3, 10.10), at the time `now`.

  10.7, "A new manifest": "A centre that takes a new manifest announces again, in its next
  snapshot, whatever has a date later than its clock. What has a date at or before its clock
  keeps it: the centre calls once more under the new manifest". Every witness counts from
  its first signature under the new manifest (10.5), so in the transaction that takes the
  manifest each announcement is marked for that next snapshot
  (`Centre.Protocol.Registration.new_manifest/2`).
  """
  def learn_manifest(message, now \\ Centre.Runtime.now()) do
    with {:ok, new} <- Reader.manifest(message) do
      transact(fn ->
        lock()

        with %{} = held <- manifest() || {:error, :no_manifest},
             :ok <- Reader.next_manifest(held, new) do
          Repo.insert!(row(Manifest, new))
          Centre.Registry.new_manifest(now)
        else
          {:error, reason} -> Repo.rollback(reason)
        end
      end)
    end
  end

  # ------------------------------------------------------------------ 10.3: the policy table

  @doc "The policy table the centre holds, or `nil`."
  def policy do
    case Repo.one(from p in PolicyTable, order_by: [desc: p.version], limit: 1) do
      nil -> nil
      row -> held(row)
    end
  end

  @doc "The `PolicyMessage` the centre holds, or `nil` (fetch kind 4)."
  def policy_message do
    Repo.one(from p in PolicyTable, order_by: [desc: p.version], limit: 1, select: p.message)
  end

  @doc "Takes a newer policy table, by the rules of a reader (10.3)."
  def learn_policy(message) do
    with {:ok, new} <- Reader.policy(message) do
      transact(fn ->
        lock()

        with %{} = manifest <- manifest() || {:error, :no_manifest},
             :ok <- Reader.next_policy(manifest, policy(), new) do
          Repo.insert!(row(PolicyTable, new))
        else
          {:error, reason} -> Repo.rollback(reason)
        end
      end)
    end
  end

  @doc """
  What the policy table held tells every step of the protocol: its version, which a ticket
  states (7.3), and whether a break is declared (11.3).

  "A break is declared when the policy table sets bit 0 of its `flags`" (11.1, 12.10). Its
  `kex_trusted` says which key exchanges are still trusted, and declares nothing.
  """
  @spec inform(Env.t()) :: Env.t()
  def inform(%Env{} = env) do
    case Repo.one(from p in PolicyTable, order_by: [desc: p.version], limit: 1, select: p.fields) do
      nil -> env
      fields -> %{env | policy_version: fields.version, break: Bitwise.band(fields.flags, 1) == 1}
    end
  end

  # ------------------------------------------------------------------ 10.2: a snapshot

  @doc """
  Publishes a snapshot at the time of `env`: `{:ok, seq}`, or `{:error, reason}`.

  It states everything the centre had accepted when it was made, and nothing after (10.2). In
  one transaction, with every site's row locked, and read only as far as a leaf needs it:

  1. An announcement that no snapshot has shown gets its date, seven days after this one.
  2. An announcement that was not yet due when the centre took a new manifest is announced
     again: the same request, with a date seven days after this snapshot.
  3. An announcement whose date has come is dropped while a break is declared. Past its date
     it is shown once more, the last call. In the first snapshot after a quorum of the roster
     of the manifest held has signed a call under that manifest, the change is made. A call
     stands for 3,600 seconds: a snapshot made sooner shows the announcement as it was, and
     the first one dated that long after the call announces the request again (10.7).
  4. The leaves are the sites' entries in order of `site_id`, between the two fixed leaves.
  5. The snapshot is numbered one above the one before, dated later, and names its hash.

  The centre publishes only under a manifest that names it with the snapshot key it holds:
  no reader could accept anything else (10.3, rule 3).
  """
  @spec publish(Env.t()) :: {:ok, pos_integer} | {:error, atom}
  def publish(%Env{} = env) do
    key = Keys.snapshot_key()

    result =
      Repo.transaction(fn ->
        lock()
        manifest = manifest()
        last = Repo.one(from s in Snapshot, order_by: [desc: s.seq], limit: 1)

        cond do
          key == nil -> Repo.rollback(:no_key)
          manifest == nil -> Repo.rollback(:no_manifest)
          not named?(manifest, env.centre_id, key) -> Repo.rollback(:not_named)
          # 10.2: "Each is dated later than the one before".
          last != nil and env.now <= last.time -> Repo.rollback(:not_later)
          true -> :ok
        end

        seq = if(last, do: last.seq + 1, else: 1)

        leaves =
          [ok!(Layer5.first_leaf())] ++
            site_leaves(env, manifest) ++ [ok!(Layer5.last_leaf())]

        policy = policy()

        fields = %{
          centre_id: env.centre_id,
          seq: seq,
          time: env.now,
          prev: if(last, do: last.hash, else: @zero64),
          root: ok!(Layer5.leaves_root(leaves)),
          n: length(leaves),
          manifest_version: manifest.version,
          manifest_hash: manifest.hash,
          # 12.10: "A centre that held no policy table writes `policy_version` 0 and a
          # `policy_hash` of zero bytes."
          policy_version: if(policy, do: policy.version, else: 0),
          policy_hash: if(policy, do: policy.hash, else: @zero64)
        }

        signature = Keys.sign(key.signing_key, ok!(Layer5.signed_message(:snapshot, fields)))

        Repo.insert!(%Snapshot{
          seq: fields.seq,
          time: fields.time,
          snapshot: ok!(Wire.encode(:snapshot, fields)),
          signature: signature,
          leaves: ok!(Wire.encode(:leaves, leaves)),
          hash: ok!(Layer5.hash(:snapshot, fields)),
          manifest_version: fields.manifest_version
        })

        fields.seq
      end)

    case result do
      {:ok, seq} -> {:ok, seq}
      {:error, reason} when is_atom(reason) -> {:error, reason}
      {:error, _} -> {:error, :store}
    end
  end

  @doc """
  Publishes a snapshot if none has been published for an hour (10.2: "at least once an hour").
  The sweeper calls this each minute, a little early so that the hour is never passed.
  """
  def publish_if_due(%Env{} = env, margin \\ 120) do
    if due?(env, margin), do: publish(env), else: {:ok, :not_due}
  end

  @doc "Whether a snapshot is due at the time of `env`: none yet, or the last is nearly an hour old."
  def due?(%Env{} = env, margin \\ 120) do
    last = Repo.one(from s in Snapshot, select: max(s.time))

    last == nil or env.now >= last + Env.snapshot_every() - margin
  end

  defp named?(manifest, centre_id, key) do
    case Reader.centre(manifest.fields, centre_id) do
      nil -> false
      centre -> centre.key == key.public_key
    end
  end

  # The columns of a site's row that its entry is made of (12.10).
  @leaf_columns [
    :site_id,
    :status,
    :record_version,
    :record,
    :identity_hash,
    :validated_at,
    :method,
    :accepted
  ]

  # Every site's leaf, in order of `site_id`, with every row locked.
  #
  # A row is some 30 kB: the signature on its record, and the site's keys at this centre. A
  # leaf needs none of that, so only the columns above are read. A site with a new key
  # announced is read whole, one at a time: this snapshot may date its announcement or put
  # the record under the new key in the old one's place.
  defp site_leaves(env, manifest) do
    Repo.all(
      from s in SiteRow,
        order_by: s.site_id,
        lock: "FOR UPDATE",
        select: {struct(s, ^@leaf_columns), not is_nil(s.announced)}
    )
    |> Enum.map(fn {site, announced?} ->
      site =
        if announced?,
          do: at_snapshot(env, Repo.get!(SiteRow, site.site_id), manifest),
          else: site

      %{registry: @sites, key: site.site_id, value: entry_bytes(site)}
    end)
  end

  # What this snapshot does to a site's announcement (10.7), written to the row.
  defp at_snapshot(env, site, manifest) do
    case Registration.at_snapshot(env, site, &called?(&1, manifest)) do
      {:none, site} ->
        site

      {:replaced, site} ->
        Centre.Registry.forget_owner(site.site_id)
        Centre.Registry.replace!(site)

      {_shown_called_again_or_dropped, site} ->
        Centre.Registry.replace!(site)
    end
  end

  # Whether an announcement has had its last call answered (10.7): a quorum of the roster of
  # the manifest held has signed, under that manifest, a snapshot that is dated later than
  # the announcement's date and shows it. While the announcement stands under this date,
  # every snapshot dated later than the date shows it: the date is seven days after the first
  # snapshot that showed it. Signatures made under any other manifest do not count: a roster
  # that has gone signs no change, and the one that follows may not stand where it stood.
  #
  # Under a manifest that names no witness there is nobody to call, and the change is made
  # at its date.
  defp called?(_announced, %{fields: %{quorum: 0}}), do: true

  defp called?(announced, manifest) do
    Repo.all(
      from w in WitnessSignature,
        join: s in Snapshot,
        on: s.seq == w.seq,
        where: w.manifest_version == ^manifest.version and s.time > ^announced.from,
        group_by: w.seq,
        having: count(w.witness_id) >= ^manifest.fields.quorum,
        limit: 1,
        select: w.seq
    ) != []
  end

  defp entry_bytes(site), do: ok!(Wire.encode(:site_entry, Registration.entry(site)))

  # ------------------------------------------------------------------ what the centre serves

  @doc "The latest snapshot's row, or `nil`."
  def latest, do: Repo.one(from s in Snapshot, order_by: [desc: s.seq], limit: 1)

  @doc """
  A `SnapshotMessage`: the latest snapshot, the centre's signature, and the witness signatures
  the centre holds (12.11, fetch kind 5). `nil` before the first snapshot.

  Only signatures made under the manifest the centre now holds are sent: a signature made
  under any other manifest is not counted (10.3).
  """
  def snapshot_message do
    with %Snapshot{} = snapshot <- latest() do
      ok!(Wire.encode(:snapshot_message, %{ShownSnapshot: shown(snapshot, manifest(), false)}))
    end
  end

  defp shown(snapshot, manifest, leaves?) do
    shown = %{
      Snapshot: ok!(Wire.decode(:snapshot, snapshot.snapshot)),
      # Bit 0: the centre's signature is present. Bit 1: the leaves are.
      flags: if(leaves?, do: 3, else: 1),
      signature: snapshot.signature,
      witness_signatures: witness_signatures(snapshot.seq, manifest)
    }

    if leaves?,
      do: Map.put(shown, :Leaves, ok!(Wire.decode(:leaves, snapshot.leaves))),
      else: shown
  end

  defp witness_signatures(_seq, nil), do: []

  defp witness_signatures(seq, manifest) do
    Repo.all(
      from w in WitnessSignature,
        where: w.seq == ^seq and w.manifest_version == ^manifest.version,
        order_by: w.witness_id,
        select: %{witness_id: w.witness_id, signature: w.signature}
    )
  end

  @doc """
  A `SiteAnswer` under the latest snapshot (12.11, fetch kind 3). `nil` before the first.

  For a site in that snapshot: its leaf with its path, and the record the centre holds. For
  any other `site_id`: the two leaves either side of where it would be, and no record. A site
  registered since the snapshot is not in it, and is answered as absent until the next.
  """
  def site_answer(<<site_id::binary-16>>) do
    with %Snapshot{} = snapshot <- latest() do
      leaves = ok!(Wire.decode(:leaves, snapshot.leaves))
      fields = ok!(Wire.decode(:snapshot, snapshot.snapshot))
      at = Enum.find_index(leaves, &({&1.registry, &1.key} >= {@sites, site_id}))
      present? = match?(%{registry: @sites, key: ^site_id}, Enum.at(leaves, at))
      site = if present?, do: Repo.get(SiteRow, site_id)

      answer = %{centre_id: fields.centre_id, seq: fields.seq}

      answer =
        if site != nil do
          Map.merge(answer, %{
            present: 1,
            SignedRecord: Centre.Registry.signed_record(site),
            Proof: %{leaves: [ok!(Layer5.proof_leaf(leaves, at))]}
          })
        else
          Map.merge(answer, %{
            present: 0,
            Proof: %{
              leaves: [ok!(Layer5.proof_leaf(leaves, at - 1)), ok!(Layer5.proof_leaf(leaves, at))]
            }
          })
        end

      ok!(Wire.encode(:site_answer, answer))
    end
  end

  @doc """
  A site's entry in the latest snapshot, for the web page: `{%{seq: _, time: _}, entry}`, with
  `nil` for the entry of a site that snapshot does not hold. `nil` before the first snapshot.
  """
  def entry(<<site_id::binary-16>>) do
    with %Snapshot{} = snapshot <- latest() do
      leaf =
        ok!(Wire.decode(:leaves, snapshot.leaves))
        |> Enum.find(&match?(%{registry: @sites, key: ^site_id}, &1))

      {%{seq: snapshot.seq, time: snapshot.time},
       leaf && ok!(Wire.decode(:site_entry, leaf.value))}
    end
  end

  # ------------------------------------------------------------------ 10.5: the centre's half of a witness's round

  @doc """
  A `WitnessRequest` to sign (12.11), or `nil` if there is nothing to ask about.

  `witness_request(1, since)` asks a witness to sign the latest snapshot. `since` is the number
  of the last snapshot that witness signed. Every snapshot after it goes with the request, in
  order, each with the centre's signature and its leaves: the witness checks each one it
  missed against the one before (10.5).

  It is not built from a snapshot whose leaves the centre has dropped: the answer is `nil`.
  """
  def witness_request(1, since) when is_integer(since) do
    manifest = manifest()

    case Repo.all(from s in Snapshot, where: s.seq > ^since, order_by: s.seq) do
      [] ->
        nil

      snapshots ->
        if Enum.all?(snapshots, &(&1.leaves != nil)),
          do: request(1, Enum.map(snapshots, &shown(&1, manifest, true)))
    end
  end

  @doc """
  A `WitnessRequest` that asks a witness to take snapshot `seq` as its starting point after an
  absence (10.5, "Catching up"), or `nil`. `since` is the last snapshot that witness signed.

  The snapshot comes last, with its leaves and the witness signatures the centre holds for it
  under the manifest it now holds. Before it come the snapshots between `since` and it, as
  their 292 bytes and nothing else: "the witness checks the chain" (12.11), and each names the
  hash of the one before.

  It is not built for a snapshot whose leaves the centre has dropped.
  """
  def witness_request(2, since, seq) when is_integer(since) and is_integer(seq) do
    with %Snapshot{leaves: leaves} = snapshot when leaves != nil <- Repo.get(Snapshot, seq) do
      between =
        Repo.all(
          from s in Snapshot,
            where: s.seq > ^since and s.seq < ^seq,
            order_by: s.seq,
            select: s.snapshot
        )

      # 12.11: the count of a request is at most 65,535.
      if length(between) < 0xFFFF,
        do: request(2, Enum.map(between, &bare/1) ++ [shown(snapshot, manifest(), true)])
    else
      _ -> nil
    end
  end

  # A snapshot as its 292 bytes alone: no signature and no leaves.
  defp bare(bytes),
    do: %{Snapshot: ok!(Wire.decode(:snapshot, bytes)), flags: 0, witness_signatures: []}

  @doc """
  What the centre sends a witness that last signed snapshot `since`: `{catch_up, sign}`, two
  `WitnessRequest`s to send in that order, where `catch_up` is `nil` for most. `nil` if the
  centre has nothing it can send.

  10.5: "A witness that was away checks every snapshot it missed, each with its leaves. One
  that was away for longer than the leaves were kept catches up to the newest witnessed
  snapshot, and counts its seven days again."

  So a witness whose missed snapshots all have their leaves is asked to sign, as before. One
  that missed a snapshot whose leaves are dropped is first asked to catch up, to the newest
  snapshot that a quorum signed under the manifest the centre now holds: a witness takes no
  other (10.5, "Catching up"). Then it is asked to sign from there. If that snapshot has
  lost its leaves too, or there is none, nothing is sent.

  With `:late` the witness is one that has not started this centre under the manifest held,
  and that the centre cannot hand a `WitnessStart`. 10.6, "Starting late": "A witness that
  comes up later than that, or was never handed a `WitnessStart`, starts a centre by catching
  up to a snapshot that a quorum of its own roster signed under the manifest it holds". So it
  is asked to catch up whatever it missed. While no snapshot is signed by a quorum under that
  manifest there is none to catch up to, and the witness is asked to sign as any other is:
  one that was handed a start by another road signs, and one that was not refuses.
  """
  def witness_requests(since, start \\ :started) when is_integer(since) do
    latest = Repo.one(from s in Snapshot, select: max(s.seq))
    # Every snapshot above this number has its leaves.
    dropped = Repo.one(from s in Snapshot, where: is_nil(s.leaves), select: max(s.seq)) || 0

    cond do
      latest == nil ->
        nil

      since >= dropped and start != :late ->
        pair(nil, witness_request(1, since))

      true ->
        # Neither request is built from a snapshot that has lost its leaves, so a snapshot
        # to catch up to that is older than a dropped one gives nothing here. After a
        # catch-up to the latest snapshot there is none after it to sign, and the witness is
        # asked to sign that one (10.5, "Signing again").
        with seq when is_integer(seq) <- newest_signed_under(manifest()),
             catch_up when is_binary(catch_up) <- witness_request(2, since, seq) do
          pair(catch_up, witness_request(1, min(seq, latest - 1)))
        else
          _ -> if start == :late, do: pair(nil, witness_request(1, since))
        end
    end
  end

  defp pair(_catch_up, nil), do: nil
  defp pair(catch_up, sign), do: {catch_up, sign}

  defp request(ask, snapshots),
    do: ok!(Wire.encode(:witness_request, %{ask: ask, snapshots: snapshots}))

  @doc "The number of the last snapshot for which the centre holds this witness's signature, or 0."
  def last_signed(witness_id) do
    Repo.one(from w in WitnessSignature, where: w.witness_id == ^witness_id, select: max(w.seq)) ||
      0
  end

  @doc "Whether the centre holds any signature of a witness made under a manifest."
  def signed_under?(witness_id, manifest_version) do
    Repo.exists?(
      from w in WitnessSignature,
        where: w.witness_id == ^witness_id and w.manifest_version == ^manifest_version
    )
  end

  @doc "Whether the centre holds a witness's signature on a snapshot, made under a manifest."
  def holds_signature?(seq, witness_id, manifest_version) do
    Repo.exists?(
      from w in WitnessSignature,
        where:
          w.seq == ^seq and w.witness_id == ^witness_id and
            w.manifest_version == ^manifest_version
    )
  end

  @doc """
  Takes back a `WitnessSignature` on snapshot `seq`: `:ok`, or `{:error, reason}`.

  The centre keeps a signature only if the manifest it holds names that witness, and the
  witness's key signed the hash of that manifest followed by the snapshot (10.5, 12.10). It is
  kept with the version of the manifest it was checked under.
  """
  def take_witness_signature(seq, bytes) do
    with {:ok, %{witness_id: witness_id, signature: signature}} <-
           decode(:witness_signature, bytes),
         %{} = manifest <- manifest() || {:error, :no_manifest},
         %Snapshot{} = snapshot <- Repo.get(Snapshot, seq) || {:error, :no_snapshot},
         %{key: key} <- Reader.witness(manifest.fields, witness_id) || {:error, :not_a_witness},
         {:ok, message} <-
           Layer5.witness_message(ok!(Wire.decode(:snapshot, snapshot.snapshot)), manifest.hash),
         :ok <- verified(key, message, signature) do
      Repo.insert!(
        %WitnessSignature{
          seq: seq,
          witness_id: witness_id,
          manifest_version: manifest.version,
          signature: signature
        },
        on_conflict: {:replace, [:signature]},
        conflict_target: [:seq, :witness_id, :manifest_version]
      )

      :ok
    end
  end

  defp verified(key, message, signature) do
    case Layer5.verify(key, message, signature) do
      :ok -> :ok
      {:error, _} -> {:error, :signature}
    end
  end

  # ------------------------------------------------------------------ 10.6: a change of witnesses

  @doc """
  The manifest the centre holds and the one before it, where the roster of the one before has
  something to hand over: `{:ok, held, before}`.

  10.6: "A witness starts a centre at once if the manifest it holds is the first, if the
  manifest before did not name that centre, or if the manifest before named no witnesses."
  For those the answer is `{:error, :not_needed}`: nobody sealed, and nobody needs a start.
  """
  def rosters do
    with %{} = held <- manifest() || {:error, :no_manifest},
         true <- held.version > 1 || {:error, :not_needed},
         %Manifest{} = row <-
           Repo.get(Manifest, held.version - 1) || {:error, :no_manifest_before},
         before = held(row),
         true <- before.fields.quorum > 0 || {:error, :not_needed},
         %{} <-
           Reader.centre(before.fields, Centre.Runtime.centre_id()) || {:error, :not_needed} do
      {:ok, held, before}
    end
  end

  @doc """
  Takes a `WitnessSeal` for this centre, addressed to the manifest held: `:ok`, or
  `{:error, reason}`. The centre keeps a seal only if a witness of the new roster would count
  it (10.6, 12.10):

  - It names this centre, and a witness of the manifest before signed it for the manifest
    held.
  - Its two lists are empty. "A seal that cannot be read, has no second part, or has a list
    that is not empty MUST be treated as a seal that was not given."
  - The snapshot it stopped at and the one it checked are this centre's own, and the second
    is not later than the first. A seal that names anything else lies under no head of this
    centre's history: "It is not counted, and it stops nobody."
  """
  def take_seal(bytes) do
    with {:ok, seal} <- decode(:witness_seal, bytes),
         {:ok, held, before} <- rosters(),
         :ok <- counted(seal, held, before) do
      Repo.insert!(
        %WitnessSeal{manifest_version: held.version, witness_id: seal.witness_id, seal: bytes},
        on_conflict: :nothing
      )

      :ok
    end
  end

  defp counted(seal, held, before) do
    witness = Reader.witness(before.fields, seal.witness_id)

    cond do
      seal.centre_id != Centre.Runtime.centre_id() ->
        {:error, :another_centre}

      witness == nil ->
        {:error, :not_a_witness}

      seal.more.notices != [] or seal.more.objections != [] ->
        {:error, :carries}

      not sealed?(witness.key, seal, held.hash) ->
        {:error, :signature}

      not own?(seal.seq, seal.head) ->
        {:error, :another_history}

      not own?(seal.more.checked_seq, seal.more.checked_hash) ->
        {:error, :another_history}

      # A witness compares with a snapshot it has checked, and stopped there or after it.
      seal.more.checked_seq > seal.seq ->
        {:error, :another_history}

      true ->
        :ok
    end
  end

  # Whether a witness's key signed a seal for the manifest whose hash is given (12.10).
  defp sealed?(key, seal, manifest_hash) do
    message = ok!(Layer5.signed_message(:witness_seal, seal, manifest_hash))
    verified(key, message, seal.signature) == :ok
  end

  # "A head numbered zero has a hash of zero bytes, and is the start of every history."
  defp own?(0, hash), do: hash == @zero64

  defp own?(seq, hash),
    do: Repo.exists?(from s in Snapshot, where: s.seq == ^seq and s.hash == ^hash)

  @doc "The seals the centre holds that are addressed to a manifest, as their bytes, by witness."
  def seals(manifest_version) do
    Repo.all(
      from w in WitnessSeal,
        where: w.manifest_version == ^manifest_version,
        order_by: w.witness_id,
        select: {w.witness_id, w.seal}
    )
  end

  @doc """
  The `WitnessStart` that hands a witness of the roster of the manifest held what it needs to
  start this centre (10.6, 12.11): `{:ok, bytes, base}`, where `base` is the number of the
  snapshot the witness is to compare from, or `{:error, reason}`.

  12.11: "the seals of the roster before, and the snapshots they name. A snapshot it is to
  start from comes with its leaves and with the witness signatures made under the manifest
  before. So does a last call that the roster before signed. The head it is to go on from
  comes with the centre's signature."

  - **The seals** are the ones `take_seal/1` kept. Fewer than a quorum of the roster before
    start nobody: `{:error, :too_few_seals}`.
  - **The head** is the newest snapshot a seal names as where its witness stopped. Every seal
    kept lies under it: each names this centre's own snapshots.
  - **The base** is "the newest snapshot on the head's history that a quorum of the roster
    before stands behind": each of that quorum signed it under the manifest before, or names
    it or a later one as the last it checked. So it is the newer of two: the newest that
    carries a quorum's signatures made under the manifest before, and the newest that a
    quorum of the seals name, or name a later one than, as checked. It comes with its leaves
    and those signatures. With its leaves dropped there is no start to build:
    `{:error, :leaves_dropped}`, and the witness starts late (10.6).
  - **A last call** that a quorum of the roster before signed, and that a new witness still
    needs, is the base. This centre makes the change in the first snapshot after a quorum
    signed the call, so no later snapshot that a quorum stands behind still shows the
    announcement.
  - **The snapshots between** the oldest one a seal names and the head come as their 292
    bytes: they show that each seal lies under the head. A start holds at most 65,535
    snapshots (12.11). Where more lie between, there is none to build: `{:error, :too_long}`.

  If no snapshot has a quorum behind it, the base is 0 and nobody is moved: "A witness with
  no history starts as the first roster did: with nothing, checking every step from the
  centre's first snapshot."
  """
  def witness_start do
    with {:ok, held, before} <- rosters() do
      held.version
      |> seals()
      |> Enum.map(fn {_id, bytes} -> {bytes, ok!(Wire.decode(:witness_seal, bytes))} end)
      |> start(before, before.fields.quorum)
    end
  end

  defp start(seals, _before, quorum) when length(seals) < quorum, do: {:error, :too_few_seals}

  defp start(seals, before, quorum) do
    head = seals |> Enum.map(fn {_, seal} -> seal.seq end) |> Enum.max()

    checked =
      seals
      |> Enum.map(fn {_, seal} -> seal.more.checked_seq end)
      |> Enum.sort(:desc)
      |> Enum.at(quorum - 1)

    base = max(checked, newest_signed_under(before, head) || 0)

    # The oldest snapshot the start names: by a seal, or as the one to start from. A seal
    # that names the start of every history names none.
    lowest =
      for({_, seal} <- seals, seq <- [seal.seq, seal.more.checked_seq, base], seq > 0, do: seq)
      |> Enum.min(fn -> 1 end)

    row = if base > 0, do: Repo.get!(Snapshot, base)

    cond do
      # 12.11: the count of a start is at most 65,535.
      head - lowest >= 0xFFFF ->
        {:error, :too_long}

      row != nil and row.leaves == nil ->
        {:error, :leaves_dropped}

      true ->
        start = %{
          centre_id: Centre.Runtime.centre_id(),
          seals: Enum.map(seals, &elem(&1, 0)),
          snapshots: started(lowest, head, row, before)
        }

        {:ok, ok!(Wire.encode(:witness_start, start)), base}
    end
  end

  # The snapshots of a start, oldest first: the one to start from with its leaves and the
  # signatures made under the manifest before, the head with the centre's signature, and
  # the rest as their 292 bytes.
  defp started(lowest, head, row, before) do
    base = row && row.seq

    rows =
      Repo.all(
        from s in Snapshot,
          where: s.seq >= ^lowest and s.seq <= ^head,
          order_by: s.seq,
          select: {s.seq, s.snapshot}
      )

    for {seq, bytes} <- rows do
      cond do
        seq == base ->
          shown(row, before, true)

        seq == head ->
          signature = Repo.one!(from s in Snapshot, where: s.seq == ^seq, select: s.signature)
          Map.merge(bare(bytes), %{flags: 1, signature: signature})

        true ->
          bare(bytes)
      end
    end
  end

  # ------------------------------------------------------------------ 10.5: what a centre keeps

  @doc """
  Drops the leaves the centre need not keep, at the time of `env`. Returns how many
  snapshots lost theirs.

  10.5: "A centre keeps every snapshot it has signed, with the signatures on it, for good: 292
  bytes and the signatures. It keeps the leaves of every snapshot of the last seven days, and
  of every snapshot from the newest one witnessed under the manifest it holds onward. Until a
  snapshot is witnessed under that manifest, it keeps them from the newest one witnessed
  under the manifest before. A centre with no witnessed snapshot drops no leaves. It MAY drop
  older leaves."

  So the leaves go from a snapshot that is dated more than seven days back and is numbered
  below `newest_witnessed/0`. The row stays, and so does every signature on it.
  """
  def drop_old_leaves(%Env{} = env) do
    old =
      from s in Snapshot,
        where: s.time < ^(env.now - Env.leaves_kept()) and not is_nil(s.leaves)

    with true <- Repo.exists?(old),
         seq when is_integer(seq) <- newest_witnessed() do
      {dropped, _} = Repo.update_all(from(s in old, where: s.seq < ^seq), set: [leaves: nil])
      dropped
    else
      _ -> 0
    end
  end

  @doc """
  The number of the snapshot from which the centre keeps every leaf, or `nil` where it drops
  none: the newest snapshot witnessed under the manifest held and, until there is one, the
  newest witnessed under the manifest before (10.5).

  A snapshot is witnessed under a manifest when a quorum of that manifest's witnesses have
  signed it under that manifest. The snapshot may name an older manifest: a roster signs the
  newest snapshot again when it starts (10.6).

  UNSAID: what a centre keeps when neither manifest has a witnessed snapshot and an earlier
  one has. Here it drops nothing, as with no witnessed snapshot at all.
  """
  def newest_witnessed do
    with %{} = held <- manifest() do
      newest_signed_under(held) || newest_signed_under(manifest_before(held))
    end
  end

  defp manifest_before(%{version: version}) do
    with %Manifest{} = row <- Repo.get(Manifest, version - 1), do: held(row)
  end

  # The newest snapshot that a quorum signed under a manifest, no later than `upto`.
  defp newest_signed_under(manifest, upto \\ nil)
  defp newest_signed_under(nil, _upto), do: nil

  defp newest_signed_under(manifest, upto) do
    case quorum_under(manifest.fields) do
      nil -> nil
      signed when upto == nil -> Repo.one(signed)
      signed -> Repo.one(from w in signed, where: w.seq <= ^upto)
    end
  end

  # The newest snapshot that carries a quorum of signatures made under one manifest. Each
  # signature was checked against a witness of that manifest when it was taken, and is held
  # once. "A manifest with no witnesses has no quorum, and nothing under it is witnessed."
  defp quorum_under(%{version: version, quorum: quorum}) when quorum >= 1 do
    from w in WitnessSignature,
      where: w.manifest_version == ^version,
      group_by: w.seq,
      having: count(w.witness_id) >= ^quorum,
      order_by: [desc: w.seq],
      limit: 1,
      select: w.seq
  end

  defp quorum_under(_fields), do: nil

  # ------------------------------------------------------------------ shared

  # The governance signatures stay in the message. No check of the centre's reads them again.
  defp held(row) do
    %{
      version: row.version,
      fields: row.fields,
      hash: row.hash,
      signatures: [],
      message: row.message
    }
  end

  defp row(schema, new),
    do:
      struct!(schema,
        version: new.version,
        message: new.message,
        hash: new.hash,
        fields: new.fields
      )

  defp decode(structure, bytes) do
    case Wire.decode(structure, bytes) do
      {:ok, fields} -> {:ok, fields}
      {:error, _} -> {:error, :malformed}
    end
  end

  # One writer of the centre's layer 5 state at a time.
  defp lock, do: Repo.query!("SELECT pg_advisory_xact_lock(hashtext('centre.layer5'))")

  defp transact(fun) do
    case Repo.transaction(fun) do
      {:ok, _} -> :ok
      {:error, reason} when is_atom(reason) -> {:error, reason}
      {:error, _} -> {:error, :store}
    end
  end

  defp ok!({:ok, value}), do: value
end
