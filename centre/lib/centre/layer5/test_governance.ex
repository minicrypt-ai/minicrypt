defmodule Centre.Layer5.TestGovernance do
  @moduledoc """
  A governance of test keys, for development and tests.

  The manifest and the policy table are governance's to sign (section 10.10). A centre under
  development has no governance, so this module is one: three governance keys with a
  threshold of two, a snapshot key for each centre, and as many witness keys as a test asks
  for. Every key is derived from a fixed, public string. They authenticate nothing, and a
  centre in service is never configured with them.

  `install/1` gives a centre that holds no manifest the first one, naming this centre under
  its test snapshot key, and a first policy table that trusts the hybrid exchange.
  """

  alias Centre.Layer5.Keys
  alias Minicrypt.Core.{Layer5, Wire}

  @zero64 <<0::512>>

  @doc "The key pair derived from a name."
  def key(name) do
    Keys.from_seed(:crypto.hash(:sha512, "minicrypt test key " <> name) <> <<0::256>>)
  end

  @doc "The governance keys, in the order a manifest lists them."
  def governance_keys, do: for(i <- 0..2, do: key("governance #{i}"))

  def snapshot_key(centre_id), do: key("snapshot #{centre_id}")
  def witness_key(witness_id), do: key("witness #{witness_id}")

  @doc """
  The fields of a manifest. Options: `version`, `issued_at`, `prev`, `witnesses` (a list of
  `witness_id`), `quorum`, `centres` (a list of `{centre_id, operator_id, status}`) and
  `centre_keys` (a map from `centre_id` to a public key, where a test wants another).
  """
  def manifest(opts \\ []) do
    witnesses = opts[:witnesses] || []
    centres = opts[:centres] || [{Centre.Runtime.centre_id(), 1, 1}]
    centre_keys = opts[:centre_keys] || %{}

    %{
      version: opts[:version] || 1,
      issued_at: opts[:issued_at] || 1_700_000_000,
      prev: opts[:prev] || @zero64,
      threshold: opts[:threshold] || 2,
      gov_keys: opts[:gov_keys] || Enum.map(governance_keys(), & &1.public_key),
      # 12.10: `2 * quorum - witness_count` is at least 2.
      quorum: opts[:quorum] || if(witnesses == [], do: 0, else: div(length(witnesses) + 3, 2)),
      witnesses:
        for id <- witnesses do
          %{witness_id: id, operator_id: 100 + id, key: witness_key(id).public_key}
        end,
      centres:
        for {centre_id, operator_id, status} <- centres do
          %{
            centre_id: centre_id,
            operator_id: operator_id,
            status: status,
            key: centre_keys[centre_id] || snapshot_key(centre_id).public_key
          }
        end
    }
  end

  @doc "The fields of a policy table. Options: `version`, `issued_at`, `manifest_version`, `kex_trusted`, `flags`, `rows`."
  def policy(opts \\ []) do
    %{
      version: opts[:version] || 1,
      issued_at: opts[:issued_at] || 1_700_000_000,
      manifest_version: opts[:manifest_version] || 1,
      kex_trusted: opts[:kex_trusted] || 0b10,
      flags: opts[:flags] || 0,
      rows: opts[:rows] || []
    }
  end

  @doc """
  A `ManifestMessage`: the manifest and the signatures of the governance keys numbered in
  `signers`. A manifest is signed by the keys of the one before, and the first by its own,
  which here are the same three.
  """
  def manifest_message(fields, signers \\ [0, 1]) do
    {:ok, message} = Layer5.signed_message(:manifest, fields)

    {:ok, bytes} =
      Wire.encode(:manifest_message, %{Manifest: fields, GovSignatures: signed(message, signers)})

    bytes
  end

  @doc "A `PolicyMessage`, signed by the governance keys numbered in `signers`."
  def policy_message(fields, signers \\ [0, 1]) do
    {:ok, message} = Layer5.signed_message(:policy_table, fields)

    {:ok, bytes} =
      Wire.encode(:policy_message, %{PolicyTable: fields, GovSignatures: signed(message, signers)})

    bytes
  end

  defp signed(message, signers) do
    keys = governance_keys()

    for index <- Enum.sort(signers) do
      %{key_index: index, signature: Keys.sign(Enum.at(keys, index).signing_key, message)}
    end
  end

  @doc "A `WitnessSignature` of test witness `witness_id` on a snapshot, under a manifest."
  def witness_signature(witness_id, snapshot_fields, manifest_hash) do
    {:ok, message} = Layer5.witness_message(snapshot_fields, manifest_hash)
    signature = Keys.sign(witness_key(witness_id).signing_key, message)

    {:ok, bytes} =
      Wire.encode(:witness_signature, %{witness_id: witness_id, signature: signature})

    bytes
  end

  @doc """
  A `WitnessSeal` of test witness `witness_id` for a centre, addressed to the manifest whose
  hash is given (10.6, 12.10): it stopped at `head`, and compares with `checked`, each a
  `{number, hash}`. A seal says where its witness stopped and no more: both of its lists are
  empty (12.10), and this builds no other. `signer: id` signs it with another witness's key.
  """
  def witness_seal(
        witness_id,
        centre_id,
        manifest_hash,
        {seq, head},
        {checked_seq, checked_hash},
        opts \\ []
      ) do
    seal = %{
      witness_id: witness_id,
      centre_id: centre_id,
      seq: seq,
      head: head,
      more: %{
        checked_seq: checked_seq,
        checked_hash: checked_hash,
        notices: [],
        objections: []
      },
      signature: <<0::size(29_792 * 8)>>
    }

    {:ok, message} = Layer5.signed_message(:witness_seal, seal, manifest_hash)
    signer = opts[:signer] || witness_id

    {:ok, bytes} =
      Wire.encode(:witness_seal, %{
        seal
        | signature: Keys.sign(witness_key(signer).signing_key, message)
      })

    bytes
  end

  @doc """
  Gives a centre that holds no manifest the first test manifest and a first policy table.
  Does nothing to a centre that holds one.
  """
  def install(opts \\ []) do
    if Centre.Layer5.manifest() == nil do
      :ok = Centre.Layer5.pin_manifest(manifest_message(manifest(opts)))
      :ok = Centre.Layer5.learn_policy(policy_message(policy(opts[:policy] || [])))
    end

    :ok
  end
end
