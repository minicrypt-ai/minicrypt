defmodule Centre.Layer5.Reader do
  @moduledoc """
  What a reader accepts from governance (sections 10.3 and 10.10): the next manifest, and a
  newer policy table.

  The manifest and the policy table are governance's. A centre holds the ones it is given and
  checks them as any reader does. Every function here is a function of its arguments.

  A decoder has already refused a manifest that breaks one of the six rules of 12.10, and a
  table whose rows break theirs. What is left is what needs the object held: the chain, the
  dates, the signatures, and that no centre is dropped and witnesses are not done without.
  """

  alias Minicrypt.Core
  alias Minicrypt.Core.{Layer5, Wire}

  @type held :: %{
          version: non_neg_integer,
          fields: map,
          hash: binary,
          signatures: [map],
          message: binary
        }

  @doc "Reads a `ManifestMessage`: the manifest, its hash and the governance signatures."
  @spec manifest(binary) :: {:ok, held} | {:error, :malformed}
  def manifest(message) do
    with {:ok, %{Manifest: fields, GovSignatures: signatures}} <-
           Wire.decode(:manifest_message, message),
         {:ok, hash} <- Layer5.hash(:manifest, fields) do
      {:ok,
       %{
         version: fields.version,
         fields: fields,
         hash: hash,
         signatures: signatures,
         message: message
       }}
    else
      _ -> {:error, :malformed}
    end
  end

  @doc "Reads a `PolicyMessage`: the table, its hash and the governance signatures."
  @spec policy(binary) :: {:ok, held} | {:error, :malformed}
  def policy(message) do
    with {:ok, %{PolicyTable: fields, GovSignatures: signatures}} <-
           Wire.decode(:policy_message, message),
         {:ok, hash} <- Layer5.hash(:policy_table, fields) do
      {:ok,
       %{
         version: fields.version,
         fields: fields,
         hash: hash,
         signatures: signatures,
         message: message
       }}
    else
      _ -> {:error, :malformed}
    end
  end

  @doc """
  Whether a reader may begin from this manifest (10.3): "The first manifest is numbered 1 and
  names 64 zero bytes as the one before. A reader refuses to begin from a manifest that is
  numbered 1 and names another, or that is numbered higher and names none."
  """
  @spec first_manifest(held) :: :ok | {:error, :not_a_first_manifest}
  def first_manifest(%{version: version, fields: %{prev: prev}}) do
    first = version == 1
    names_none = prev == <<0::512>>
    if first == names_none, do: :ok, else: {:error, :not_a_first_manifest}
  end

  @doc """
  Whether `new` is the next manifest after `held` (10.3, 10.10).

  A reader accepts only the next manifest: numbered one above the one it holds, naming the
  hash of the one it holds, dated later, and signed by a threshold of the governance keys of
  the one it holds. It names every centre the manifest before named, and names witnesses if
  the manifest before did.
  """
  @spec next_manifest(held, held) :: :ok | {:error, atom}
  def next_manifest(held, new) do
    cond do
      new.version != held.version + 1 ->
        {:error, :not_next}

      new.fields.prev != held.hash ->
        {:error, :prev}

      new.fields.issued_at <= held.fields.issued_at ->
        {:error, :date}

      not signed?(held.fields, :manifest, new) ->
        {:error, :signatures}

      # 10.10: "A centre that stops is suspended, for good if need be, and never dropped."
      centre_ids(held.fields) -- centre_ids(new.fields) != [] ->
        {:error, :centre_dropped}

      # 10.10: "It names witnesses if the manifest before did."
      held.fields.witnesses != [] and new.fields.witnesses == [] ->
        {:error, :witnesses_dropped}

      true ->
        :ok
    end
  end

  @doc """
  Whether `new` replaces the policy table `held` under the manifest held (10.3).

  It names the number of the manifest the reader holds and is signed by a threshold of that
  manifest's governance keys. It is numbered above the table held, and dated later. `held` is
  `nil` for a reader with no table.
  """
  @spec next_policy(held, held | nil, held) :: :ok | {:error, atom}
  def next_policy(manifest, held, new) do
    cond do
      new.fields.manifest_version != manifest.version ->
        {:error, :manifest}

      not signed?(manifest.fields, :policy_table, new) ->
        {:error, :signatures}

      held != nil and
          (new.version <= held.version or new.fields.issued_at <= held.fields.issued_at) ->
        {:error, :not_newer}

      true ->
        :ok
    end
  end

  @doc """
  Whether a threshold of the governance keys of `by` signed `object` (10.3, 12.11).

  A `key_index` names a governance key by its place in the manifest that signs. A reader
  counts the signatures that verify. One that does not verify is not counted and refuses
  nothing. The entries ascend strictly by `key_index`, so no key is counted twice.
  """
  @spec signed?(map, :manifest | :policy_table, held) :: boolean
  def signed?(by, structure, object) do
    {:ok, message} = Layer5.signed_message(structure, object.fields)

    good =
      Enum.count(object.signatures, fn %{key_index: index, signature: signature} ->
        case Enum.at(by.gov_keys, index) do
          nil -> false
          key -> Layer5.verify(key, message, signature) == :ok
        end
      end)

    good >= by.threshold
  end

  @doc "The centre of a manifest with this `centre_id`, or `nil`."
  def centre(manifest_fields, centre_id),
    do: Enum.find(manifest_fields.centres, &(&1.centre_id == centre_id))

  @doc "The witness of a manifest with this `witness_id`, or `nil`."
  def witness(manifest_fields, witness_id),
    do: Enum.find(manifest_fields.witnesses, &(&1.witness_id == witness_id))

  defp centre_ids(fields), do: Enum.map(fields.centres, & &1.centre_id)

  @doc "`H` of a byte string (section 5.2)."
  def h(bytes) do
    {:ok, hash} = Core.h(bytes)
    hash
  end
end
