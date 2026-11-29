defmodule Centre.Store.Manifest do
  @moduledoc "A `ManifestMessage` this centre holds, as it was given (section 10.3)."
  use Ecto.Schema

  @primary_key {:version, :integer, autogenerate: false}
  schema "manifests" do
    field :message, :binary
    field :hash, :binary
    field :fields, Centre.Store.Term
  end
end

defmodule Centre.Store.PolicyTable do
  @moduledoc "A `PolicyMessage` this centre holds, as it was given (section 10.3)."
  use Ecto.Schema

  @primary_key {:version, :integer, autogenerate: false}
  schema "policy_tables" do
    field :message, :binary
    field :hash, :binary
    field :fields, Centre.Store.Term
  end
end

defmodule Centre.Store.Snapshot do
  @moduledoc """
  A snapshot this centre published (section 10.2): the 292 bytes, the snapshot key's
  signature, and the leaves it commits to, as a `Leaves` of 12.11.

  The row is kept for good. `leaves` is null once the centre has dropped them (10.5, "What a
  centre keeps"). `manifest_version` is the number of the manifest the snapshot names.
  """
  use Ecto.Schema

  @primary_key {:seq, :integer, autogenerate: false}
  schema "snapshots" do
    field :time, :integer
    field :snapshot, :binary
    field :signature, :binary
    field :leaves, :binary
    field :hash, :binary
    field :manifest_version, :integer
  end
end

defmodule Centre.Store.WitnessSignature do
  @moduledoc """
  A witness's signature on one snapshot, checked under the manifest whose version is recorded
  with it (section 10.5).
  """
  use Ecto.Schema

  @primary_key false
  schema "witness_signatures" do
    field :seq, :integer, primary_key: true
    field :witness_id, :integer, primary_key: true
    field :manifest_version, :integer, primary_key: true
    field :signature, :binary
  end
end

defmodule Centre.Store.WitnessSeal do
  @moduledoc """
  A `WitnessSeal` the centre holds (section 10.6): where a witness of the roster before
  stopped, addressed to the manifest whose version is recorded with it. The centre keeps a
  seal only after it has checked it as a witness of the new roster will (`Centre.Layer5.take_seal/1`).
  """
  use Ecto.Schema

  @primary_key false
  schema "witness_seals" do
    field :manifest_version, :integer, primary_key: true
    field :witness_id, :integer, primary_key: true
    field :seal, :binary
  end
end
