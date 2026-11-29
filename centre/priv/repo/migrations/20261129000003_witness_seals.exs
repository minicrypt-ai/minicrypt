defmodule Centre.Repo.Migrations.WitnessSeals do
  use Ecto.Migration

  # Draft 0.8, 10.6: a roster starts from where the roster before stopped, and each witness of
  # the roster before says where in a `WitnessSeal` addressed to the new manifest. The centre
  # fetches them and hands them to the new witnesses in a `WitnessStart` (12.11). A row is one
  # seal the centre has checked: the manifest it is addressed to, its witness, and its bytes.
  def change do
    create table(:witness_seals, primary_key: false) do
      add :manifest_version, :bigint, primary_key: true
      add :witness_id, :integer, primary_key: true
      add :seal, :binary, null: false
    end
  end
end
