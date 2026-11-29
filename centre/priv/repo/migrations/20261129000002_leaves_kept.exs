defmodule Centre.Repo.Migrations.LeavesKept do
  use Ecto.Migration

  # Draft 0.8, 10.5, "What a centre keeps": a snapshot and the signatures on it are kept for
  # good, and its leaves may be dropped. So the leaves of a row may be null. Each row also
  # says which manifest its snapshot was signed under, so that a query can tell whether a
  # quorum of that manifest's witnesses signed it.
  def up do
    alter table(:snapshots) do
      modify :leaves, :binary, null: true
      add :manifest_version, :bigint
    end

    flush()

    for [seq, bytes] <- repo().query!("SELECT seq, snapshot FROM snapshots").rows do
      {:ok, fields} = Minicrypt.Core.Wire.decode(:snapshot, bytes)

      repo().query!("UPDATE snapshots SET manifest_version = $1 WHERE seq = $2", [
        fields.manifest_version,
        seq
      ])
    end

    alter table(:snapshots) do
      modify :manifest_version, :bigint, null: false
    end
  end

  # Going back needs the leaves, and a row that has dropped them cannot give them.
  def down do
    alter table(:snapshots) do
      remove :manifest_version
    end
  end
end
