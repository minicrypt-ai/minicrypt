defmodule Centre.Repo.Migrations.Draft08 do
  use Ecto.Migration

  # Draft 0.8: transfers (6.7), what a ticket states beside itself (7.3), and layer 5 (10).
  def change do
    alter table(:enrolments) do
      add :source, :binary
      add :close_old, :boolean, null: false, default: false
      add :source_records, :binary
    end

    create index(:enrolments, [:source])

    alter table(:accounts) do
      add :source, :binary
      add :closes, :binary
      add :sources, :binary
    end

    create index(:accounts, [:source])

    alter table(:sites) do
      remove :validated_how, :string, null: false, default: "https"
      add :status, :integer, null: false, default: 1
      add :method, :integer, null: false, default: 1
      add :record, :binary
      add :record_sig, :binary
      add :record_version, :bigint, null: false, default: 0
      add :announced, :binary
      add :accepted, :binary
      add :e_eff, :bigint
    end

    # Nothing filled this table. An operator now presents a grant (10.8).
    drop table(:site_operators)

    create table(:site_grants, primary_key: false) do
      add :site_id, references(:sites, column: :site_id, type: :binary, on_delete: :delete_all),
        primary_key: true

      add :account_id, :binary, primary_key: true
      add :terms, :binary, null: false
    end

    create table(:manifests, primary_key: false) do
      add :version, :bigint, primary_key: true
      add :message, :binary, null: false
      add :hash, :binary, null: false
      add :fields, :binary, null: false
    end

    create table(:policy_tables, primary_key: false) do
      add :version, :bigint, primary_key: true
      add :message, :binary, null: false
      add :hash, :binary, null: false
      add :fields, :binary, null: false
    end

    create table(:snapshots, primary_key: false) do
      add :seq, :bigint, primary_key: true
      add :time, :bigint, null: false
      add :snapshot, :binary, null: false
      add :signature, :binary, null: false
      add :leaves, :binary, null: false
      add :hash, :binary, null: false
    end

    create table(:witness_signatures, primary_key: false) do
      add :seq, references(:snapshots, column: :seq, type: :bigint, on_delete: :delete_all),
        primary_key: true

      add :witness_id, :integer, primary_key: true
      add :manifest_version, :bigint, primary_key: true
      add :signature, :binary, null: false
    end
  end
end
