defmodule Centre.Repo.Migrations.CreateCentre do
  use Ecto.Migration

  def change do
    create table(:enrolments, primary_key: false) do
      add :enrol_id, :binary, primary_key: true
      add :store, :string, null: false
      add :state, :string, null: false
      add :seed, :binary
      add :channel, :integer, null: false
      add :subtype, :integer, null: false
      add :kex_bit, :integer, null: false
      add :introducer_id, :binary, null: false
      add :root_id, :binary, null: false
      add :issued_at, :bigint, null: false
      add :expires_at, :bigint, null: false
      add :fails, :integer, null: false
      add :account_id, :binary
    end

    create index(:enrolments, [:store, :state, :expires_at])

    create table(:accounts, primary_key: false) do
      add :account_id, :binary, primary_key: true
      add :status, :string, null: false
      add :n, :bigint, null: false
      add :ck, :binary
      add :last_request_hash, :binary
      add :last_response, :binary
      add :revoke_commit, :binary, null: false
      add :components, :binary, null: false
      add :act_request_hash, :binary
      add :act_response, :binary
      add :created_at, :bigint, null: false
      add :closed_at, :bigint
      add :ticket_epoch, :bigint
      add :ticket_count, :integer, null: false
    end

    create index(:accounts, [:status, :created_at])

    create table(:sites, primary_key: false) do
      add :site_id, :binary, primary_key: true
      add :service_name, :string, null: false
      add :identity_key, :binary, null: false
      add :identity_hash, :binary, null: false
      add :validated_at, :bigint, null: false
      add :validated_how, :string, null: false
      add :g, :integer, null: false
      add :epoch, :bigint
      add :sc, :binary
      add :claim, :binary
      add :comps, :binary, null: false
      add :pending, :binary
      add :last_tls, :binary
      add :change, :binary
      add :last_act, :binary
      add :seen, :binary, null: false
      add :ticket_epoch, :bigint
      add :ticket_count, :integer, null: false
    end

    create unique_index(:sites, [:service_name])

    create table(:site_certs, primary_key: false) do
      add :site_id, references(:sites, column: :site_id, type: :binary, on_delete: :delete_all),
        primary_key: true

      add :cert_id, :binary, primary_key: true
      add :sig_alg, :integer, null: false
      add :online_key, :binary, null: false
      add :not_before, :bigint, null: false
      add :not_after, :bigint, null: false
      add :certificate, :binary, null: false
    end

    create table(:site_operators, primary_key: false) do
      add :site_id, references(:sites, column: :site_id, type: :binary, on_delete: :delete_all),
        primary_key: true

      add :account_id, :binary, primary_key: true
    end
  end
end
