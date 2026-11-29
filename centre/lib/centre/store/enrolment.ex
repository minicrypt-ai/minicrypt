defmodule Centre.Store.Enrolment do
  @moduledoc """
  A device component held for one device to activate: an `enrol_id` and a 32-byte seed
  (sections 6.1 and 6.2).

  `store` says which store the component waits in. Network components wait in a store of
  fixed size, apart from every other pending component (6.2).

  `state` is `pending` until the component is used, voided after three failed attempts, or
  expired. The seed is erased in the step that ends `pending` (5.10).

  A transfer component (6.7) names its `source`, the account it comes from, says whether that
  account closes (`close_old`), and keeps what the source's records supported when the transfer
  was asked for (`source_records`, 9.3).
  """
  use Ecto.Schema

  @primary_key {:enrol_id, :binary, autogenerate: false}
  schema "enrolments" do
    field :store, :string
    field :state, :string, default: "pending"
    field :seed, :binary, redact: true
    field :channel, :integer
    field :subtype, :integer, default: 0
    field :kex_bit, :integer, default: 255
    field :introducer_id, :binary
    field :root_id, :binary
    field :issued_at, :integer
    field :expires_at, :integer
    field :fails, :integer, default: 0
    field :account_id, :binary
    field :source, :binary
    field :close_old, :boolean, default: false
    field :source_records, Centre.Store.Term
  end
end
