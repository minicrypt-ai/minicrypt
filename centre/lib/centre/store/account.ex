defmodule Centre.Store.Account do
  @moduledoc """
  A device's association with this centre: the counter `n` and the chain key `CK_n` of
  section 6.8, with what the centre needs to answer a repeated request.

  `status` is `pending` from activation until the first exchange completes (6.4), then
  `active`. `retired`, `revoked` and `moved` are closed: the chain key is erased (6.5).

  `components` is the permanent record `R` of each component in the key (6.1). `sources` maps
  the `enrol_id` of a transfer component to the records of the account it came from (9.3).
  `source` is the account this one was moved from, and `closes` is that account if the move
  asked for it to close at this one's first exchange (6.7).
  """
  use Ecto.Schema

  @primary_key {:account_id, :binary, autogenerate: false}
  schema "accounts" do
    field :status, :string, default: "pending"
    field :n, :integer, default: 0
    field :ck, :binary, redact: true
    field :last_request_hash, :binary
    field :last_response, :binary
    field :revoke_commit, :binary
    field :components, Centre.Store.Term, default: []
    field :act_request_hash, :binary
    field :act_response, :binary
    field :created_at, :integer
    field :closed_at, :integer
    field :ticket_epoch, :integer
    field :ticket_count, :integer, default: 0
    field :source, :binary
    field :closes, :binary
    field :sources, Centre.Store.Term, default: %{}
  end
end
