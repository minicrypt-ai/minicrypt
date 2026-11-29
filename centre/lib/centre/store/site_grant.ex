defmodule Centre.Store.SiteGrant do
  @moduledoc """
  The grant a centre holds for an account and a site: the last one it accepted (section 10.8).

  `terms` is `%{issued_at: _, not_after: _}`. Both are 64-bit times a site chose, so they are
  kept as a term and not in a column of a narrower type.
  """
  use Ecto.Schema

  @primary_key false
  schema "site_grants" do
    field :site_id, :binary, primary_key: true
    field :account_id, :binary, primary_key: true
    field :terms, Centre.Store.Term
  end
end
