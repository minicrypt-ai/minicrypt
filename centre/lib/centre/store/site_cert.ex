defmodule Centre.Store.SiteCert do
  @moduledoc "An online key of a site, certified by the site's identity key (section 10.3)."
  use Ecto.Schema

  @primary_key false
  schema "site_certs" do
    field :site_id, :binary, primary_key: true
    field :cert_id, :binary, primary_key: true
    field :sig_alg, :integer
    field :online_key, :binary
    field :not_before, :integer
    field :not_after, :integer
    field :certificate, :binary
  end
end
