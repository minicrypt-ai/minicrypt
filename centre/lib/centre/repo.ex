defmodule Centre.Repo do
  use Ecto.Repo,
    otp_app: :centre,
    adapter: Ecto.Adapters.Postgres
end
