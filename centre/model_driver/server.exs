# The centre, as the Python model driver needs it: its own clock and random stream, a real
# connection pool on the test database, and the out-of-band control endpoint switched on.
#
#     MIX_ENV=test mix run --no-start model_driver/server.exs
#
# `model_driver/run.py` starts and stops this itself.

port = String.to_integer(System.get_env("MODEL_PORT") || "4010")

repo = Application.fetch_env!(:centre, Centre.Repo)
Application.put_env(:centre, Centre.Repo, Keyword.merge(repo, pool: DBConnection.ConnectionPool, pool_size: 5))

endpoint = Application.fetch_env!(:centre, CentreWeb.Endpoint)

Application.put_env(
  :centre,
  CentreWeb.Endpoint,
  Keyword.merge(endpoint, server: true, http: [ip: {127, 0, 0, 1}, port: port])
)

# The driver states the key exchange of each "connection" in a header, as a proxy would.
Application.put_env(:centre, Centre.Carrier, plain: :refuse, proxy_kex_header: "x-minicrypt-kex")
Application.put_env(:centre, :clock, Centre.Test.ModelWorld)
Application.put_env(:centre, :entropy, Centre.Test.ModelWorld)
Application.put_env(:centre, :model_control_on, true)
Application.put_env(:centre, :sweep, false)
# The model's sites serve no URL. Which identity key a name answers for is what the driver says.
Application.put_env(:centre, :validator, &Centre.Test.ModelWorld.validate/1)

{:ok, _} = Centre.Test.ModelWorld.start_link()
{:ok, _} = Application.ensure_all_started(:centre)
IO.puts("model server ready on #{port}")
Process.sleep(:infinity)
