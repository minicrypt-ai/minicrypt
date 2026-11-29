import Config

# Where Postgres is. The standard variables of libpq are used where they are set. Where they
# are not, it is this machine's own server, as the user who runs mix.
postgres =
  for {option, variable} <- [
        hostname: "PGHOST",
        port: "PGPORT",
        username: "PGUSER",
        password: "PGPASSWORD"
      ],
      value = System.get_env(variable),
      do: {option, if(option == :port, do: String.to_integer(value), else: value)}

# The MIX_TEST_PARTITION environment variable can be used
# to provide built-in test partitioning in CI environment.
# Run `mix help test` for more information.
config :centre,
       Centre.Repo,
       Keyword.merge([hostname: "localhost"], postgres) ++
         [
           database: "minicrypt_centre_test#{System.get_env("MIX_TEST_PARTITION")}",
           pool: Ecto.Adapters.SQL.Sandbox,
           pool_size: System.schedulers_online() * 2
         ]

# We don't run a server during test. If one is required,
# you can enable the server option below.
config :centre, CentreWeb.Endpoint,
  http: [ip: {127, 0, 0, 1}, port: 4002],
  secret_key_base: "7pqVeTmcZ8ABx1jkgAGDUE/WMffeLVvYE6WjvXMi0foAc7R8LSFMzDAv0ywvkUR0",
  server: false

# Print only warnings and errors during test
config :logger, level: :warning

# Initialize plugs at runtime for faster test compilation
config :phoenix, :plug_init_mode, :runtime

# Enable helpful, but potentially expensive runtime checks
config :phoenix_live_view,
  enable_expensive_runtime_checks: true

# Sort query params output of verified routes for robust url comparisons
config :phoenix,
  sort_verified_routes_query_params: true

# Tests drive the clock themselves and call the sweeper by hand.
config :centre, :sweep, false

# A plain connection from this machine is let through, recorded as key exchange 15.
config :centre, Centre.Carrier, plain: :loopback, proxy_kex_header: nil

# model_driver/ runs the Python model against this centre. Its control endpoint is compiled
# here and nowhere else, and answers only when model_driver/server.exs switches it on.
config :centre, :model_control, true

# The snapshot key of the governance of test keys. A test installs its manifest itself.
config :centre, snapshot_key: :test

# Layer 5 signatures are slow to make. The tests sign deterministically and keep what they
# have signed in tmp/, so that a second run signs nothing.
config :centre, layer5_signer: Centre.Test.Signer
