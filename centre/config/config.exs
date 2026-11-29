# This file is responsible for configuring your application
# and its dependencies with the aid of the Config module.
#
# This configuration file is loaded before any dependency and
# is restricted to this project.

# General application configuration
import Config

config :centre,
  ecto_repos: [Centre.Repo],
  generators: [timestamp_type: :utc_datetime]

# Queries carry chain keys and seeds as parameters. They are never logged.
config :centre, Centre.Repo, log: false

# This centre's place in the protocol.
config :centre, :protocol,
  centre_id: 1,
  policy_version: 1

# Which connections a secret may cross. See Centre.Carrier.
config :centre, Centre.Carrier,
  plain: :refuse,
  proxy_kex_header: nil

# The housekeeping that deletes what the draft says to delete, every minute.
config :centre, :sweep, true

# Configure the endpoint
config :centre, CentreWeb.Endpoint,
  # An address, so that the development setting has a link to show: the loopback address is
  # never a name (profile, 4.1).
  url: [host: "127.0.0.1"],
  adapter: Bandit.PhoenixAdapter,
  render_errors: [
    formats: [html: CentreWeb.ErrorHTML, json: CentreWeb.ErrorJSON],
    layout: false
  ],
  pubsub_server: Centre.PubSub,
  live_view: [signing_salt: "NlilfH/O"]

# Configure LiveView
config :phoenix_live_view,
  # the attribute set on all root tags. Used for Phoenix.LiveView.ColocatedCSS.
  root_tag_attribute: "phx-r"

# Configure esbuild (the version is required)
config :esbuild,
  version: "0.25.4",
  centre: [
    args:
      ~w(js/app.js --bundle --target=es2022 --outdir=../priv/static/assets/js --external:/fonts/* --external:/images/* --alias:@=.),
    cd: Path.expand("../assets", __DIR__),
    env: %{"NODE_PATH" => [Path.expand("../deps", __DIR__), Mix.Project.build_path()]}
  ]

# Configure tailwind (the version is required)
config :tailwind,
  # 4.3.0, which phx.new 1.8.14 names, fails its code signature on macOS 27 and is killed.
  version: "4.3.5",
  centre: [
    args: ~w(
      --input=assets/css/app.css
      --output=priv/static/assets/css/app.css
    ),
    cd: Path.expand("..", __DIR__),
    env: %{"NODE_PATH" => [Path.expand("../deps", __DIR__), Mix.Project.build_path()]}
  ]

# Configure Elixir's Logger
config :logger, :default_formatter,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id]

# Use Jason for JSON parsing in Phoenix
config :phoenix, :json_library, Jason

# Nothing a visitor types here is a secret, and message bodies never reach the router. These
# are filtered all the same.
config :phoenix, :filter_parameters, ["seed", "secret", "key", "token", "sk", "ck", "password"]

# Import environment specific config. This must remain at the bottom
# of this file so it overrides the configuration defined above.
import_config "#{config_env()}.exs"
