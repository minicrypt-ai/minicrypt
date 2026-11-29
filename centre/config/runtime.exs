import Config

# config/runtime.exs is executed for all environments, including
# during releases. It is executed after compilation and before the
# system starts, so it is typically used to load production configuration
# and secrets from environment variables or elsewhere. Do not define
# any compile-time configuration in here, as it won't be applied.
# The block below contains prod specific runtime configuration.

# ## Using releases
#
# If you use `mix release`, you need to explicitly enable the server
# by passing the PHX_SERVER=true when you start it:
#
#     PHX_SERVER=true bin/centre start
#
# Alternatively, you can use `mix phx.gen.release` to generate a `bin/server`
# script that automatically sets the env var above.
if System.get_env("PHX_SERVER") do
  config :centre, CentreWeb.Endpoint, server: true
end

config :centre, CentreWeb.Endpoint,
  http: [port: String.to_integer(System.get_env("PORT", "4000"))]

# The centre's own TLS listener. HTTP/1.1 only: the centre reads the key exchange from the
# connection's socket, and a stream of HTTP/2 has no socket of its own (README, "The
# connection matters"). It binds every IPv4 address unless `CENTRE_TLS_IP` names another:
# `::` is every address of both families.
if certfile = System.get_env("CENTRE_TLS_CERT") do
  {:ok, tls_ip} =
    System.get_env("CENTRE_TLS_IP", "0.0.0.0") |> String.to_charlist() |> :inet.parse_address()

  config :centre, CentreWeb.Endpoint,
    https: [
      ip: tls_ip,
      port: String.to_integer(System.get_env("CENTRE_TLS_PORT", "4443")),
      certfile: certfile,
      keyfile: System.fetch_env!("CENTRE_TLS_KEY"),
      http_2_options: [enabled: false]
    ]
end

# A proxy that ends TLS names the group of the client's connection in this header: its code
# point in the IANA registry, in decimal, or `before-1.3` for an earlier version of TLS. A
# request without the header is treated as plain.
if header = System.get_env("CENTRE_KEX_HEADER") do
  # The addresses the centre's proxy connects from. The header is taken from no other peer.
  proxy_from =
    case System.get_env("CENTRE_KEX_PROXY") do
      nil ->
        nil

      list ->
        for address <- String.split(list, ",", trim: true) do
          {:ok, ip} = address |> String.trim() |> String.to_charlist() |> :inet.parse_address()
          ip
        end
    end

  config :centre, Centre.Carrier,
    plain: :refuse,
    proxy_kex_header: String.downcase(header),
    proxy_from: proxy_from
end

# Layer 5: the file that holds the seed of the centre's snapshot key, and the manifest the
# centre starts from if it holds none.
if file = System.get_env("CENTRE_SNAPSHOT_KEY_FILE") do
  config :centre, snapshot_key: {:file, file}
end

if file = System.get_env("CENTRE_MANIFEST_FILE") do
  config :centre, first_manifest: {:file, file}
end

# This centre's number, 0 to 65535 (section 3.3). Without the setting it is 1.
if number = System.get_env("CENTRE_ID") do
  centre_id = String.to_integer(number)
  if centre_id not in 0..0xFFFF, do: raise("CENTRE_ID is a number from 0 to 65535.")
  config :centre, :protocol, centre_id: centre_id
end

# A demonstration: the governance of test keys (`Centre.Layer5.TestGovernance`) gives the
# centre its first manifest, its first policy table and its snapshot key. Every seed of it is
# a public string. The pages say so.
case System.get_env("CENTRE_TEST_KEYS") do
  nil ->
    :ok

  "public" ->
    if System.get_env("CENTRE_SNAPSHOT_KEY_FILE") || System.get_env("CENTRE_MANIFEST_FILE"),
      do: raise("CENTRE_TEST_KEYS is set, and a key or manifest file with it. One or the other.")

    config :centre, first_manifest: :test, snapshot_key: :test, test_keys_named: true

  _ ->
    raise "CENTRE_TEST_KEYS is set to something other than public. It is public, or not set."
end

# Where each witness is reached: "1=https://one.example/.well-known/minicrypt,2=https://...".
if list = System.get_env("CENTRE_WITNESSES") do
  witnesses =
    for entry <- String.split(list, ",", trim: true), into: %{} do
      [id, url] = String.split(String.trim(entry), "=", parts: 2)
      {String.to_integer(id), url}
    end

  config :centre, witnesses: witnesses
end

if config_env() == :dev do
  # Reload browser tabs when matching files change.
  config :centre, CentreWeb.Endpoint,
    live_reload: [
      web_console_logger: true,
      patterns: [
        # Static assets, except user uploads
        ~r"priv/static/(?!uploads/).*\.(js|css|png|jpeg|jpg|gif|svg)$"E,
        # Router, Controllers, LiveViews and LiveComponents
        ~r"lib/centre_web/router\.ex$"E,
        ~r"lib/centre_web/(controllers|live|components)/.*\.(ex|heex)$"E
      ]
    ]
end

if config_env() == :prod do
  database_url =
    System.get_env("DATABASE_URL") ||
      raise """
      environment variable DATABASE_URL is missing.
      For example: ecto://USER:PASS@HOST/DATABASE
      """

  maybe_ipv6 = if System.get_env("ECTO_IPV6") in ~w(true 1), do: [:inet6], else: []

  # `DB_SSL=trust`: TLS to Postgres with no check of the server's certificate. It hides the
  # traffic from a listener on the path. It does not tell the centre that the server is the
  # right one (README, "Deploying").
  database_tls =
    case System.get_env("DB_SSL") do
      nil -> []
      "" -> []
      "trust" -> [ssl: [verify: :verify_none]]
      _ -> raise "DB_SSL is set to something other than trust. It is trust, or not set."
    end

  config :centre,
         Centre.Repo,
         [
           url: database_url,
           pool_size: String.to_integer(System.get_env("POOL_SIZE") || "10"),
           socket_options: maybe_ipv6
         ] ++ database_tls

  # The secret key base signs the cookie that holds a page's CSRF token. No protocol secret
  # is made from it.
  secret_key_base =
    System.get_env("SECRET_KEY_BASE") ||
      raise """
      environment variable SECRET_KEY_BASE is missing.
      You can generate one by calling: mix phx.gen.secret
      """

  # The centre's origin, as a device and a browser reach it: `https://` + PHX_HOST, and the
  # port where it is not 443. The link of "Add a phone" and every URL the centre writes are
  # made from it. It is not the port a listener binds: a container's port may be published
  # under another number.
  host = System.get_env("PHX_HOST") || "example.com"
  origin_port = String.to_integer(System.get_env("CENTRE_ORIGIN_PORT", "443"))

  # The address the plain listener binds. In service it is the loopback address, so that the
  # TLS listener is the only one another machine or container reaches. A centre behind a
  # proxy names the address its proxy connects to, or `::` for every interface.
  {:ok, plain_ip} =
    System.get_env("CENTRE_HTTP_IP", "127.0.0.1") |> String.to_charlist() |> :inet.parse_address()

  config :centre, :dns_cluster_query, System.get_env("DNS_CLUSTER_QUERY")

  config :centre, CentreWeb.Endpoint,
    url: [host: host, port: origin_port, scheme: "https"],
    http: [ip: plain_ip],
    secret_key_base: secret_key_base
end
