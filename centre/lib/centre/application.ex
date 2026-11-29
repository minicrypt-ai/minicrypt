defmodule Centre.Application do
  # See https://elixir.hexdocs.pm/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  require Logger

  @impl true
  def start(_type, _args) do
    # A file a setting names and the centre cannot read stops the start here.
    Centre.Settings.check!()

    if Application.get_env(:centre, :snapshot_key) == :test and
         Application.get_env(:centre, :test_keys_named, false),
       do: Logger.warning("This centre runs under test keys. Their seeds are public.")

    children =
      [
        CentreWeb.Telemetry,
        Centre.Repo,
        {DNSCluster, query: Application.get_env(:centre, :dns_cluster_query) || :ignore},
        {Phoenix.PubSub, name: Centre.PubSub}
      ] ++
        tls_files() ++
        [
          # Start to serve requests, typically the last entry
          CentreWeb.Endpoint
        ]

    children =
      if Application.get_env(:centre, :sweep, true),
        do: children ++ [Centre.Sweeper],
        else: children

    # The manifest the centre starts from (10.3): a file it was given, or, for development,
    # the governance of test keys.
    children = children ++ [{Task, &first_manifest/0}]

    # See https://elixir.hexdocs.pm/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: Centre.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # Where the centre has a TLS listener of its own, the process that sees a renewed
  # certificate (`Centre.TlsFiles`).
  defp tls_files do
    case Application.get_env(:centre, CentreWeb.Endpoint, [])[:https] do
      nil -> []
      https -> [{Centre.TlsFiles, files: [https[:certfile], https[:keyfile]]}]
    end
  end

  # A database that is away, or not yet migrated, is asked again every five seconds: the
  # centre and `bin/migrate` may start in either order.
  defp first_manifest do
    case Application.get_env(:centre, :first_manifest) do
      nil ->
        :ok

      :test ->
        Centre.Layer5.TestGovernance.install()

      {:file, path} ->
        with {:error, reason} when reason != :held <-
               Centre.Layer5.pin_manifest(File.read!(path)) do
          Logger.error("CENTRE_MANIFEST_FILE holds no manifest to take: #{inspect(reason)}")
        end
    end
  rescue
    _ in [Postgrex.Error, DBConnection.ConnectionError] ->
      Process.sleep(Application.get_env(:centre, :first_manifest_retry, 5_000))
      first_manifest()
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl true
  def config_change(changed, _new, removed) do
    CentreWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
