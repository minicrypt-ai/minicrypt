defmodule Centre.DeployTest do
  @moduledoc """
  What a centre in service is told by its environment: `config/runtime.exs` read as a release
  reads it, the files it is given, and a certificate renewed under a running listener.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Centre.Test.Tls

  defmodule Ok do
    @moduledoc false
    def init(opts), do: opts
    def call(conn, _opts), do: Plug.Conn.send_resp(conn, 200, "ok")
  end

  @settings ~w(DATABASE_URL SECRET_KEY_BASE PHX_HOST PORT DB_SSL POOL_SIZE ECTO_IPV6
               CENTRE_ORIGIN_PORT CENTRE_HTTP_IP CENTRE_TLS_CERT CENTRE_TLS_KEY CENTRE_TLS_PORT
               CENTRE_TLS_IP CENTRE_ID
               CENTRE_KEX_HEADER CENTRE_KEX_PROXY CENTRE_SNAPSHOT_KEY_FILE CENTRE_MANIFEST_FILE
               CENTRE_WITNESSES CENTRE_TEST_KEYS PHX_SERVER DNS_CLUSTER_QUERY)

  # `config/runtime.exs` as a release in service reads it, under these settings and no others.
  defp runtime(settings) do
    before = for name <- @settings, do: {name, System.get_env(name)}
    for name <- @settings, do: System.delete_env(name)

    System.put_env(
      Map.merge(
        %{"DATABASE_URL" => "ecto://centre:word@db.example/centre", "SECRET_KEY_BASE" => "x"},
        settings
      )
    )

    try do
      Config.Reader.read!("config/runtime.exs", env: :prod, target: :host)
    after
      for {name, value} <- before do
        if value, do: System.put_env(name, value), else: System.delete_env(name)
      end
    end
  end

  defp endpoint(settings), do: runtime(settings)[:centre][CentreWeb.Endpoint]

  # The port of this endpoint in the tests, which its URL carries.
  defp port, do: CentreWeb.Endpoint.config(:http)[:port]
  defp repo(settings), do: runtime(settings)[:centre][Centre.Repo]

  describe "the origin" do
    test "is https at PHX_HOST, on port 443 unless CENTRE_ORIGIN_PORT names another" do
      assert endpoint(%{"PHX_HOST" => "centre.example"})[:url] ==
               [host: "centre.example", port: 443, scheme: "https"]

      assert endpoint(%{"PHX_HOST" => "centre.example", "CENTRE_ORIGIN_PORT" => "4443"})[:url] ==
               [host: "centre.example", port: 4443, scheme: "https"]
    end

    test "is not the port a listener binds" do
      settings = %{"PHX_HOST" => "centre.example", "CENTRE_TLS_PORT" => "8443", "PORT" => "8080"}
      assert endpoint(settings)[:url][:port] == 443
    end

    test "is written with its port: in the link, and where plain HTTP is sent on" do
      # What Phoenix makes of `url: [host: _, port: 4443, scheme: "https"]`.
      url = %URI{scheme: "https", host: "centre.example", port: 4443}
      assert URI.to_string(url) == "https://centre.example:4443"
      assert CentreWeb.Origin.authority(url) == "centre.example:4443"
      assert CentreWeb.Origin.authority(%{url | port: 443}) == "centre.example"

      assert CentreWeb.Origin.authority(%URI{scheme: "http", host: "127.0.0.1", port: 80}) ==
               "127.0.0.1"

      # This endpoint's own, in the tests.
      assert CentreWeb.Origin.authority() == "127.0.0.1:#{port()}"

      assert Centre.Link.centre("https://centre.example:4443", 1) ==
               "minicrypt:centre?v=1&u=https%3A%2F%2Fcentre.example%3A4443&c=1"
    end
  end

  describe "the listeners" do
    test "the plain one binds the loopback address unless CENTRE_HTTP_IP names another" do
      assert endpoint(%{})[:http] == [port: 4000, ip: {127, 0, 0, 1}]
      assert endpoint(%{"PORT" => "8080"})[:http] == [port: 8080, ip: {127, 0, 0, 1}]
      assert endpoint(%{"CENTRE_HTTP_IP" => "::"})[:http][:ip] == {0, 0, 0, 0, 0, 0, 0, 0}
      assert endpoint(%{"CENTRE_HTTP_IP" => "10.0.0.7"})[:http][:ip] == {10, 0, 0, 7}
      assert_raise MatchError, fn -> endpoint(%{"CENTRE_HTTP_IP" => "localhost"}) end
    end

    test "the TLS one is there where a certificate is named, and speaks HTTP/1.1 only" do
      assert endpoint(%{})[:https] == nil

      settings = %{
        "CENTRE_TLS_CERT" => "/run/tls/cert.pem",
        "CENTRE_TLS_KEY" => "/run/tls/key.pem"
      }

      assert endpoint(settings)[:https] == [
               ip: {0, 0, 0, 0},
               port: 4443,
               certfile: "/run/tls/cert.pem",
               keyfile: "/run/tls/key.pem",
               http_2_options: [enabled: false]
             ]

      assert endpoint(Map.put(settings, "CENTRE_TLS_PORT", "443"))[:https][:port] == 443
      every = {0, 0, 0, 0, 0, 0, 0, 0}
      assert endpoint(Map.put(settings, "CENTRE_TLS_IP", "::"))[:https][:ip] == every

      assert_raise System.EnvError, fn ->
        endpoint(%{"CENTRE_TLS_CERT" => "/run/tls/cert.pem"})
      end
    end

    test "with no proxy named, a plain connection is refused and no header is read" do
      assert runtime(%{})[:centre][Centre.Carrier] == nil
      # What stands where the release sets nothing (config/config.exs, config/prod.exs).
      built = Config.Reader.read!("config/config.exs", env: :prod)[:centre]
      assert built[Centre.Carrier] == [plain: :refuse, proxy_kex_header: nil]
      assert built[:snapshot_key] == nil
      assert built[:first_manifest] == nil
    end

    test "plain HTTP is sent on to the origin with its port, and the health path is not" do
      built = Config.Reader.read!("config/config.exs", env: :prod)[:centre]
      tls = built[CentreWeb.Endpoint][:force_ssl]
      assert tls[:host] == {CentreWeb.Origin, :authority, []}
      assert tls[:exclude][:paths] == ["/health"]
      assert tls[:hsts] == false

      # Plug.SSL with those options, and this endpoint's origin.
      options = Plug.SSL.init(tls)
      sent_on = Plug.SSL.call(Plug.Test.conn(:get, "http://centre.example/phone"), options)
      assert sent_on.status == 301
      there = "https://127.0.0.1:#{port()}/phone"
      assert Plug.Conn.get_resp_header(sent_on, "location") == [there]

      health = Plug.SSL.call(Plug.Test.conn(:get, "http://centre.example/health"), options)
      refute health.halted

      over_tls = Plug.SSL.call(Plug.Test.conn(:get, "https://centre.example/phone"), options)
      refute over_tls.halted
      assert Plug.Conn.get_resp_header(over_tls, "strict-transport-security") == []
    end
  end

  describe "the database" do
    test "DB_SSL=trust is TLS with no check of the certificate, and nothing else is taken" do
      assert repo(%{})[:ssl] == nil
      assert repo(%{"DB_SSL" => ""})[:ssl] == nil
      assert repo(%{"DB_SSL" => "trust"})[:ssl] == [verify: :verify_none]
      assert repo(%{"DB_SSL" => "trust"})[:url] == "ecto://centre:word@db.example/centre"

      for other <- ["true", "TRUST", "verify", "1", "require"] do
        assert_raise RuntimeError, ~r/DB_SSL/, fn -> repo(%{"DB_SSL" => other}) end
      end
    end

    test "a connection made with DB_SSL=trust is under TLS, where the server offers it" do
      # The tests' own server. Ubuntu's Postgres offers TLS with a self-signed certificate,
      # which is what `trust` is for. A server with TLS off is not asked.
      offered? = fn pid -> Postgrex.query!(pid, "show ssl", []).rows == [["on"]] end
      under_tls = "select ssl from pg_stat_ssl where pid = pg_backend_pid()"

      options =
        Keyword.take(Centre.Repo.config(), [:hostname, :port, :username, :password, :database])

      {:ok, plain} = Postgrex.start_link(options)

      if offered?.(plain) do
        assert Postgrex.query!(plain, under_tls, []).rows == [[false]]

        {:ok, tls} = Postgrex.start_link(options ++ [ssl: repo(%{"DB_SSL" => "trust"})[:ssl]])
        assert Postgrex.query!(tls, under_tls, []).rows == [[true]]
        GenServer.stop(tls)
      end

      GenServer.stop(plain)
    end
  end

  describe "the centre's number" do
    test "is 1 unless CENTRE_ID names another, from 0 to 65535" do
      built = Config.Reader.read!("config/config.exs", env: :prod)[:centre]
      assert built[:protocol][:centre_id] == 1
      assert runtime(%{})[:centre][:protocol] == nil

      assert runtime(%{"CENTRE_ID" => "7"})[:centre][:protocol] == [centre_id: 7]
      assert runtime(%{"CENTRE_ID" => "0"})[:centre][:protocol] == [centre_id: 0]
      assert runtime(%{"CENTRE_ID" => "65535"})[:centre][:protocol] == [centre_id: 65_535]
      assert_raise RuntimeError, ~r/CENTRE_ID/, fn -> runtime(%{"CENTRE_ID" => "65536"}) end
      assert_raise RuntimeError, ~r/CENTRE_ID/, fn -> runtime(%{"CENTRE_ID" => "-1"}) end
      assert_raise ArgumentError, fn -> runtime(%{"CENTRE_ID" => "one"}) end
    end
  end

  describe "test keys" do
    test "CENTRE_TEST_KEYS=public names the governance of test keys, and nothing else does" do
      assert runtime(%{})[:centre][:snapshot_key] == nil
      assert runtime(%{})[:centre][:first_manifest] == nil

      centre = runtime(%{"CENTRE_TEST_KEYS" => "public"})[:centre]
      assert centre[:snapshot_key] == :test
      assert centre[:first_manifest] == :test

      for other <- ["1", "true", "yes", ""] do
        assert_raise RuntimeError, ~r/CENTRE_TEST_KEYS/, fn ->
          runtime(%{"CENTRE_TEST_KEYS" => other})
        end
      end
    end

    test "test keys and a key file are not given together" do
      for file <- ["CENTRE_SNAPSHOT_KEY_FILE", "CENTRE_MANIFEST_FILE"] do
        assert_raise RuntimeError, ~r/One or the other/, fn ->
          runtime(%{"CENTRE_TEST_KEYS" => "public", file => "/run/secrets/file"})
        end
      end

      centre = runtime(%{"CENTRE_SNAPSHOT_KEY_FILE" => "/run/secrets/seed"})[:centre]
      assert centre[:snapshot_key] == {:file, "/run/secrets/seed"}
    end
  end

  describe "the files a centre is given" do
    @describetag :tmp_dir

    test "a named file that cannot be read stops the start, by the setting's name", %{
      tmp_dir: dir
    } do
      present = Path.join(dir, "cert.pem")
      File.write!(present, "public")
      absent = Path.join(dir, "absent")

      assert Centre.Settings.check!([{"CENTRE_TLS_CERT", present, :public}]) == []

      both = [{"CENTRE_TLS_CERT", present, :public}, {"CENTRE_TLS_KEY", absent, :secret}]
      message = ~r/CENTRE_TLS_KEY names .*absent, which cannot be read: enoent/
      assert_raise RuntimeError, message, fn -> Centre.Settings.check!(both) end
    end

    test "a secret file that others can read is named in a warning, and its content is not", %{
      tmp_dir: dir
    } do
      key = Path.join(dir, "key.pem")
      File.write!(key, "the content of the key file")
      File.chmod!(key, 0o400)
      assert Centre.Settings.check!([{"CENTRE_TLS_KEY", key, :secret}]) == []

      setting = "CENTRE_TLS_KEY"

      for mode <- [0o440, 0o404, 0o644] do
        File.chmod!(key, mode)

        log =
          capture_log(fn ->
            assert Centre.Settings.check!([{"CENTRE_TLS_KEY", key, :secret}]) == [setting]
          end)

        assert log =~ "CENTRE_TLS_KEY"
        refute log =~ "the content of the key file"
      end

      # A file that holds no secret may be read by anyone.
      File.chmod!(key, 0o644)
      assert Centre.Settings.check!([{"CENTRE_TLS_CERT", key, :public}]) == []
    end

    test "a seed file of the wrong length stops the start", %{tmp_dir: dir} do
      seed = Path.join(dir, "seed")
      old = Application.get_env(:centre, :snapshot_key)
      on_exit(fn -> Application.put_env(:centre, :snapshot_key, old) end)
      Application.put_env(:centre, :snapshot_key, {:file, seed})

      File.write!(seed, :binary.copy(<<7>>, 95))
      File.chmod!(seed, 0o400)
      assert {"CENTRE_SNAPSHOT_KEY_FILE", seed, :secret} in Centre.Settings.files()
      assert_raise ArgumentError, ~r/96 bytes/, fn -> Centre.Settings.check!() end

      # 96 bytes, and 192 hexadecimal characters with a line end, are both a seed.
      File.chmod!(seed, 0o600)
      File.write!(seed, :binary.copy(<<7>>, 96))
      File.chmod!(seed, 0o400)
      assert Centre.Settings.check!() == []
      key = Centre.Layer5.Keys.snapshot_key()

      File.chmod!(seed, 0o600)
      File.write!(seed, Base.encode16(:binary.copy(<<7>>, 96), case: :lower) <> "\n")
      File.chmod!(seed, 0o400)
      assert Centre.Settings.check!() == []
      assert Centre.Layer5.Keys.snapshot_key() == key
    end
  end

  describe "a renewed certificate" do
    @describetag :tmp_dir

    @client [verify: :verify_none, active: false, mode: :binary]

    # The certificate a listener serves to a new connection, as its SHA-256.
    defp served(port) do
      {:ok, socket} = :ssl.connect(~c"localhost", port, @client, 5_000)
      {:ok, der} = :ssl.peercert(socket)
      :ssl.close(socket)
      :crypto.hash(:sha256, der)
    end

    defp print(certfile) do
      [{:Certificate, der, _} | _] = :public_key.pem_decode(File.read!(certfile))
      :crypto.hash(:sha256, der)
    end

    defp pair(dir, name) do
      sub = Path.join(dir, name)
      File.mkdir_p!(sub)
      Tls.certificate(sub)
    end

    defp wait_until(fun, tries \\ 100) do
      cond do
        fun.() -> true
        tries == 0 -> false
        true -> Process.sleep(50) && wait_until(fun, tries - 1)
      end
    end

    setup %{tmp_dir: dir} do
      first = pair(dir, "first")
      second = pair(dir, "second")
      live = %{certfile: Path.join(dir, "cert.pem"), keyfile: Path.join(dir, "key.pem")}
      File.cp!(first.certfile, live.certfile)
      File.cp!(first.keyfile, live.keyfile)
      # What another test left in the cache of `ssl` is not this test's business.
      :ssl.clear_pem_cache()
      port = Tls.listen(Centre.DeployTest.Ok, live)
      assert served(port) == print(first.certfile)
      refute print(first.certfile) == print(second.certfile)
      {:ok, port: port, first: first, second: second, live: live}
    end

    test "is served to new connections with no restart, once the centre has looked", ctx do
      %{port: port, first: first, second: second, live: live} = ctx
      start_supervised!({Centre.TlsFiles, files: [live.certfile, live.keyfile], every: 50})

      # Written over in place, as a mounted file is.
      File.write!(live.certfile, File.read!(second.certfile))
      File.write!(live.keyfile, File.read!(second.keyfile))
      assert wait_until(fn -> served(port) == print(second.certfile) end)

      # Moved into place, with a modification time in the past, as a file made earlier has.
      # Erlang's `ssl` alone would not see this one.
      for {from, to} <- [{first.certfile, live.certfile}, {first.keyfile, live.keyfile}] do
        File.cp!(from, to <> ".new")
        File.touch!(to <> ".new", System.os_time(:second) - 86_400)
        File.rename!(to <> ".new", to)
      end

      assert wait_until(fn -> served(port) == print(first.certfile) end)
      # The listener is the one that was started: the same port, never closed.
      assert Tls.get(port, "/", [:x25519]) == "ok"
    end

    test "is not served by Erlang's ssl alone: it keeps what it read", ctx do
      %{port: port, first: first, second: second, live: live} = ctx

      # Moved into place with a modification time in the past. No process of the centre looks.
      for {from, to} <- [{second.certfile, live.certfile}, {second.keyfile, live.keyfile}] do
        File.cp!(from, to <> ".new")
        File.touch!(to <> ".new", System.os_time(:second) - 86_400)
        File.rename!(to <> ".new", to)
      end

      assert print(live.certfile) == print(second.certfile)
      assert served(port) == print(first.certfile)
      Process.sleep(300)
      assert served(port) == print(first.certfile)
    end

    test "a connection that was open keeps its certificate", ctx do
      %{port: port, first: first, second: second, live: live} = ctx
      {:ok, open} = :ssl.connect(~c"localhost", port, @client, 5_000)
      start_supervised!({Centre.TlsFiles, files: [live.certfile, live.keyfile], every: 50})
      File.write!(live.certfile, File.read!(second.certfile))
      File.write!(live.keyfile, File.read!(second.keyfile))
      assert wait_until(fn -> served(port) == print(second.certfile) end)

      {:ok, der} = :ssl.peercert(open)
      assert :crypto.hash(:sha256, der) == print(first.certfile)
      :ok = :ssl.send(open, "GET / HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")
      assert {:ok, "HTTP/1.1 200" <> _} = :ssl.recv(open, 0, 5_000)
      :ssl.close(open)
    end
  end
end
