defmodule Centre.Test.Tls do
  @moduledoc """
  A real TLS listener on this machine, for the two things only a real handshake can show:
  which key exchange the centre reads from a connection, and what the centre accepts when it
  fetches a site's record.
  """

  @doc """
  Makes a root, and a key and certificate for the name `localhost` under it, in `dir`. The
  certificate names no address, so a client that checks it against 127.0.0.1 refuses it. Erlang's `ssl`
  does not take a self-signed certificate from a peer, so the root is a certificate of its own.
  """
  def certificate(dir) do
    path = &Path.join(dir, &1)
    File.write!(path.("ext.cnf"), "subjectAltName=DNS:localhost\n")
    ec = ~w(-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes)

    openssl(
      ~w(req -x509 -days 2 -subj) ++
        ["/CN=Test root"] ++ ec ++ ["-keyout", path.("ca.key"), "-out", path.("ca.pem")]
    )

    openssl(
      ~w(req -subj /CN=localhost) ++
        ec ++ ["-keyout", path.("key.pem"), "-out", path.("leaf.csr")]
    )

    openssl(
      ~w(x509 -req -days 2 -CAcreateserial) ++
        ["-in", path.("leaf.csr"), "-CA", path.("ca.pem"), "-CAkey", path.("ca.key")] ++
        ["-extfile", path.("ext.cnf"), "-out", path.("cert.pem")]
    )

    %{keyfile: path.("key.pem"), certfile: path.("cert.pem"), cacertfile: path.("ca.pem")}
  end

  defp openssl(args) do
    {_, 0} = System.cmd("openssl", args, stderr_to_stdout: true)
  end

  @doc "Starts an HTTP/1.1 listener over TLS that serves `plug`. Returns its port."
  def listen(plug, %{keyfile: key, certfile: cert}) do
    {:ok, server} =
      Bandit.start_link(
        plug: plug,
        scheme: :https,
        ip: {127, 0, 0, 1},
        port: 0,
        keyfile: key,
        certfile: cert,
        http_2_options: [enabled: false],
        startup_log: false
      )

    {:ok, {_address, port}} = ThousandIsland.listener_info(server)
    port
  end

  @doc """
  Whether this machine's Erlang `ssl` says which group a connection used. OTP 29.1.3 does.
  OTP 29.0.2 does not: `selected_group` is absent from what it reports of a connection.
  """
  def reports_group?(port) do
    {:ok, socket} =
      :ssl.connect(~c"localhost", port,
        verify: :verify_none,
        versions: [:"tlsv1.3"],
        active: false
      )

    {:ok, info} = :ssl.connection_information(socket, [:selected_group])
    :ssl.close(socket)
    Keyword.has_key?(info, :selected_group)
  end

  @doc """
  The version of this machine's OTP as three numbers, `{29, 1, 3}`, from the file an
  installation holds. `nil` where there is no such file.
  """
  def otp_version do
    release = :erlang.system_info(:otp_release)
    file = Path.join([:code.root_dir(), "releases", release, "OTP_VERSION"])
    numbers = ~r/\A(\d+)\.(\d+)(?:\.(\d+))?/

    with {:ok, text} <- File.read(file),
         [_ | _] = parts <- Regex.run(numbers, text, capture: :all_but_first) do
      [major, minor, patch] = Enum.map(parts ++ ["0"], &String.to_integer/1) |> Enum.take(3)
      {major, minor, patch}
    else
      _ -> nil
    end
  end

  @doc "One HTTP/1.1 GET over a TLS 1.3 connection that offers `groups` only. Returns the body."
  def get(port, path, groups) do
    {:ok, socket} =
      :ssl.connect(~c"localhost", port,
        verify: :verify_none,
        versions: [:"tlsv1.3"],
        supported_groups: groups,
        active: false,
        mode: :binary
      )

    :ok =
      :ssl.send(socket, "GET #{path} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n")

    response = read(socket, "")
    :ssl.close(socket)
    [_head, body] = String.split(response, "\r\n\r\n", parts: 2)
    body
  end

  defp read(socket, acc) do
    case :ssl.recv(socket, 0, 5_000) do
      {:ok, data} -> read(socket, acc <> data)
      {:error, _} -> acc
    end
  end
end
