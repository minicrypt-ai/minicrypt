defmodule Centre.Registry.Fetch do
  @moduledoc """
  Fetches a site's `SignedRecord` from the site's own URL, over certificate-authenticated TLS
  (profile, section 7.1).

  The name comes from whoever sent the registration, so the centre is careful about where it
  lets itself be sent:

  - HTTPS only, to the host and port of the service name. The path is fixed.
  - No redirect is followed. A redirect is a failure.
  - The host must resolve to a public address. The centre connects to the address it checked,
    and verifies the certificate for the name.
  - The body is read up to the size of the largest `SignedRecord` and no further.

  `config :centre, Centre.Registry.Fetch, allow_private: true` lets a development centre reach
  a site on the same machine. `cacertfile` names the roots to trust in place of the system's.
  """

  @path "/.well-known/minicrypt"

  @doc "Returns `{:ok, body}` or `{:error, reason}`. `service_name` is canonical (section 6.9)."
  @spec get(String.t(), pos_integer) :: {:ok, binary} | {:error, atom}
  def get(service_name, max_size) do
    {host, port} = split(service_name)

    with {:ok, address} <- resolve(host) do
      authority = if port == 443, do: host, else: "#{host}:#{port}"

      request =
        Req.new(
          url: %URI{
            scheme: "https",
            host: :inet.ntoa(address) |> to_string(),
            port: port,
            path: @path
          },
          headers: [{"host", authority}, {"accept", "application/vnd.minicrypt"}],
          redirect: false,
          retry: false,
          decode_body: false,
          compressed: false,
          receive_timeout: 10_000,
          connect_options: [timeout: 5_000, hostname: host, transport_opts: transport_opts()],
          into: fn {:data, data}, {req, resp} ->
            body = resp.body <> data

            if byte_size(body) > max_size,
              do: {:halt, {req, %{resp | body: :too_large}}},
              else: {:cont, {req, %{resp | body: body}}}
          end
        )

      case Req.get(request) do
        {:ok, %Req.Response{status: 200, body: body}} when is_binary(body) -> {:ok, body}
        {:ok, %Req.Response{body: :too_large}} -> {:error, :too_large}
        {:ok, %Req.Response{}} -> {:error, :status}
        {:error, _} -> {:error, :unreachable}
      end
    end
  end

  defp split(service_name) do
    case String.split(service_name, ":") do
      [host] -> {host, 443}
      [host, port] -> {host, String.to_integer(port)}
    end
  end

  defp resolve(host) do
    case :inet.getaddr(String.to_charlist(host), :inet) do
      {:ok, address} ->
        if public?(address) or allow_private?(),
          do: {:ok, address},
          else: {:error, :private_address}

      {:error, _} ->
        {:error, :unresolved}
    end
  end

  defp allow_private?, do: settings()[:allow_private] == true

  defp transport_opts do
    case settings()[:cacertfile] do
      nil -> []
      file -> [cacertfile: file]
    end
  end

  defp settings, do: Application.get_env(:centre, __MODULE__, [])

  # Loopback, private, link-local, carrier-grade NAT, multicast and reserved ranges are not
  # public.
  defp public?({a, b, _, _}) do
    not (a in [0, 10, 127] or a >= 224 or
           (a == 100 and b in 64..127) or
           (a == 169 and b == 254) or
           (a == 172 and b in 16..31) or
           (a == 192 and b == 168) or
           (a == 192 and b == 0) or
           (a == 198 and b in 18..19))
  end
end
