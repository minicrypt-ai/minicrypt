defmodule CentreWeb.MinicryptPlug do
  @moduledoc """
  The centre's endpoint of *Minicrypt over HTTP* (Draft 0.2).

      POST /.well-known/minicrypt
      Content-Type: application/vnd.minicrypt

  The body is one message and the response body is the reply, `Refused`, or empty. Nothing
  else carries meaning (section 2 of the profile).

  | Request | Response |
  | --- | --- |
  | Handled as Minicrypt | 200, `application/vnd.minicrypt` |
  | Another method | 405 |
  | Another media type, or a content coding | 415 |
  | A body larger than an `ExchangeRequest` at its limit | 413 |
  | A `RevokeRequest` while the store is away | 503 |

  A body of the right media type that does not decode is handled as Minicrypt: 200 with
  `Refused` (section 3.2 of the profile). The status and the headers are chosen before the
  message is read, so nothing in them depends on which check failed (section 5.10 of the
  specification).

  What layer 5 publishes is fetched with a `GET` below the same URL (section 7.1 of the
  profile):

  | Path below `/.well-known/minicrypt` | Body |
  | --- | --- |
  | `/manifest/` + version, in decimal | The `ManifestMessage` for that version |
  | `/policy` | The `PolicyMessage` the centre holds |
  | `/snapshot` | A `SnapshotMessage`: the latest snapshot and the witness signatures held |
  | `/site/` + `site_id`, 32 hex digits | A `SiteAnswer` under the latest snapshot |
  | `/cert/` + `cert_id`, 32 hex digits | An `OnlineKeyCert` |

  The answer is 200 with the structure, or 404 with an empty body. The bytes are those of the
  fetch of the centre channel, kinds 2 to 6: both come from `Centre.Service.fetch/2`. The
  limit on a body does not apply to them.

  Every response carries `Cache-Control: no-store`. The profile lets an answer to a `GET` be
  cached. This centre does not ask for it.

  The plug sits in the endpoint before the parsers, the session and the request logger. It
  reads no cookie and sets none, and the body is never logged.
  """

  @behaviour Plug

  import Plug.Conn

  @media_type "application/vnd.minicrypt"

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%Plug.Conn{path_info: [".well-known", "minicrypt" | below]} = conn, _opts) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> serve(below)
    |> halt()
  end

  def call(conn, _opts), do: conn

  defp serve(%Plug.Conn{method: "POST"} = conn, []) do
    cond do
      media_type(conn) != @media_type -> send_resp(conn, 415, "")
      content_coding?(conn) -> send_resp(conn, 415, "")
      true -> read_and_handle(conn)
    end
  end

  defp serve(%Plug.Conn{method: "GET"} = conn, below) do
    with {kind, key} <- fetch_of(below),
         {:ok, data} <- Centre.Service.fetch(kind, key) do
      conn |> put_resp_content_type(@media_type, nil) |> send_resp(200, data)
    else
      # Profile, 7.1: "A centre and a witness answer 404 to a `GET` of the URL itself: only a
      # site serves something there." And 404 for anything the centre does not hold.
      _ -> send_resp(conn, 404, "")
    end
  end

  defp serve(conn, []), do: conn |> put_resp_header("allow", "GET, POST") |> send_resp(405, "")
  defp serve(conn, _below), do: conn |> put_resp_header("allow", "GET") |> send_resp(405, "")

  # The fetch of 12.6 that a path stands for: `{kind, key}`, or `nil`.
  defp fetch_of(["manifest", version]) do
    # "A number in decimal has no leading zero."
    case Integer.parse(version) do
      {n, ""} when n in 0..0xFFFFFFFF ->
        if Integer.to_string(n) == version, do: {6, <<n::32>>}

      _ ->
        nil
    end
  end

  defp fetch_of(["policy"]), do: {4, <<>>}
  defp fetch_of(["snapshot"]), do: {5, <<>>}
  defp fetch_of(["site", hex]), do: identifier(3, hex)
  defp fetch_of(["cert", hex]), do: identifier(2, hex)
  defp fetch_of(_), do: nil

  # "Hex digits are lower-case."
  defp identifier(kind, hex) do
    case Base.decode16(hex, case: :lower) do
      {:ok, <<id::binary-16>>} -> {kind, id}
      _ -> nil
    end
  end

  defp read_and_handle(conn) do
    max = Centre.Service.max_body()

    case read_body(conn, length: max, read_length: 65_536, read_timeout: 15_000) do
      {:ok, body, conn} ->
        case Centre.Service.handle(body, CentreWeb.Carrier.of(conn)) do
          {:reply, bytes} -> reply(conn, bytes)
          :empty -> reply(conn, "")
          {:refused, _reason} -> reply(conn, refused())
          # A revocation the store could not look at. Section 8: "Send it until the centre
          # answers 200." This is not that answer, and the device sends it again.
          :unavailable -> send_resp(conn, 503, "")
        end

      {:more, _partial, conn} ->
        send_resp(conn, 413, "")

      {:error, _reason} ->
        send_resp(conn, 400, "")
    end
  end

  defp reply(conn, body),
    do: conn |> put_resp_content_type(@media_type, nil) |> send_resp(200, body)

  # The media type alone, without parameters, in lower case.
  defp media_type(conn) do
    case get_req_header(conn, "content-type") do
      [value | _] -> value |> String.split(";") |> hd() |> String.trim() |> String.downcase()
      [] -> nil
    end
  end

  # A sender applies no content coding, and a server answers 415 to a request that names one.
  # `identity` is not one (sections 3.1 and 3.2 of the profile).
  defp content_coding?(conn) do
    case get_req_header(conn, "content-encoding") do
      [] -> false
      values -> Enum.any?(values, &(String.downcase(String.trim(&1)) != "identity"))
    end
  end

  defp refused do
    {:ok, bytes} = Minicrypt.Core.Wire.encode(:refused, %{})
    bytes
  end
end
