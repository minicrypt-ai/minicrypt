defmodule CentreWeb.Health do
  @moduledoc """
  `GET /health` answers 200 with the two bytes `ok`.

  It says that the node runs and that the listener asked answers. It is no part of the
  protocol. It asks the database nothing, reads no file, no key and no cookie, and sets none.
  It says nothing of the database: a centre whose database is away answers `ok` here.

  The plug sits in the endpoint before the request log, so a check every few seconds leaves
  no line.
  """

  @behaviour Plug

  import Plug.Conn

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%Plug.Conn{path_info: ["health"], method: method} = conn, _opts)
      when method in ["GET", "HEAD"] do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_content_type("text/plain")
    |> send_resp(200, "ok")
    |> halt()
  end

  def call(conn, _opts), do: conn
end
