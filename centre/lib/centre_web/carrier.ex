defmodule CentreWeb.Carrier do
  @moduledoc """
  Reads from a `Plug.Conn` the facts that `Centre.Carrier` classifies a connection by.

  The TLS group is not part of Plug's interface. It is read from Erlang's `ssl` through the
  socket that Bandit holds for an HTTP/1 connection. Bandit's structures are its own, so every
  step matches defensively, and a connection whose socket cannot be reached is one whose key
  exchange the centre cannot learn. An HTTP/2 stream has no socket of its own, which is why the centre's TLS listener
  offers HTTP/1.1 only.
  """

  @doc "The carrier of a request."
  @spec of(Plug.Conn.t()) :: Centre.Carrier.t()
  def of(conn) do
    header = Centre.Carrier.proxy_kex_header()

    Centre.Carrier.classify(%{
      proxy_kex: header && List.first(Plug.Conn.get_req_header(conn, header)),
      tls: tls(conn),
      peer: conn.remote_ip
    })
  end

  defp tls(%Plug.Conn{scheme: :https} = conn) do
    with {_adapter, %{transport: %{socket: %{socket: socket}}}} <- conn.adapter,
         {:ok, info} <- ssl_info(socket) do
      %{group: info[:selected_group], version: info[:protocol]}
    else
      _ -> %{group: nil, version: nil}
    end
  end

  defp tls(_conn), do: nil

  defp ssl_info(socket) do
    :ssl.connection_information(socket, [:protocol, :selected_group])
  catch
    _, _ -> :error
  end
end
