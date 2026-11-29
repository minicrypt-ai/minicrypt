defmodule CentreWeb.Origin do
  @moduledoc """
  The centre's origin, as the settings state it: the scheme, `PHX_HOST`, and
  `CENTRE_ORIGIN_PORT` where the port is not the scheme's own.

  `CentreWeb.Endpoint.url/0` is the origin whole. The link of "Add a phone" and the endpoint
  each page names are made from it, so both carry the port.
  """

  @doc """
  The host, and the port where it is not the scheme's own: `centre.example`, or
  `centre.example:4443`. A request that came over plain HTTP is sent on to `https://` and
  this (`force_ssl` in `config/prod.exs`).
  """
  def authority(url \\ CentreWeb.Endpoint.struct_url())

  def authority(%URI{scheme: "https", host: host, port: 443}), do: host
  def authority(%URI{scheme: "http", host: host, port: 80}), do: host
  def authority(%URI{host: host, port: port}), do: "#{host}:#{port}"
end
