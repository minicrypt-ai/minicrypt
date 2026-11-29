defmodule CentreWeb.PhoneController do
  @moduledoc """
  "Add a phone": where this centre is, as a link and a QR code of it.

  The page makes nothing and shows no secret. A network component is one the device fetched
  itself, over its own TLS connection (section 6.2), so the phone sends its own
  `ComponentRequest` to the endpoint the link names. `Centre.Link` says what the link holds.
  """
  use CentreWeb, :controller

  def new(conn, _params) do
    origin = CentreWeb.Endpoint.url()
    centre_id = Centre.Runtime.centre_id()
    # No link where the origin is not `https`: a reader would refuse it (profile, 7.3).
    link = Centre.Link.centre(origin, centre_id)

    render(conn, :new,
      page_title: "Add a phone",
      link: link,
      endpoint: origin <> "/.well-known/minicrypt",
      centre_id: centre_id,
      qr: link && qr(link)
    )
  end

  defp qr(link),
    do: link |> EQRCode.encode() |> EQRCode.svg(viewbox: true, background_color: :transparent)
end
