defmodule CentreWeb.SiteController do
  @moduledoc """
  "Register a site": how a site registers itself, and what the centre holds for a name.

  A site registers by sending the centre its `SiteRegistration` (section 10.7). The record in
  it is signed by the site's identity key, which stays offline, so a web form has nothing to
  add: the page says where the message goes and what the centre checks. It takes no upload.

  The centre's reply to a registration says nothing that can be relied on. What it accepted is
  in the site's entry in the next snapshot (12.11). The form on this page reads that entry
  for a name, from the latest snapshot.
  """
  use CentreWeb, :controller

  alias Centre.Protocol.Registration

  def show(conn, params) do
    render(conn, :show,
      page_title: "Register a site",
      endpoint: CentreWeb.Endpoint.url() <> "/.well-known/minicrypt",
      name: params["name"] || "",
      found: lookup(params["name"])
    )
  end

  defp lookup(nil), do: nil

  defp lookup(input) do
    name = String.trim(input)

    if Registration.canonical?(name) do
      {:ok, site_id} = Minicrypt.Core.site_id(name)

      case Centre.Layer5.entry(site_id) do
        nil -> :no_snapshot
        {snapshot, nil} -> {:absent, snapshot}
        {snapshot, entry} -> {:present, snapshot, entry}
      end
    else
      :not_canonical
    end
  end
end
