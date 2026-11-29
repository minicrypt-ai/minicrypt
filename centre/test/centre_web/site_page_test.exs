defmodule CentreWeb.SitePageTest do
  @moduledoc """
  "Register a site": the page says how a site registers itself, takes no upload, and reads a
  name's entry from the latest snapshot.
  """
  use CentreWeb.ConnCase, async: false

  import Centre.Test.Peer

  alias Centre.Layer5
  alias Centre.Layer5.TestGovernance
  alias Centre.Repo
  alias Centre.Store.Site
  alias Minicrypt.Core

  defp page(conn, name), do: conn |> get(~p"/site", name: name) |> html_response(200)

  test "the page says where a registration goes and what the centre checks", %{conn: conn} do
    html = conn |> get(~p"/site") |> html_response(200)
    assert html =~ "A site registers itself."
    assert html =~ "SiteRegistration"
    assert html =~ "POST " <> CentreWeb.Endpoint.url() <> "/.well-known/minicrypt"
    assert html =~ ~s(id="lookup-site")
    # No outcome is shown before a name is asked for.
    for id <- ~w(not-canonical no-snapshot absent present announced) do
      refute html =~ ~s(id="#{id}")
    end
  end

  test "the page takes no upload: nothing is registered by sending it anything", %{conn: conn} do
    assert conn |> post("/site", %{"name" => "example.com"}) |> response(404)
    assert Repo.aggregate(Site, :count) == 0
  end

  test "a name that is not in canonical form is said to be none", %{conn: conn} do
    for name <- ["https://example.com", "Example.com", "example.com:443", "a b"] do
      html = page(conn, name)
      assert html =~ ~s(id="not-canonical")
      refute html =~ ~s(id="present")
    end
  end

  test "before the first snapshot the page says there is none", %{conn: conn} do
    site(Centre.Runtime.env(), peer_rand())
    html = page(conn, "example.com")
    assert html =~ ~s(id="no-snapshot")
    refute html =~ ~s(id="present")
  end

  test "a registered site's entry is read from the latest snapshot", %{conn: conn} do
    env = Centre.Runtime.env()
    :ok = TestGovernance.install()
    site = site(env, peer_rand(), "example.com", version: 4)
    {:ok, 1} = Layer5.publish(env)

    html = page(conn, " example.com ")
    assert html =~ ~s(id="present")
    assert html =~ "Registered and active."
    assert html =~ "Snapshot 1"
    assert html =~ "version 4"
    hash = ok!(Core.identity_hash(1, site.identity.public_key))
    assert html =~ Base.encode16(hash, case: :lower)
    refute html =~ ~s(id="announced")

    # A site registered since that snapshot is in the next one.
    site(env, peer_rand(), "late.example")
    html = page(conn, "late.example")
    assert html =~ ~s(id="absent")
    assert html =~ "Not in snapshot 1."
    refute html =~ ~s(id="present")
  end

  test "a suspended site and an announced key are shown as the entry has them", %{conn: conn} do
    env = Centre.Runtime.env()
    :ok = TestGovernance.install()
    site = site(env, peer_rand())
    claimant = identity("claimant")
    hash = ok!(Core.identity_hash(1, claimant.public_key))
    row = Repo.get!(Site, site.site_id)

    Centre.Registry.replace!(%{
      row
      | status: 2,
        announced: %{
          record: row.record,
          signature: row.record_sig,
          version: 2,
          identity_key: claimant.public_key,
          identity_hash: hash,
          validated_at: env.now,
          method: 1,
          from: nil
        }
    })

    {:ok, 1} = Layer5.publish(env)
    html = page(conn, "example.com")
    assert html =~ "Registered and suspended."
    assert html =~ ~s(id="announced")
    assert html =~ Base.encode16(hash, case: :lower)
    due = DateTime.from_unix!(env.now + 7 * 86_400)
    assert html =~ Calendar.strftime(due, "%Y-%m-%d %H:%M:%S UTC")
  end
end
