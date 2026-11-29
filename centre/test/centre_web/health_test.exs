defmodule CentreWeb.HealthTest do
  @moduledoc """
  `GET /health`: 200 with `ok`, and nothing touched.

  This module takes no connection to the database for its tests. The pool is in the sandbox's
  manual mode (`test/test_helper.exs`), so a query from a test here raises: a health path
  that asked the database anything would fail these tests.
  """
  use ExUnit.Case, async: true

  import Plug.Conn
  import Phoenix.ConnTest

  @endpoint CentreWeb.Endpoint

  test "the health path answers 200 with ok, and sets nothing" do
    conn = get(build_conn(), "/health")
    assert response(conn, 200) == "ok"
    assert conn.halted
    assert get_resp_header(conn, "cache-control") == ["no-store"]
    assert get_resp_header(conn, "set-cookie") == []
    assert response_content_type(conn, :text) =~ "text/plain"

    assert build_conn() |> head("/health") |> response(200)
  end

  test "a query from these tests would raise: the path asks the database nothing" do
    assert_raise DBConnection.OwnershipError, fn -> Centre.Repo.query!("select 1") end
    assert build_conn() |> get("/health") |> response(200) == "ok"
  end

  test "the path is that one, by GET or HEAD: nothing else is answered as health" do
    for path <- ["/health/x", "/healthy", "/x/health"] do
      refute build_conn() |> get(path) |> response(404) == "ok"
    end

    refute build_conn() |> post("/health") |> response(404) == "ok"

    # Below the protocol's URL it is the protocol's: 404 with an empty body, as any path
    # the profile does not name.
    conn = get(build_conn(), "/.well-known/minicrypt/health")
    assert response(conn, 404) == ""
  end
end
