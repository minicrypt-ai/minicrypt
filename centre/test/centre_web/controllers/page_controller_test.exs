defmodule CentreWeb.PageControllerTest do
  use CentreWeb.ConnCase, async: true

  test "the front page says what this is and offers the two things a visitor can do", %{
    conn: conn
  } do
    html = conn |> get(~p"/") |> html_response(200)
    assert html =~ "This is a key centre."
    assert html =~ ~s(href="/phone")
    assert html =~ ~s(href="/site")
    assert html =~ "POST /.well-known/minicrypt"
    # The mark is the project's own, drawn inline.
    assert html =~ ~s(aria-label="Minicrypt")
    refute html =~ "Phoenix Framework"
  end
end
