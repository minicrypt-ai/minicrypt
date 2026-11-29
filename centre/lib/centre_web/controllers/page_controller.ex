defmodule CentreWeb.PageController do
  use CentreWeb, :controller

  def home(conn, _params) do
    render(conn, :home, page_title: "Key centre #{Centre.Runtime.centre_id()}")
  end
end
