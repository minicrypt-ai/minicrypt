defmodule CentreWeb.Router do
  use CentreWeb, :router

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {CentreWeb.Layouts, :root}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
  end

  # The protocol endpoint, POST /.well-known/minicrypt, is not a route. It is
  # CentreWeb.MinicryptPlug, placed in the endpoint ahead of the parsers, the session and the
  # request log, so that a message body passes through none of them.

  scope "/", CentreWeb do
    pipe_through :browser

    get "/", PageController, :home

    # Neither page makes anything. A phone fetches its own component, and a site sends its
    # own registration, both to the protocol endpoint.
    get "/phone", PhoneController, :new
    get "/site", SiteController, :show
  end
end
