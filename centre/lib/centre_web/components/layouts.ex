defmodule CentreWeb.Layouts do
  @moduledoc """
  This module holds layouts and related functionality
  used by your application.
  """
  use CentreWeb, :html

  # Embed all files in layouts/* within this module.
  # The default root.html.heex file contains the HTML
  # skeleton of your application, namely HTML headers
  # and other static content.
  embed_templates "layouts/*"

  @doc """
  The frame every page sits in: the mark and the three pages above, the endpoint below.

      <Layouts.app flash={@flash}>
        <h1>Content</h1>
      </Layouts.app>

  """
  attr :flash, :map, required: true, doc: "the map of flash messages"
  attr :current, :atom, default: nil, doc: "the page shown: :home, :phone or :site"
  slot :inner_block, required: true

  def app(assigns) do
    assigns =
      assigns
      |> assign(:centre_id, Centre.Runtime.centre_id())
      |> assign(:test_keys, Application.get_env(:centre, :snapshot_key) == :test)

    ~H"""
    <div class="frame">
      <header class="top">
        <a href={~p"/"} class="wordmark" aria-current={@current == :home && "page"}>
          <CentreWeb.Brand.mark class="mark" />
          <span>Key centre {@centre_id}</span>
        </a>
        <nav aria-label="Pages">
          <a href={~p"/phone"} aria-current={@current == :phone && "page"}>Add a phone</a>
          <a href={~p"/site"} aria-current={@current == :site && "page"}>Register a site</a>
        </nav>
      </header>

      <p :if={@test_keys} id="test-keys" class="notice">
        A demonstration. This centre runs under test keys, and their seeds are public.
      </p>

      <main>
        {render_slot(@inner_block)}
      </main>

      <footer class="bottom">
        <p>
          <span class="kicker">Protocol endpoint</span>
          <code>POST /.well-known/minicrypt</code>
        </p>
        <p>
          <span class="kicker">Speaks</span> Minicrypt Draft 0.8 over HTTP, as centre {@centre_id}
        </p>
      </footer>
    </div>

    <.flash_group flash={@flash} />
    """
  end

  @doc """
  Shows the flash group with standard titles and content.

  ## Examples

      <.flash_group flash={@flash} />
  """
  attr :flash, :map, required: true, doc: "the map of flash messages"
  attr :id, :string, default: "flash-group", doc: "the optional id of flash container"

  def flash_group(assigns) do
    ~H"""
    <div id={@id} aria-live="polite">
      <.flash kind={:info} flash={@flash} />
      <.flash kind={:error} flash={@flash} />

      <.flash
        id="client-error"
        kind={:error}
        title="We can't find the internet"
        phx-disconnected={
          show(".phx-client-error #client-error")
          |> JS.remove_attribute("hidden", to: ".phx-client-error #client-error")
        }
        phx-connected={hide("#client-error") |> JS.set_attribute({"hidden", ""})}
        hidden
      >
        Attempting to reconnect
        <.icon name="hero-arrow-path" class="ml-1 size-3 motion-safe:animate-spin" />
      </.flash>

      <.flash
        id="server-error"
        kind={:error}
        title="Something went wrong!"
        phx-disconnected={
          show(".phx-server-error #server-error")
          |> JS.remove_attribute("hidden", to: ".phx-server-error #server-error")
        }
        phx-connected={hide("#server-error") |> JS.set_attribute({"hidden", ""})}
        hidden
      >
        Attempting to reconnect
        <.icon name="hero-arrow-path" class="ml-1 size-3 motion-safe:animate-spin" />
      </.flash>
    </div>
    """
  end
end
