defmodule CentreWeb.Brand do
  @moduledoc """
  The Minicrypt mark, drawn inline so that it takes the colour of the text around it.

  The paths are read at compile time from `priv/static/images/minicrypt.svg`, a copy of the
  project's `assets/minicrypt.svg`. Nothing is redrawn here: the white background of the file
  is left out and the two shapes are filled with `currentColor`.
  """
  use Phoenix.Component

  @file_path Path.expand("../../../priv/static/images/minicrypt.svg", __DIR__)
  @external_resource @file_path
  @paths Regex.scan(~r/<path id="[a-z]+" d="([^"]+)"/, File.read!(@file_path),
           capture: :all_but_first
         )
         |> List.flatten()
  @view_box Regex.run(~r/viewBox="([^"]+)"/, File.read!(@file_path), capture: :all_but_first)
            |> hd()

  attr :class, :string, default: nil

  def mark(assigns) do
    assigns = assign(assigns, paths: @paths, view_box: @view_box)

    ~H"""
    <svg class={@class} viewBox={@view_box} role="img" aria-label="Minicrypt" fill="currentColor">
      <path :for={d <- @paths} d={d} />
    </svg>
    """
  end
end
