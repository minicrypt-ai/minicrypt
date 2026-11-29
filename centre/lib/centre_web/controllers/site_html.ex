defmodule CentreWeb.SiteHTML do
  @moduledoc "The page of `CentreWeb.SiteController`."
  use CentreWeb, :html

  embed_templates "site_html/*"

  @doc "Bytes in lower-case hexadecimal."
  def hex(bytes), do: Base.encode16(bytes, case: :lower)

  @doc "A time of the centre's clock, as a date and a time in UTC."
  def clock(seconds) do
    case DateTime.from_unix(seconds) do
      {:ok, time} -> Calendar.strftime(time, "%Y-%m-%d %H:%M:%S UTC")
      {:error, _} -> Integer.to_string(seconds)
    end
  end

  @doc "Whether an entry shows an announced new identity key."
  def announced?(entry), do: entry.pending != <<0::256>>
end
