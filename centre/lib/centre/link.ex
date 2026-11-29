defmodule Centre.Link do
  @moduledoc """
  A link that names a centre (*Minicrypt over HTTP*, section 7.3). The "Add a phone" page shows
  the one for this centre.

      minicrypt:centre?v=1&u=<origin>&c=<centre_id>

  | Part | Content |
  | --- | --- |
  | `v` | `1`. "A reader refuses any other value." |
  | `u` | The centre's origin, percent-encoded: `https%3A%2F%2Fcentre.example`. "The origin is `https://`, a host and an optional port. The host is a name of letters, digits, hyphens and dots, or an IPv6 address in brackets. No label of a name is empty, though one dot may end the name. The port is 1 to 65535 in decimal, and a leading zero is taken. Host and port together are at most 255 bytes. The origin has no path and no slash at its end." |
  | `c` | "The `centre_id`, 0 to 65535, in decimal with no leading zero" |

  What 7.3 says of a reader, and `parse/1` does:

  - "A reader takes the link as written and nothing near it. The parameters come in any order.
    `v` and `c` are digits and are not percent-encoded. In `u` a `+` is a plus sign. A reader
    refuses a link with anything before or after it, white space included, and one whose
    origin is not as the table has it."
  - "A parameter given twice is refused, one the reader does not know included. So is one
    with no name, as two `&` together or one at the end would make. One it does not know,
    given once, is ignored."
  - "A reader takes any well-formed escape, and takes a character the writer left unescaped
    as it stands."
  - "Under the development setting of section 4.1, a reader MAY take an `http` origin at the
    loopback address." `Centre.Carrier.development?/0` says whether that setting is on. And
    4.1: "The loopback address is an address, in `127.0.0.0/8` or `::1`, and never a name:
    `localhost` may resolve elsewhere."

  And of a writer: "A writer escapes every character of the origin outside the unreserved set
  of RFC 3986." `centre/2` writes no link for an origin a reader would refuse.

  The link carries no secret and nothing signs it. A phone that opens it sends its own
  `ComponentRequest` to that centre over a connection of its own, and the seed never crosses a
  screen (section 6.2). A code that carries a seed is not a link: it is the text of a
  `QrPayload` (12.4) and nothing around it.
  """

  @doc """
  The link for a centre at `origin` with number `centre_id`, or `nil` where the origin is not
  one a link names.
  """
  def centre(origin, centre_id) when is_binary(origin) and centre_id in 0..0xFFFF do
    if origin?(origin),
      do: "minicrypt:centre?v=1&u=#{URI.encode(origin, &URI.char_unreserved?/1)}&c=#{centre_id}"
  end

  @doc "Reads such a link: `{:ok, %{origin: _, centre_id: _}}` or `:error`."
  def parse("minicrypt:centre?" <> query) do
    with {:ok, %{"v" => "1", "u" => escaped, "c" => number}} <- parameters(query),
         {:ok, centre_id} <- decimal(number),
         {:ok, origin} <- unescape(escaped),
         true <- origin?(origin) do
      {:ok, %{origin: origin, centre_id: centre_id}}
    else
      _ -> :error
    end
  end

  def parse(_), do: :error

  @doc """
  Whether `origin` is one a link names: `https://`, a host and an optional port, and nothing
  else. Under the development setting, `http://` at the loopback address too.
  """
  def origin?(origin) when is_binary(origin) do
    case Regex.run(origin_pattern(), origin) do
      [_, scheme, host | port] ->
        port?(port) and host?(host) and fits?(host, port) and
          (scheme == "https" or (Centre.Carrier.development?() and loopback?(host)))

      nil ->
        false
    end
  end

  # A scheme, a host, perhaps a port, and the end: no user, path, query or fragment fits.
  defp origin_pattern,
    do: ~r/\A(https|http):\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?\z/

  # "The port is 1 to 65535 in decimal, and a leading zero is taken."
  defp port?([]), do: true
  defp port?([":" <> digits]), do: String.to_integer(digits) in 1..0xFFFF

  # "An IPv6 address in brackets": `[::1]` and `[2001:db8::1]`, and neither `[127.0.0.1]` nor
  # `[::::]`.
  defp host?("[" <> _ = host), do: match?({:ok, _}, address(host))

  # "No label of a name is empty, though one dot may end the name."
  defp host?(name) do
    labels = name |> String.replace_suffix(".", "") |> String.split(".")
    "" not in labels
  end

  # "Host and port together are at most 255 bytes."
  #
  # UNSAID: whether the colon between them is one of the 255. Here it is: the two are counted
  # as they stand in the origin, as a name of 6.9 is a host, a colon and a port in 255 bytes.
  defp fits?(host, port), do: byte_size(host) + byte_size(Enum.join(port)) <= 255

  # An address and never a name (4.1): "in `127.0.0.0/8` or `::1`". A name is not parsed as
  # an address, `localhost` included.
  defp loopback?(host) do
    case address(host) do
      {:ok, {127, _, _, _}} -> true
      {:ok, {0, 0, 0, 0, 0, 0, 0, 1}} -> true
      _ -> false
    end
  end

  # The address a host is, where it is one: four numbers with dots, or IPv6 in brackets.
  defp address("[" <> rest) do
    rest |> String.trim_trailing("]") |> String.to_charlist() |> :inet.parse_ipv6strict_address()
  end

  defp address(host), do: host |> String.to_charlist() |> :inet.parse_ipv4strict_address()

  # The parameters by name, as written. A name given twice is refused, and so is a parameter
  # with no name.
  defp parameters(query) do
    pairs =
      for part <- String.split(query, "&") do
        case String.split(part, "=", parts: 2) do
          [name, value] -> {name, value}
          [name] -> {name, ""}
        end
      end

    names = Enum.map(pairs, &elem(&1, 0))
    if names == Enum.uniq(names) and "" not in names, do: {:ok, Map.new(pairs)}, else: :error
  end

  # A `centre_id`: 0 to 65535, in decimal with no leading zero and no sign.
  defp decimal(number) do
    if number =~ ~r/\A(0|[1-9][0-9]{0,4})\z/ and String.to_integer(number) <= 0xFFFF,
      do: {:ok, String.to_integer(number)},
      else: :error
  end

  # Every `%` begins an escape of two hex digits. Any other character stands for itself, a
  # `+` too.
  defp unescape(escaped, origin \\ <<>>)
  defp unescape(<<>>, origin), do: {:ok, origin}

  defp unescape(<<?%, hex::binary-2, rest::binary>>, origin) do
    case Base.decode16(hex, case: :mixed) do
      {:ok, byte} -> unescape(rest, origin <> byte)
      :error -> :error
    end
  end

  defp unescape(<<?%, _::binary>>, _origin), do: :error
  defp unescape(<<char, rest::binary>>, origin), do: unescape(rest, <<origin::binary, char>>)
end
