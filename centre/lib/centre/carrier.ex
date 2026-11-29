defmodule Centre.Carrier do
  @moduledoc """
  What the centre knows of the connection a message arrived on.

  Two requests carry a secret that nothing but the connection protects, and the centre answers
  them over TLS only (HTTP profile, section 4). For those the centre records the key exchange
  that protected the connection, as an identifier of section 5.9. The table is that of the
  profile, section 4.1, "by code point, so that both ends of a connection place a group alike":

  | Group of the TLS 1.3 handshake, by its code point in the IANA registry "TLS Supported Groups" | Identifier |
  | --- | --- |
  | 23 to 33, 41, and 256 to 260. Any version of TLS before 1.3, whatever the group. | 0 |
  | 4587 `SecP256r1MLKEM768`, 4588 `X25519MLKEM768`, 4589 `SecP384r1MLKEM1024`, 4590 `curveSM2MLKEM768`, 4591 `MLKEM1024X448` | 1 |
  | 513 `MLKEM768`, 514 `MLKEM1024` | 2 |
  | Any other code point | 15 |

  "ML-KEM-512, alone or in a hybrid, is 15." `of_code_point/1` is the table.

  `classify/1` gives one of three answers:

  | Answer | Meaning |
  | --- | --- |
  | `{:ok, identifier}` | A connection a secret may cross, and its key exchange |
  | `:unknown` | TLS, but the centre cannot learn the group. It issues no component there (6.2). |
  | `:plain` | No TLS |

  Identifier 15 is any other group that is known. Not knowing has no number. "A party that
  cannot learn the exchange of a connection records nothing for it: it neither asks for a
  component there nor issues one" (5.9, 6.2), and that is `:unknown`.

  Where the group comes from, in this order:

  1. **The centre's proxy.** With `proxy_kex_header` set, the centre sits behind a proxy that
     ends TLS. The proxy removes that header from what a client sends and writes the group of
     the client's connection into it: its code point in decimal, as `4588`, or `before-1.3`
     for a connection of any earlier version of TLS. The centre places the code point by the
     table itself. It takes the header only from a request that came from an address in
     `proxy_from` (profile, 4.1). From the proxy, a request without the header came over a
     plain connection, and any other value means the proxy could not say: `:unknown`.
  2. **The centre's own TLS.** Erlang's `ssl` reports the group of the handshake that made the
     connection's keys, by name. `code_point/1` gives the code point of each name `ssl` can
     report, and a name it does not list is placed with "any other code point", at 15.
  3. **A plain connection** is `:plain`. With `plain: :loopback`, which is the development
     setting of the profile, a plain connection from this machine is let through and recorded
     as 15. Identifier 15 is always treated as broken (5.9), so the setting earns no credit. A
     centre that runs with it does not conform to the profile.

  Settings, under `config :centre, Centre.Carrier`: `proxy_kex_header` (a lower-case header
  name, or `nil`), `proxy_from` (the addresses of the proxy, as tuples; the loopback addresses
  if it is not set) and `plain` (`:refuse` or `:loopback`).
  """

  @other 15

  @type t :: {:ok, 0..15} | :unknown | :plain

  @doc """
  Classifies a connection from three facts: the value of the proxy's header (`nil` if there is
  none), the TLS group and protocol version the centre's own library reports (`nil` if the
  connection is not TLS here), and the peer's address.
  """
  @spec classify(%{
          optional(:proxy_kex) => String.t() | nil,
          optional(:tls) => %{group: atom | nil, version: atom | nil} | nil,
          optional(:peer) => :inet.ip_address() | nil
        }) :: t
  def classify(facts) do
    settings = Application.get_env(:centre, __MODULE__, [])
    behind_proxy? = settings[:proxy_kex_header] != nil

    cond do
      # "A centre MUST NOT take it from a request that did not come through its proxy."
      behind_proxy? and from_proxy?(settings, facts[:peer]) ->
        case facts[:proxy_kex] do
          nil -> :plain
          value -> known(from_header(String.trim(value)))
        end

      facts[:tls] != nil ->
        known(identifier(facts.tls))

      # Behind a proxy every client's connection comes from the proxy's address, which may be
      # this machine. The loopback allowance is for a centre with no proxy.
      settings[:plain] == :loopback and not behind_proxy? and loopback?(facts[:peer]) ->
        {:ok, @other}

      true ->
        :plain
    end
  end

  defp known(:unknown), do: :unknown
  defp known(identifier), do: {:ok, identifier}

  defp from_proxy?(settings, peer) do
    case settings[:proxy_from] do
      nil -> loopback?(peer)
      addresses -> peer in addresses
    end
  end

  @doc "The name of the header a proxy writes, or `nil`."
  def proxy_kex_header, do: Application.get_env(:centre, __MODULE__, [])[:proxy_kex_header]

  @doc "Whether the development setting of the profile (4.1) is on: a centre with no proxy."
  def development? do
    settings = Application.get_env(:centre, __MODULE__, [])
    settings[:plain] == :loopback and settings[:proxy_kex_header] == nil
  end

  @doc """
  The identifier of section 5.9 for a TLS connection, from the protocol version and the group
  of its handshake, or `:unknown` where the library names no group.
  """
  @spec identifier(%{group: atom | nil, version: atom | nil}) :: 0..15 | :unknown
  def identifier(%{version: version}) when version in [:tlsv1, :"tlsv1.1", :"tlsv1.2"], do: 0

  def identifier(%{version: :"tlsv1.3", group: group}) when is_atom(group) and group != nil,
    do: group |> code_point() |> of_code_point()

  def identifier(_), do: :unknown

  # Every name Erlang's `ssl` gives a group of TLS 1.3 (`ssl:groups/0` on OTP 29), with its
  # code point in the IANA registry.
  @code_points %{
    secp256r1: 23,
    secp384r1: 24,
    secp521r1: 25,
    x25519: 29,
    x448: 30,
    brainpoolP256r1tls13: 31,
    brainpoolP384r1tls13: 32,
    brainpoolP512r1tls13: 33,
    ffdhe2048: 256,
    ffdhe3072: 257,
    ffdhe4096: 258,
    ffdhe6144: 259,
    ffdhe8192: 260,
    mlkem512: 512,
    mlkem768: 513,
    mlkem1024: 514,
    secp256r1mlkem768: 4587,
    x25519mlkem768: 4588,
    secp384r1mlkem1024: 4589
  }

  @doc "The code point of a group as `ssl` names it, or `nil` for a name this table lacks."
  @spec code_point(atom) :: 0..0xFFFF | nil
  def code_point(name), do: Map.get(@code_points, name)

  @doc "The names `code_point/1` places."
  def named_groups, do: Map.keys(@code_points)

  @doc """
  The table of the profile, section 4.1: the identifier for a group of a TLS 1.3 handshake, by
  its code point. `nil` is a group with no code point known here, and is any other.
  """
  @spec of_code_point(0..0xFFFF | nil) :: 0 | 1 | 2 | 15
  def of_code_point(n) when n in 23..33 or n == 41 or n in 256..260, do: 0
  def of_code_point(n) when n in 4587..4591, do: 1
  def of_code_point(n) when n in [513, 514], do: 2
  def of_code_point(_), do: @other

  # What the proxy wrote: a code point in decimal with no leading zero, or `before-1.3`.
  defp from_header("before-1.3"), do: 0

  defp from_header(value) do
    if value =~ ~r/\A(0|[1-9][0-9]{0,4})\z/ and String.to_integer(value) <= 0xFFFF,
      do: of_code_point(String.to_integer(value)),
      else: :unknown
  end

  @doc "Whether an address is a loopback address."
  def loopback?({127, _, _, _}), do: true
  def loopback?({0, 0, 0, 0, 0, 0, 0, 1}), do: true
  def loopback?({0, 0, 0, 0, 0, 0xFFFF, hi, _}) when hi >= 0x7F00 and hi <= 0x7FFF, do: true
  def loopback?(_), do: false
end
