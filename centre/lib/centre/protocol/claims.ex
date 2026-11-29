defmodule Centre.Protocol.Claims do
  @moduledoc """
  Leg claims: the centre's 4-byte summary of one association (section 9.3).

      LegClaim = level u8 || lineages u8 || kex_alts u16

  A claim here is a map with those three keys, as `Minicrypt.Core.Wire` encodes it.
  """

  import Bitwise

  @type claim :: %{level: 0..3, lineages: 0..255, kex_alts: 0..0xFFFF}

  @optical 2
  @direct 1
  @network 3

  @transfer 4

  @doc """
  The claim for a device's leg, from the component records `R` that make up its key.

  | Level | Section 9.3 |
  | --- | --- |
  | 3 | A direct component, or two optical components from different introducers under different roots |
  | 2 | One optical component |
  | 1 | Network components only |
  | 0 | Nothing |

  This centre stores an optical component only after it has checked the introducer's signature
  (6.2), so every optical component it holds is a verified one.

  `kex_alts` has one bit for each key exchange that a network component depended on (5.9). The
  centre writes it for a device's leg as for a site's (9.3). `lineages` is informational. This
  centre holds no tree of introducers, so it cannot count lineages that are disjoint, and
  writes zero.

  A transfer component (channel 4) is resolved through its source before the level is computed
  (9.3). `sources` maps the `enrol_id` of a transfer component to the records of the account it
  came from, as they stood when the transfer was asked for.
  """
  @spec device([map], map | nil) :: claim
  def device(records, sources \\ %{}) do
    flat = resolve(records, sources)
    %{level: device_level(flat), lineages: 0, kex_alts: network_alts(flat)}
  end

  @doc """
  The records a leg rests on, with each transfer replaced by the records of its source (9.3).
  A transfer whose source is not known rests on nothing.
  """
  @spec resolve([map], map | nil) :: [map]
  def resolve(records, sources) do
    sources = sources || %{}

    Enum.flat_map(records, fn
      %{channel: @transfer, enrol_id: enrol_id} -> Map.get(sources, enrol_id, [])
      record -> [record]
    end)
  end

  defp device_level(records) do
    optical = Enum.filter(records, &(&1.channel == @optical))
    introducers = optical |> Enum.map(& &1.introducer_id) |> Enum.uniq() |> length()
    roots = optical |> Enum.map(& &1.root_id) |> Enum.uniq() |> length()

    cond do
      Enum.any?(records, &(&1.channel == @direct)) -> 3
      introducers >= 2 and roots >= 2 -> 3
      optical != [] -> 2
      Enum.any?(records, &(&1.channel == @network)) -> 1
      true -> 0
    end
  end

  defp network_alts(records) do
    for %{channel: @network, kex_bit: kex} <- records, kex != 255, reduce: 0 do
      alts -> alts ||| 1 <<< kex
    end
  end

  @doc """
  The claim for a site's leg, from the components that make up its key (section 9.3).

  A component is a map with `path`, `hop`, `kex`, `operator` and `operator_level`. The first
  three are what the site observed, and `hop` is the site's own statement (6.10).

  | Level | Section 9.3 |
  | --- | --- |
  | 3 | Two components, each entered at a console by a different operator whose own leg is level 3 |
  | 2 | One component entered at a console by an operator whose own leg is level 2 or 3 |
  | 1 | A TLS component, or one relayed over SSH or another network path |
  | 0 | Nothing |
  """
  @spec site([map]) :: claim
  def site(comps) do
    consoles = Enum.filter(comps, &(&1.path == 2 and &1.hop == 1))

    level3_operators =
      consoles |> Enum.filter(&(&1.operator_level >= 3)) |> Enum.map(& &1.operator) |> Enum.uniq()

    level =
      cond do
        length(level3_operators) >= 2 -> 3
        Enum.any?(consoles, &(&1.operator_level >= 2)) -> 2
        comps != [] -> 1
        true -> 0
      end

    alts =
      for %{kex: kex} <- comps, kex != 255, reduce: 0 do
        alts -> alts ||| 1 <<< kex
      end

    %{level: level, lineages: 0, kex_alts: alts}
  end

  @doc "The claim of a leg with nothing in it."
  def none, do: %{level: 0, lineages: 0, kex_alts: 0}
end
