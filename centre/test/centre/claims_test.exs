defmodule Centre.ClaimsTest do
  @moduledoc "Leg claims (9.3): the level of a device's leg and of a site's, row by row."
  use ExUnit.Case, async: true

  alias Centre.Protocol.Claims

  defp component(channel, opts \\ []) do
    %{
      channel: channel,
      kex_bit: opts[:kex] || 255,
      introducer_id: opts[:introducer] || <<0::128>>,
      root_id: opts[:root] || <<0::128>>
    }
  end

  defp console(operator, level),
    do: %{path: 2, hop: 1, kex: 255, operator: operator, operator_level: level}

  describe "a device's leg" do
    test "nothing is level 0" do
      assert Claims.device([]) == %{level: 0, lineages: 0, kex_alts: 0}
      assert Claims.device([]) == Claims.none()
    end

    test "network components only: level 1, with a bit for each exchange" do
      assert Claims.device([component(3, kex: 1)]) == %{level: 1, lineages: 0, kex_alts: 0b10}
      assert Claims.device([component(3, kex: 0), component(3, kex: 2)]).kex_alts == 0b101
      assert Claims.device([component(3, kex: 15)]).kex_alts == 0x8000
    end

    test "one optical component: level 2" do
      assert Claims.device([component(2)]).level == 2

      assert Claims.device([component(3, kex: 1), component(2)]) == %{
               level: 2,
               lineages: 0,
               kex_alts: 0b10
             }
    end

    test "two optical components make level 3 only from different introducers under different roots" do
      a = component(2, introducer: <<1::128>>, root: <<1::128>>)
      assert Claims.device([a, component(2, introducer: <<2::128>>, root: <<2::128>>)]).level == 3
      assert Claims.device([a, component(2, introducer: <<2::128>>, root: <<1::128>>)]).level == 2
      assert Claims.device([a, component(2, introducer: <<1::128>>, root: <<2::128>>)]).level == 2
      assert Claims.device([a, a]).level == 2
    end

    test "a direct component: level 3" do
      assert Claims.device([component(1)]).level == 3
      assert Claims.device([component(3, kex: 1), component(1)]).level == 3
    end

    test "only a network component sets a bit" do
      assert Claims.device([component(2), component(1)]).kex_alts == 0
    end

    test "a transfer is resolved through its source, and rests on nothing without one" do
      transfer = Map.put(component(4), :enrol_id, <<7::128>>)
      assert Claims.device([transfer]) == %{level: 0, lineages: 0, kex_alts: 0}
      assert Claims.device([transfer], nil) == Claims.none()

      assert Claims.device([transfer], %{<<7::128>> => [component(2)]}).level == 2

      assert Claims.device([transfer], %{<<7::128>> => [component(3, kex: 1)]}) ==
               %{level: 1, lineages: 0, kex_alts: 0b10}

      # Another transfer's source says nothing of this one.
      assert Claims.device([transfer], %{<<8::128>> => [component(1)]}).level == 0

      # A component added after the move counts beside what the source supported.
      assert Claims.device([transfer, component(1)], %{<<7::128>> => [component(2)]}).level == 3
    end
  end

  describe "a site's leg" do
    test "nothing is level 0, and a TLS component is level 1 with its exchange" do
      assert Claims.site([]) == Claims.none()
      tls = %{path: 1, hop: 3, kex: 1, operator: nil, operator_level: 0}
      assert Claims.site([tls]) == %{level: 1, lineages: 0, kex_alts: 0b10}
    end

    test "a component relayed over SSH or another path is level 1, whoever relayed it" do
      for hop <- [2, 3] do
        assert Claims.site([%{path: 2, hop: hop, kex: 4, operator: "a", operator_level: 3}]) ==
                 %{level: 1, lineages: 0, kex_alts: 0b10000}
      end
    end

    test "a console component is as good as the operator's own leg, from level 2 up" do
      assert Claims.site([console("a", 3)]).level == 2
      assert Claims.site([console("a", 2)]).level == 2
      assert Claims.site([console("a", 1)]).level == 1
      assert Claims.site([console("a", 0)]).level == 1
    end

    test "level 3 takes two different operators at level 3, each at a console" do
      assert Claims.site([console("a", 3), console("b", 3)]).level == 3
      assert Claims.site([console("a", 3), console("a", 3)]).level == 2
      assert Claims.site([console("a", 3), console("b", 2)]).level == 2
      assert Claims.site([console("a", 3), %{console("b", 3) | hop: 2}]).level == 2

      assert Claims.site([console("a", 3), %{console("b", 3) | path: 1, hop: 3, kex: 1}]).level ==
               2
    end
  end
end
