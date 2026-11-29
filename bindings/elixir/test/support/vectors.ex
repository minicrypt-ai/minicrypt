defmodule Minicrypt.Test.Vectors do
  @moduledoc false
  # Reading the vector files of ../../model, and the values the tests build from them.

  alias Minicrypt.Core

  @model Path.expand("../../../../model", __DIR__)

  def load(name), do: @model |> Path.join(name) |> File.read!() |> JSON.decode!()

  def hex(s) when is_binary(s), do: Base.decode16!(s, case: :lower)

  def ok!({:ok, value}), do: value

  def ok!(other),
    do: raise(ExUnit.AssertionError, message: "expected {:ok, _}, got #{inspect(other, limit: 8)}")

  @doc "`n` bytes that depend on `tag`, as `fill` in core/tests/pq.rs makes them."
  def fill(tag, n) do
    blocks = for i <- 0..div(n - 1, 64), do: ok!(Core.h(tag <> <<i>>))
    binary_part(IO.iodata_to_binary(blocks), 0, n)
  end

  @doc """
  The fields of a structure in a vector, as the term the binding uses: a map with atoms for
  keys, a binary for each hex string, a list for each repeated group. It is built from the
  vector alone. This is `normalise`, `counts_agree` and `mapped` of core/tests/wire_vectors.rs.

  The other codec writes each count out beside its list. A count is checked against its list
  and left out, since the list carries it. A count beside no list, or beside two, and a list
  of layer 5 without its count, are shapes this does not know: it raises, and the test fails.

  The other codec also writes a repeated group of one field as a list of objects of one key.
  Here it is a list of the values: the `centres` and `commitments` of an issue record, and in
  layer 5 `gov_keys`, `cert_ids`, `siblings` and the seals of a `WitnessStart`. Where the text
  names a count `seals`, `notices` or `objections`, the list has that name here. `Leaves` and
  `GovSignatures` are a count and a list and nothing else, and here each is the list.

  Every other key is kept. One the binding has no name for is refused by its encoder, and the
  test fails.
  """
  def fields(v) when is_binary(v), do: hex(v)
  def fields(v) when is_integer(v), do: v
  def fields(v) when is_list(v), do: Enum.map(v, &fields/1)

  def fields(v) when is_map(v) do
    v
    |> issue_groups()
    |> single_values()
    |> lists_under_their_counts()
    |> lists_alone()
    |> without_counts()
    |> Map.new(fn {k, x} -> {String.to_atom(k), fields(x)} end)
  end

  @doc "`%{\"count\" => n, list => [..]}` as the list alone, with its count checked."
  def only_list(v, list) do
    case v do
      %{"count" => count, ^list => items}
      when map_size(v) == 2 and is_list(items) and count == length(items) ->
        items

      _ ->
        unknown_shape("expected a count and #{list}, got #{inspect(v, limit: 6)}")
    end
  end

  defp unknown_shape(text),
    do: raise(ExUnit.AssertionError, message: "a shape this test does not know: #{text}")

  defp issue_groups(%{"entries" => entries, "centres" => centres, "m" => _} = v) do
    entries =
      for e <- entries do
        {commitments, e} = Map.pop!(e, "commitments")
        Map.put(e, "C", unwrap_each(commitments, "commitments", "C"))
      end

    %{v | "entries" => entries, "centres" => unwrap_each(centres, "centres", "centre_id")}
  end

  defp issue_groups(v), do: v

  # `list: [%{item => x}, ..]` becomes `list: [x, ..]`.
  @single [
    {"gov_keys", "gov_key"},
    {"cert_ids", "cert_id"},
    {"siblings", "sibling"},
    {"seal_entries", "seal"}
  ]

  defp single_values(v) do
    Enum.reduce(@single, v, fn {list, item}, v ->
      case v do
        %{^list => items} when is_list(items) -> %{v | list => unwrap_each(items, list, item)}
        _ -> v
      end
    end)
  end

  defp unwrap_each(items, list, item) do
    Enum.map(items, fn
      %{^item => x} = m when map_size(m) == 1 ->
        x

      other ->
        unknown_shape("#{list}: expected objects with the one key #{item}, got #{inspect(other, limit: 6)}")
    end)
  end

  # `count: n, entries: [..]` becomes `count: [..]`: the text names the count, and the list has
  # that name here.
  @renamed [{"seals", "seal_entries"}, {"notices", "notice_entries"}, {"objections", "objection_entries"}]

  defp lists_under_their_counts(v) do
    Enum.reduce(@renamed, v, fn {count, entries}, v ->
      case v do
        %{^count => c, ^entries => l} when is_integer(c) and is_list(l) and c == length(l) ->
          v |> Map.delete(entries) |> Map.put(count, l)

        %{^entries => _} ->
          unknown_shape("#{entries} without a count #{count} of its length")

        _ ->
          v
      end
    end)
  end

  @alone [{"Leaves", "leaves"}, {"GovSignatures", "signatures"}]

  defp lists_alone(v) do
    Enum.reduce(@alone, v, fn {key, list}, v ->
      case v do
        %{^key => x} -> %{v | key => only_list(x, list)}
        _ -> v
      end
    end)
  end

  # The lists a `count` stands beside, one of them at a time.
  @counted ~w(centres tickets notices rows cert_ids leaves witness_signatures snapshots signatures certificates)

  # The counts with a name of their own. `m`, `n` and `depth` are also names of fields, so each
  # is a count only beside its list.
  @named [
    {"m", "centres"},
    {"n", "entries"},
    {"gov_count", "gov_keys"},
    {"witness_count", "witnesses"},
    {"centre_count", "centres"},
    {"depth", "siblings"}
  ]

  defp without_counts(v) do
    v =
      case v do
        %{"count" => count} ->
          case Enum.filter(@counted, &is_list(v[&1])) do
            [list] when count == length(:erlang.map_get(list, v)) -> Map.delete(v, "count")
            lists -> unknown_shape("a count #{inspect(count)} beside the lists #{inspect(lists)}")
          end

        _ ->
          v
      end

    Enum.reduce(@named, v, fn {count, list}, v ->
      case v do
        %{^count => c, ^list => l} when is_integer(c) and is_list(l) ->
          if c != length(l), do: unknown_shape("#{count} #{c} beside #{length(l)} #{list}")
          Map.delete(v, count)

        %{^list => l} when is_list(l) and list not in ["centres", "entries"] ->
          unknown_shape("#{list} without #{count}")

        _ ->
          v
      end
    end)
  end
end
