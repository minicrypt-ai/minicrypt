defmodule Centre.Store.Term do
  @moduledoc """
  An Erlang term kept in a `bytea` column.

  The protocol state of a site has parts that are present or absent as a whole: a pending
  component, a scheduled change of generation, the latest activation response. Each is one
  column. Deleting the part, and the secret in it, is setting the column to null.
  """
  use Ecto.Type

  def type, do: :binary

  def cast(term), do: {:ok, term}

  def load(nil), do: {:ok, nil}
  def load(bin) when is_binary(bin), do: {:ok, :erlang.binary_to_term(bin)}

  def dump(nil), do: {:ok, nil}
  def dump(term), do: {:ok, :erlang.term_to_binary(term)}
end
