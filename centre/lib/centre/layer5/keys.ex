defmodule Centre.Layer5.Keys do
  @moduledoc """
  The centre's snapshot key (section 10.2), and the one place a layer 5 signature is made.

  The key is `sig_alg` 1. It is made from a seed of 96 bytes, which is the secret. Where the
  seed comes from, under `config :centre, :snapshot_key`:

  | Setting | Meaning |
  | --- | --- |
  | `{:file, path}` | A file that holds the seed, as 96 bytes or as 192 hexadecimal characters |
  | `{:seed, bytes}` | The seed itself |
  | `:test` | The key of `Centre.Layer5.TestGovernance`, for development and tests |
  | `nil` | No key. The centre publishes no snapshot. |

  A manifest is governance's, and names the public half. The centre signs nothing but its own
  snapshots (10.10: separate keys).
  """

  alias Minicrypt.Core
  alias Minicrypt.Core.Layer5

  @doc "The snapshot key pair, `%{signing_key: _, public_key: _}`, or `nil`."
  def snapshot_key do
    case Application.get_env(:centre, :snapshot_key) do
      nil -> nil
      :test -> Centre.Layer5.TestGovernance.snapshot_key(Centre.Runtime.centre_id())
      {:seed, seed} -> from_seed(seed)
      {:file, path} -> path |> File.read!() |> seed_of() |> from_seed()
    end
  end

  defp seed_of(<<seed::binary-96>>), do: seed

  defp seed_of(text) do
    case Base.decode16(String.trim(text), case: :mixed) do
      {:ok, <<seed::binary-96>>} -> seed
      _ -> raise ArgumentError, "the snapshot key's seed is 96 bytes"
    end
  end

  @doc "The key pair a seed makes. Kept for the life of the node: making it takes time."
  def from_seed(<<seed::binary-96>>) do
    cache = {__MODULE__, :crypto.hash(:sha256, seed)}

    with nil <- :persistent_term.get(cache, nil) do
      {:ok, pair} = Core.sig_keygen(1, seed)
      :persistent_term.put(cache, pair)
      pair
    end
  end

  @doc """
  Signs a message of 12.10. Signers use the hedged variant (5.5), with 32 fresh random bytes.

  `config :centre, :layer5_signer` names another module with `sign/2`. The tests name one that
  signs deterministically and keeps what it has signed.
  """
  def sign(signing_key, message) do
    case Application.get_env(:centre, :layer5_signer) do
      nil ->
        {:ok, signature} = Layer5.sign(signing_key, message, :crypto.strong_rand_bytes(32))
        signature

      module ->
        module.sign(signing_key, message)
    end
  end
end
