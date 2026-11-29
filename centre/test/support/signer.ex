defmodule Centre.Test.Signer do
  @moduledoc """
  Signs for the tests: deterministically, and once.

  A signature of layer 5 takes a large part of a second to make. The tests sign the same
  messages on every run, so each signature is kept in `tmp/signatures/` under the hash of the
  key and the message, and read back the next time. Nothing is kept of a verification: every
  check of a signature in a test is the real one.

  `config :centre, :layer5_signer` names this module in the test environment.
  """

  alias Minicrypt.Core.Layer5

  @dir Path.expand("../../tmp/signatures", __DIR__)

  def sign(signing_key, message) do
    name = Base.encode16(:crypto.hash(:sha256, [signing_key, message]), case: :lower)
    path = Path.join(@dir, name)

    case File.read(path) do
      {:ok, <<signature::binary-29_792>>} ->
        signature

      _ ->
        # The deterministic variant (5.5), so that two runs agree on every byte.
        {:ok, signature} = Layer5.sign(signing_key, message, nil)
        File.mkdir_p!(@dir)
        part = path <> ".#{System.unique_integer([:positive])}"
        File.write!(part, signature)
        File.rename!(part, path)
        signature
    end
  end
end
