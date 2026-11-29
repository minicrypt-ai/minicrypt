defmodule Minicrypt.Core.Native do
  @moduledoc false
  # The NIF library, and the choice of scheduler for each call.
  #
  # The library has two entry points that run the same code: `call/2` on a normal scheduler and
  # `call_dirty/2` on a dirty CPU scheduler. A NIF on a normal scheduler should return within
  # about a millisecond. The key exchange and the signatures do not, so they always go to the
  # dirty one. Everything else is fast on the sizes the protocol uses and slow on large input,
  # so a call whose binaries add up to more than `@dirty_over` bytes goes to the dirty one too.

  # The crate is built with --release in every Mix environment: unoptimised hash-based signing
  # takes seconds per signature.
  use Rustler, otp_app: :minicrypt, crate: "minicrypt_nif", mode: :release

  @always_dirty [:device_start, :site_respond, :device_finish, :sig_keygen, :sign, :verify] ++
                  [:layer5_sign, :layer5_verify]

  # 64 KiB. On the machine this was written on, the slowest calls on 64 KiB of input (`h`, `mac`,
  # `act1`, `open`) take about 50 microseconds, and about 0.8 milliseconds on 1 MiB.
  #
  # The tree of layer 5 hashes its input 64 bytes at a time, so it is slower for its size. On
  # the 16-core machine the tests run on, `root` and `path` over 1,023 hashes and `leaves_root`
  # and `proof_leaf` over 340 leaves, each just under 64 KiB, take about 0.3 milliseconds.
  @dirty_over 65_536

  @doc "Runs a function of the core, on the scheduler its name and its arguments call for."
  def run(fun, args) do
    if dirty?(fun, args), do: call_dirty(fun, args), else: call(fun, args)
  end

  @doc "Whether `run/2` sends this call to a dirty CPU scheduler."
  def dirty?(fun, args), do: fun in @always_dirty or weight(args) > @dirty_over

  # The bytes of every binary in a term. It reads any term without raising.
  defp weight(b) when is_binary(b), do: byte_size(b)
  defp weight([head | tail]), do: weight(head) + weight(tail)
  defp weight(t) when is_tuple(t), do: weight(Tuple.to_list(t))
  defp weight(m) when is_map(m), do: :maps.fold(fn _, v, sum -> sum + weight(v) end, 0, m)
  defp weight(_), do: 0

  def call(_fun, _args), do: :erlang.nif_error(:nif_not_loaded)
  def call_dirty(_fun, _args), do: :erlang.nif_error(:nif_not_loaded)
end
