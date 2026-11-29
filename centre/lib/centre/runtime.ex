defmodule Centre.Runtime do
  @moduledoc """
  The clock, the randomness and the settings of the running centre, gathered into the
  `Centre.Protocol.Env` that each protocol step is given.

  In service the clock is the system's and the randomness is `:crypto.strong_rand_bytes/1`
  (section 5.10). A test names other modules under `:centre, :clock` and `:centre, :entropy`.
  """

  alias Centre.Protocol.Env

  defmodule SystemClock do
    @moduledoc "Seconds since 1970-01-01 UTC (section 5.1)."
    def now, do: System.os_time(:second)
  end

  defmodule SystemEntropy do
    @moduledoc "Random bytes from the operating system's generator, through OpenSSL."
    def bytes(n), do: :crypto.strong_rand_bytes(n)
  end

  @doc "The environment of one protocol step, read now."
  @spec env() :: Env.t()
  def env do
    settings = Application.get_env(:centre, :protocol, [])
    entropy = Application.get_env(:centre, :entropy, SystemEntropy)

    env =
      struct!(
        Env,
        [centre_id: centre_id(), now: now(), rand: &entropy.bytes/1] ++
          Keyword.take(settings, [
            :policy_version,
            :network_store_size,
            :network_per_minute,
            :tickets_per_account,
            :tickets_per_site,
            :max_announced
          ])
      )

    # The version of the policy table held, and whether it declares a break (7.3, 11.3).
    Centre.Layer5.inform(env)
  end

  @doc "The time by the centre's clock."
  def now, do: Application.get_env(:centre, :clock, SystemClock).now()

  @doc "This centre's `centre_id` (section 3.3)."
  def centre_id, do: Application.get_env(:centre, :protocol, [])[:centre_id] || 1
end
