defmodule Centre.Protocol.Env do
  @moduledoc """
  What a protocol step is given besides the message and the stored state.

  The protocol modules read no clock and draw no randomness of their own. A step takes the
  time and a source of random bytes from here, so a test can fix both and a run can be
  repeated byte for byte.

  `rand` is called only where a step needs a value, and in the order the model draws them.
  In service it is `:crypto.strong_rand_bytes/1` (section 5.10: seeds and nonces come from a
  hardware-seeded source).
  """

  @enforce_keys [:centre_id, :now, :rand]
  defstruct [
    :centre_id,
    :now,
    :rand,
    # 7.3: the version of the policy table the centre holds (layer 5). `Centre.Layer5.inform/1`
    # sets it, and `break`, from the table held. With no table held this value stands.
    policy_version: 1,
    # 11.3: a break is declared. Network components are suspended, for devices and sites.
    break: false,
    # 6.2: unused network components live in a store of fixed size.
    network_store_size: 256,
    # 6.2: "A centre limits how many it answers." Components issued in any 60 seconds.
    network_per_minute: 30,
    # 7.3: tickets in one epoch, to one account and for one site.
    tickets_per_account: 120,
    tickets_per_site: 20_000,
    # 10.7: "A registry shows at most 32,767 announcements." A centre may allow itself fewer,
    # and `most_announced/1` takes no more.
    max_announced: 0x7FFF
  ]

  @type t :: %__MODULE__{
          centre_id: 0..0xFFFF,
          now: non_neg_integer,
          rand: (pos_integer -> binary),
          policy_version: non_neg_integer
        }

  # Section 6.10: an epoch is one hour.
  def epoch_seconds, do: 3600
  # Section 7.3: a ticket lives exactly this long.
  def ticket_life, do: 600
  # Section 6.10: a dated request may differ from the centre's clock by this much.
  def skew, do: 300
  # Section 6.10: a later component takes effect this many epochs after it is accepted.
  def gen_delay, do: 2
  # Section 6.10: an unused site component expires this long after it was issued.
  def site_component_life, do: 3600
  # Section 6.2: an unused network component expires this long after it was issued.
  def network_component_life, do: 600
  # Section 6.2: a component shown just in time, a transfer, a direct one and one at a kiosk.
  def shown_component_life, do: 600
  # Section 6.2: the most an offline batch or a printed sheet may wait.
  def batch_component_life, do: 30 * 86_400
  # Section 10.2: a centre publishes a snapshot at least this often.
  def snapshot_every, do: 3600
  # Section 10.7: a new identity key takes over this long after the snapshot that announces it.
  def notice, do: 7 * 86_400
  # Section 10.7: a last call stands this long before the centre announces again.
  def call_stands, do: 3600
  # Section 10.5: a centre keeps the leaves of every snapshot of this long past.
  def leaves_kept, do: 7 * 86_400
  # Section 10.8: an online key's certificate runs at most this long.
  def certificate_life, do: 90 * 86_400

  @doc """
  How long an unused device component may wait (the table of 6.2). An offline batch and a
  printed sheet wait as long as their issue record says, and 30 days at most. Every other
  component waits 600 seconds.
  """
  def component_life(3, _subtype), do: network_component_life()
  def component_life(2, subtype) when subtype in [2, 3], do: batch_component_life()
  def component_life(_channel, _subtype), do: shown_component_life()
  # Section 6.4: a pending account is deleted after this long.
  def pending_account_life, do: 86_400
  # Section 6.8: a retired account's final response is kept this long.
  def retired_response_life, do: 86_400
  # Sections 6.4, 6.6 and 6.10: this many failed attempts void a component.
  def max_fails, do: 3

  @doc """
  How many announcements this centre's registry may show (10.7): what the centre allows
  itself, and never more than the 32,767 a witness signs.
  """
  def most_announced(%__MODULE__{max_announced: max}), do: min(max, 0x7FFF)

  @doc "The epoch of a time: `E = floor(time / 3600)` (6.10)."
  def epoch(%__MODULE__{now: now}), do: div(now, epoch_seconds())
end
