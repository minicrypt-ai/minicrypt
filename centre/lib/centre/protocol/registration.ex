defmodule Centre.Protocol.Registration do
  @moduledoc """
  A site in the centre's registry (sections 10.7 and 10.8): its record, a newer one, the
  announcement of a new identity key, the owner's withdrawal, an operator's grant, and the
  entry a snapshot shows.

  Every function here is a function of its arguments. `Centre.Registry` reads and writes the
  rows, and fetches the site's own URL where a name must be validated.
  """

  alias Centre.Protocol.{Env, Site}
  alias Centre.Store.Site, as: SiteRow
  alias Minicrypt.Core.{Layer5, Wire}

  @zero16 <<0::128>>
  @zero32 <<0::256>>

  @type registration :: %{
          purpose: 1 | 2,
          record: map,
          bytes: binary,
          signature: binary,
          identity_hash: binary,
          certificates: [%{cert_id: binary, fields: map, bytes: binary}]
        }

  # ------------------------------------------------------------------ reading

  @doc "Reads a `SiteRegistration` (12.11)."
  @spec read(binary) :: {:ok, registration} | {:error, :malformed}
  def read(bytes) do
    case Wire.decode(:site_registration, bytes) do
      {:ok, %{purpose: purpose, SignedRecord: signed}} -> {:ok, signed(purpose, signed)}
      {:error, _} -> {:error, :malformed}
    end
  end

  @doc "Reads a `SignedRecord`, as a site serves it at its own URL."
  @spec read_signed(binary) :: {:ok, registration} | {:error, :malformed}
  def read_signed(bytes) do
    case Wire.decode(:signed_record, bytes) do
      {:ok, signed} -> {:ok, signed(1, signed)}
      {:error, _} -> {:error, :malformed}
    end
  end

  defp signed(purpose, %{SiteRecord: record, signature: signature, certificates: certificates}) do
    carried =
      for fields <- certificates do
        %{cert_id: ok!(Layer5.cert_id(fields)), fields: fields}
      end

    %{
      purpose: purpose,
      record: record,
      bytes: ok!(Wire.encode(:site_record, record)),
      signature: signature,
      identity_hash: ok!(Layer5.identity_hash(:site_record, record)),
      # 12.11: "A certificate the record does not list is ignored. The certificates are in any
      # order, and one may be carried twice."
      certificates:
        carried
        |> Enum.filter(&(&1.cert_id in record.cert_ids))
        |> Enum.uniq_by(& &1.cert_id)
    }
  end

  # ------------------------------------------------------------------ 10.7: what every record is held to

  @doc """
  The checks a centre makes of every record it is sent (10.7): the identity key's signature,
  that the record is dated no more than 300 seconds ahead, that its name is in canonical form
  (6.9), and each certificate that it lists and brings (10.8).

  A decoder has already checked that the identifier is that of the name (12.10).
  """
  @spec check(Env.t(), registration) :: :ok | {:error, atom}
  def check(env, reg) do
    cond do
      not signed?(reg.record.identity, :site_record, reg.record, reg.signature) ->
        {:error, :signature}

      reg.record.issued_at > env.now + Env.skew() ->
        {:error, :dated_ahead}

      # 6.9: "A receiver refuses a name that is not already in this form. It converts nothing."
      not canonical?(reg.record.name) ->
        {:error, :name}

      not Enum.all?(reg.certificates, &certificate?(env, reg.record, &1.fields)) ->
        {:error, :certificate}

      true ->
        :ok
    end
  end

  @doc """
  Whether the answer of a site's own URL validates the name of `record` against its identity
  key (10.7).

  10.7, of the record the name itself serves over HTTPS: "That record MUST name the same
  `site_id`, be under the same identity key, and carry that key's signature. It need not be
  the same version." Its date and its certificates are not compared either.
  """
  def answers_for?(answer, record) do
    answer.record.site_id == record.site_id and
      answer.record.identity == record.identity and
      signed?(answer.record.identity, :site_record, answer.record, answer.signature)
  end

  @doc """
  Whether a holder of `record` takes this `OnlineKeyCert` (10.8). The certificate names this
  site, the identity key of the record signed it, it runs from one time to a later one at most
  90 days apart, and it is in date. That the record lists it is the caller's to check.
  """
  def certificate?(env, record, cert) do
    cert.site_id == record.site_id and
      signed?(record.identity, :online_key_cert, cert, cert.signature) and
      cert.not_before < cert.not_after and
      cert.not_after - cert.not_before <= Env.certificate_life() and
      Site.cert_in_date?(env, cert)
  end

  @doc """
  Whether a service name is in the form of 6.9: a host in lower-case ASCII with no trailing
  dot, and a port only when it is not 443.
  """
  def canonical?(name) when is_binary(name) do
    {host, port} =
      case String.split(name, ":") do
        [host] -> {host, nil}
        [host, port] -> {host, port}
        _ -> {"", nil}
      end

    byte_size(host) in 1..253 and
      Enum.all?(
        String.split(host, "."),
        &(&1 =~ ~r/\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z/)
      ) and port?(port)
  end

  defp port?(nil), do: true

  defp port?(port) do
    case Integer.parse(port) do
      # No leading zero, and 443 is never written.
      {n, ""} -> n in 1..65_535 and n != 443 and Integer.to_string(n) == port
      _ -> false
    end
  end

  # ------------------------------------------------------------------ 10.7: what the centre does with it

  @doc """
  Whether the centre must validate the name against the record's identity key before it can
  take this registration: a new name, or the announcement of another key for a name it holds.
  """
  def validates?(nil, %{purpose: 1}), do: true

  def validates?(%SiteRow{} = site, %{purpose: 2} = reg),
    do: reg.record.identity != site.identity_key

  def validates?(_site, _reg), do: false

  @doc """
  What a registration that passed `check/2` does (10.7).

  `site` is the row the centre holds for the name, or `nil`. `validated` is `%{method: _}` if
  the name was just validated against the record's identity key, and `nil` if not. `shown` is
  how many sites of the registry have a new key announced, counted when a site that has none
  asks for one.

  | Result | Meaning |
  | --- | --- |
  | `{:new, site}` | A new name. The entry records when it was validated, and how. |
  | `{:update, site}` | A known name, under the key held, with a higher version |
  | `{:same, site}` | The same record again. It may bring a certificate it lists. |
  | `{:announce, site}` | A new identity key is announced for a name the centre holds |
  | `{:unchanged, site}` | A request for the key already announced. Nothing changes. |
  """
  @spec decide(Env.t(), SiteRow.t() | nil, registration, map | nil, non_neg_integer) ::
          {:new | :update | :same | :announce | :unchanged, SiteRow.t()} | {:error, atom}
  def decide(env, nil, %{purpose: 1} = reg, validated, _shown) do
    cond do
      # 11.3: "A centre registers no new name while the policy table declares a break."
      env.break ->
        {:error, :break}

      validated == nil ->
        {:error, :not_validated}

      true ->
        {:new,
         %SiteRow{
           site_id: reg.record.site_id,
           service_name: reg.record.name,
           status: 1,
           record: reg.bytes,
           record_sig: reg.signature,
           record_version: reg.record.version,
           identity_key: reg.record.identity,
           identity_hash: reg.identity_hash,
           validated_at: env.now,
           method: validated.method
         }}
    end
  end

  # 12.11: purpose 2 is "for a name the centre holds".
  def decide(_env, nil, %{purpose: 2}, _validated, _shown), do: {:error, :unknown_site}

  def decide(_env, %SiteRow{} = site, %{purpose: 1} = reg, _validated, _shown) do
    cond do
      # "A record under another identity key is not an update. It is a replacement."
      reg.record.identity != site.identity_key ->
        {:error, :another_key}

      # "The same record again is accepted, and may bring a certificate it lists."
      reg.bytes == site.record ->
        {:same, site}

      reg.record.version <= site.record_version ->
        {:error, :not_newer}

      true ->
        {:update,
         %{
           site
           | record: reg.bytes,
             record_sig: reg.signature,
             record_version: reg.record.version
         }}
    end
  end

  def decide(env, %SiteRow{} = site, %{purpose: 2} = reg, validated, shown) do
    cond do
      # 10.7: "No replacement is asked for, and none takes effect, while a break is declared."
      env.break ->
        {:error, :break}

      # 10.7: "The centre checks it as it checks any record, refuses one under the key it
      # already holds, and validates the name against the new key, as for a new name."
      reg.record.identity == site.identity_key ->
        {:error, :same_key}

      # 10.7: "A registry shows at most 32,767 announcements. A centre that shows that many
      # refuses a request for a site that has none announced".
      site.announced == nil and shown >= Env.most_announced(env) ->
        {:error, :full}

      validated == nil ->
        {:error, :not_validated}

      # 10.7: "A request for the key already announced changes nothing. The announcement keeps
      # its date." Not the date, and not the record announced: the request is a record, and
      # anyone who has seen it can send it again.
      site.announced != nil and site.announced.identity_key == reg.record.identity ->
        {:unchanged, site}

      # 10.7: "A second request for a site that has one announced takes its place if it brings
      # another key. The next snapshot shows the new announcement, with a date seven days
      # after its own time."
      true ->
        {:announce,
         %{
           site
           | announced: %{
               record: reg.bytes,
               signature: reg.signature,
               # 10.7: "The record under the new key carries a version of its own, whatever
               # the old record's was."
               version: reg.record.version,
               identity_key: reg.record.identity,
               identity_hash: reg.identity_hash,
               validated_at: env.now,
               method: validated.method,
               # The date it takes over. The seven days run from the first snapshot that shows
               # the announcement, and that snapshot sets it.
               from: nil,
               # 10.7: "A centre keeps every date it has given a request, for as long as the
               # request is announced." The dates before `from`, oldest first. "When the
               # announcement is withdrawn, gives way to another, or is made, its dates go
               # with it: a request made afresh has only its own."
               dates: [],
               # The centre took a new manifest before the date: the next snapshot announces
               # the request again.
               again: false,
               # The time of the snapshot that showed it once more past its date: its last
               # call to the roster of the manifest held. `nil` while it has had none. The call
               # stands for `Env.call_stands/0` seconds from then.
               call: nil
             }
         }}
    end
  end

  @doc """
  The owner withdraws an announcement (10.7). The statement is under the identity key the
  centre holds, and names the announcement: the hash of the new key, and the date it was due.
  The centre drops the announcement that the statement names, and no other.

  10.7: "A statement names an announcement if it names the announced key and any date the
  centre has given that request." A centre that announces again of its own accord has not
  been asked again, and the owner's objection under an earlier date still says the key is not
  lost.

  10.7: "An announcement has no date until a snapshot shows it, so a `Withdrawal` that arrives
  before that snapshot names nothing, and is refused." Its `from` is `nil` until then, which
  no date a statement names is equal to.
  """
  @spec withdraw(SiteRow.t() | nil, map) :: {:ok, SiteRow.t()} | {:error, atom}
  def withdraw(site, withdrawal) do
    cond do
      site == nil or withdrawal.identity != site.identity_key ->
        {:error, :not_this_key}

      not signed?(site.identity_key, :withdrawal, withdrawal, withdrawal.signature) ->
        {:error, :signature}

      site.announced == nil or site.announced.identity_hash != withdrawal.pending or
          withdrawal.pending_from not in dates(site.announced) ->
        {:error, :no_such_announcement}

      true ->
        {:ok, %{site | announced: nil}}
    end
  end

  # ------------------------------------------------------------------ 10.7: at a snapshot

  @doc """
  Every date the centre has given the request it announces, the one it shows now first
  (10.7, "The dates of a request"). `[nil]` for an announcement no snapshot has shown.
  """
  def dates(announced), do: [announced.from | Map.get(announced, :dates, [])]

  @doc """
  What taking a new manifest at `now` does to a site's announcement (10.7, "A new manifest").

  "A centre that takes a new manifest announces again, in its next snapshot, whatever has a
  date later than its clock. What has a date at or before its clock keeps it: the centre
  calls once more under the new manifest, in a snapshot dated later than the date". Every
  witness counts from its first signature under the new manifest, so what is not yet due is
  marked to be announced again. A call is to one roster, so what is due has had none under
  this one.
  """
  def new_manifest(%SiteRow{announced: nil} = site, _now), do: site

  def new_manifest(%SiteRow{announced: announced} = site, now) do
    if announced.from != nil and now < announced.from,
      do: %{site | announced: Map.put(announced, :again, true)},
      else: %{site | announced: Map.put(announced, :call, nil)}
  end

  @doc """
  What a snapshot made now does to a site's announcement (10.7). `called` is asked whether a
  quorum of the roster of the manifest held has signed, under that manifest, a snapshot that
  shows this announcement past its date. It is given the announcement, and is asked only once
  the date has come.

  | Result | Meaning |
  | --- | --- |
  | `{:none, site}` | Nothing is announced, or it is shown as it was: before its date, or while a last call stands |
  | `{:shown, site}` | This snapshot is the first to show the announcement. The date is seven days after its time. |
  | `{:again, site}` | This snapshot announces the request again: the centre took a new manifest before the date, or the last call has stood for 3,600 seconds and found no quorum. The date is seven days after its time, and the date before is kept. |
  | `{:dropped, site}` | The date came while a break is declared. The announcement is dropped. |
  | `{:called, site}` | The date is past. This snapshot shows the announcement once more: the last call. |
  | `{:replaced, site}` | A quorum signed the call. The new record takes the place of the old. |

  At a replacement the centre keeps nothing of the old owner's: not its chain key there, not
  its certificates, not its operators' grants. The caller deletes the last two. The new owner
  starts as a new site does, with a first component.
  """
  def at_snapshot(_env, %SiteRow{announced: nil} = site, _called), do: {:none, site}

  def at_snapshot(env, %SiteRow{announced: %{from: nil} = announced} = site, _called) do
    {:shown, %{site | announced: %{announced | from: env.now + Env.notice()}}}
  end

  def at_snapshot(env, %SiteRow{announced: announced} = site, called) do
    cond do
      # 10.7: "A centre that takes a new manifest announces again, in its next snapshot,
      # whatever has a date later than its clock." It had one when the manifest came.
      Map.get(announced, :again, false) ->
        {:again, again(env, site)}

      env.now < announced.from ->
        {:none, site}

      # "An announcement that comes due during a break is dropped."
      env.break ->
        {:dropped, %{site | announced: nil}}

      # 10.7: "It makes the change in the first snapshot after a quorum of the roster of the
      # manifest it holds has signed, under that manifest, a snapshot that is dated later
      # than the date and shows the announcement."
      called.(announced) ->
        {:replaced,
         %SiteRow{
           site_id: site.site_id,
           service_name: site.service_name,
           # 10.7: "A replacement that falls due leaves the entry suspended."
           status: site.status,
           record: announced.record,
           record_sig: announced.signature,
           record_version: announced.version,
           identity_key: announced.identity_key,
           identity_hash: announced.identity_hash,
           # 10.7: "The entry then says when and how the name was validated for the new key,
           # which was when it was first announced."
           validated_at: announced.validated_at,
           method: announced.method,
           __meta__: site.__meta__
         }}

      # 10.7: "A call stands for 3,600 seconds. The first snapshot dated that long after it,
      # if no snapshot past the date has a quorum by then, announces again: the same request,
      # with a date seven days after its own time. A snapshot made sooner shows the
      # announcement as it was, and a quorum on it serves as well."
      Map.get(announced, :call) != nil and env.now >= announced.call + Env.call_stands() ->
        {:again, again(env, site)}

      Map.get(announced, :call) != nil ->
        {:none, site}

      # 10.7: "Past the date the centre shows the announcement once more". A snapshot dated
      # at the date is not past it, and is no call.
      env.now > announced.from ->
        {:called, %{site | announced: Map.put(announced, :call, env.now)}}

      true ->
        {:none, site}
    end
  end

  # The same request under a new date, seven days on. It is a new announcement to every
  # witness and to the owner, and the centre keeps the date it gave before.
  defp again(env, site) do
    announced = site.announced

    %{
      site
      | announced:
          Map.merge(announced, %{
            dates: Map.get(announced, :dates, []) ++ [announced.from],
            from: env.now + Env.notice(),
            again: false,
            call: nil
          })
    }
  end

  # ------------------------------------------------------------------ 10.8: an operator's grant

  @doc """
  Whether the centre takes an `OperatorGrant` that `account_id` presents (10.8), in the order
  of that section. `:ok`, or the reason it is refused.
  """
  @spec grant(Env.t(), SiteRow.t() | nil, binary, map) :: :ok | {:error, atom}
  def grant(env, site, account_id, grant) do
    cond do
      site == nil or not Site.active?(site) ->
        {:error, :unknown_site}

      grant.centre_id != env.centre_id or grant.account_id != account_id ->
        {:error, :another}

      not signed?(site.identity_key, :operator_grant, grant, grant.signature) ->
        {:error, :signature}

      grant.issued_at > env.now + Env.skew() or env.now > grant.not_after ->
        {:error, :out_of_date}

      grant.issued_at < grants_from(site) ->
        {:error, :voided}

      true ->
        :ok
    end
  end

  @doc "The time before which the record the centre holds voids every grant (12.10)."
  def grants_from(%SiteRow{} = site), do: record(site).grants_from

  @doc "The fields of the `SiteRecord` the centre holds for a site."
  def record(%SiteRow{record: bytes}), do: ok!(Wire.decode(:site_record, bytes))

  # ------------------------------------------------------------------ 10.2: the entry

  @doc "The `SiteEntry` of a site: the value of its leaf (12.10)."
  def entry(%SiteRow{} = site) do
    accepted = site.accepted || %{g: 0, e_eff: 0, component_id: @zero16}
    announced = site.announced

    %{
      status: site.status,
      record_version: site.record_version,
      record_hash: ok!(Layer5.hash(:site_record, record(site))),
      identity_hash: site.identity_hash,
      validated_at: site.validated_at,
      method: site.method,
      g: accepted.g,
      E_eff: accepted.e_eff,
      component_id: accepted.component_id,
      pending: if(announced, do: announced.identity_hash, else: @zero32),
      pending_from: if(announced, do: announced.from, else: 0)
    }
  end

  # ------------------------------------------------------------------ shared

  defp signed?(key, structure, fields, signature) do
    Layer5.verify(key, ok!(Layer5.signed_message(structure, fields)), signature) == :ok
  end

  defp ok!({:ok, value}), do: value
end
