defmodule Centre.Protocol.Device do
  @moduledoc """
  The centre's side of a device's association: components (section 6.2), activation (6.4),
  the centre channel (6.8), adding a component (6.6), moving to a new device (6.7) and closing
  an account (6.5).

  Every function here is a function of its arguments. It reads no clock, no database and no
  randomness but through `Centre.Protocol.Env`. It returns what to reply and the rows to
  store. `Centre.Service` runs each inside one transaction and replies after the commit.

  A refusal carries a reason. The reason is for tests and never leaves the centre: on the wire
  every refusal is the same six bytes (5.10, 12.2).
  """

  alias Centre.Protocol.{Claims, Env}
  alias Centre.Store.{Account, Enrolment}
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @type reply :: {:reply, binary} | {:refused, atom}
  @type effect :: {:insert, struct} | {:update, struct} | {:delete, struct}

  @transfer 4

  # ------------------------------------------------------------------ 6.2: a component waits

  @doc """
  The row of an unused component, or `{:error, :life}`.

  `life` is how long it is asked to wait. A centre refuses one that asks for longer than its
  row of the table in 6.2 allows: 600 seconds, or 30 days for an offline batch and a printed
  sheet. With no `life` given the component waits as long as its row allows.
  """
  @spec pending_component(Env.t(), map) :: {:ok, Enrolment.t()} | {:error, :life}
  def pending_component(env, attrs) do
    channel = Map.fetch!(attrs, :channel)
    subtype = Map.get(attrs, :subtype, 0)
    longest = Env.component_life(channel, subtype)
    life = Map.get(attrs, :life) || longest

    if life > longest do
      {:error, :life}
    else
      {:ok,
       %Enrolment{
         enrol_id: Map.fetch!(attrs, :enrol_id),
         store: Map.get(attrs, :store, "issued"),
         state: "pending",
         seed: Map.fetch!(attrs, :seed),
         channel: channel,
         subtype: subtype,
         kex_bit: Map.get(attrs, :kex_bit, 255),
         introducer_id: Map.get(attrs, :introducer_id, <<0::128>>),
         root_id: Map.get(attrs, :root_id, <<0::128>>),
         issued_at: env.now,
         expires_at: env.now + life,
         fails: 0,
         source: Map.get(attrs, :source),
         close_old: Map.get(attrs, :close_old, false),
         source_records: Map.get(attrs, :source_records)
       }}
    end
  end

  # ------------------------------------------------------------------ 6.4: activation

  @doc """
  Handles an `ActivateRequest` (6.4, 12.5).

  `enrolment` is the row the request names, locked, or `nil`. `account` is the account that
  enrolment made, if it made one.

  The checks, in the order of 6.4:

  1. What time alone removes. A component that has expired is erased, and an account that has
     been pending for more than 24 hours is deleted with its stored response.
  2. The entry is known. One that is used, voided or expired is not. A used entry whose
     account is still pending answers the identical request with the identical response.
  3. `tag1`. A failure counts against the entry, and the third voids it.
  4. The three observed values equal the record's. A difference is refused and not counted.
  """
  @spec activate(Env.t(), binary, map, Enrolment.t() | nil, Account.t() | nil) ::
          {reply, [effect]}
  def activate(env, bytes, req, enrolment, account) do
    hash = h(bytes)
    # Step 1, before anything is looked at.
    {enrolment, account, lapsed} = lapse(env, enrolment, account)

    cond do
      enrolment == nil ->
        refuse(:unknown_entry, lapsed)

      enrolment.state == "used" ->
        if account != nil and account.status == "pending" and
             eq?(account.act_request_hash, hash) do
          {{:reply, account.act_response}, lapsed}
        else
          refuse(:entry_used, lapsed)
        end

      enrolment.state == "expired" ->
        refuse(:entry_expired, lapsed)

      enrolment.state != "pending" ->
        refuse(:entry_void, lapsed)

      true ->
        activate_pending(env, bytes, hash, req, enrolment)
    end
  end

  # 6.4, step 1: "What time alone removes: components that have expired (section 6.2), and
  # accounts that have been pending for more than 24 hours."
  defp lapse(env, enrolment, account) do
    {enrolment, effects} =
      if enrolment != nil and enrolment.state == "pending" and env.now > enrolment.expires_at do
        expired = erase(enrolment, "expired")
        {expired, [update: expired]}
      else
        {enrolment, []}
      end

    if account != nil and account.status == "pending" and not pending_live?(env, account),
      do: {enrolment, nil, effects ++ [delete: account]},
      else: {enrolment, account, effects}
  end

  defp activate_pending(env, bytes, hash, req, enrolment) do
    ak = ok!(Core.activation_key(enrolment.seed, env.centre_id, enrolment.enrol_id))
    tag1 = ok!(Core.act1(ak, ok!(Wire.before_tag(:activate_request, req))))

    cond do
      # Step 3.
      not eq?(tag1, req.tag1) ->
        refuse(:bad_tag, update: count_failure(enrolment))

      # Step 4.
      not observed_match?(req, enrolment) ->
        refuse(:observed)

      true ->
        # The model draws the account first and the nonce second.
        account_id = env.rand.(16)
        centre_nonce = env.rand.(32)
        record = component_record(env, enrolment)
        sources = sources(%{}, enrolment)
        claim = Claims.device([record], sources)

        response = %{
          account_id: account_id,
          centre_nonce: centre_nonce,
          R: record,
          claim: claim,
          tag2: <<0::256>>
        }

        # T = ActivateRequest || ActivateResponse without tag2
        t = bytes <> ok!(Wire.before_tag(:activate_response, response))
        tag2 = ok!(Core.act2(ak, t))
        response_bytes = ok!(Wire.encode(:activate_response, %{response | tag2: tag2}))

        account = %Account{
          account_id: account_id,
          status: "pending",
          n: 0,
          ck: ok!(Core.chain_0(enrolment.seed, t)),
          revoke_commit: req.revoke_commit,
          components: [record],
          sources: sources,
          act_request_hash: hash,
          act_response: response_bytes,
          created_at: env.now,
          # 6.7: the account a transfer comes from, and whether it closes at the first
          # exchange of this one.
          source: enrolment.source,
          closes: if(enrolment.close_old, do: enrolment.source)
        }

        # Both delete s and AK (6.4). The seed leaves the row in the transaction that
        # stores the chain key.
        used = %{erase(enrolment, "used") | account_id: account_id}

        {{:reply, response_bytes}, [insert: account, update: used]}
    end
  end

  @doc "Whether a pending account is younger than 24 hours (6.4)."
  def pending_live?(env, account), do: env.now <= account.created_at + Env.pending_account_life()

  # ------------------------------------------------------------------ 6.8: the centre channel

  @doc """
  The first half of an exchange (6.8): decide what to do with an `ExchangeRequest`.

  | Centre holds `n`, request has `m` | Result |
  | --- | --- |
  | `m = n - 1`, and `H(Request)` matches | `{:replay, stored response}` |
  | `m = n`, and it opens | `{:opened, request}`, or `{:opened, :malformed}` for a body that does not decode |
  | Anything else | `{:refused, reason}` |

  An account that has been pending for more than 24 hours is `:lapsed`: time has removed it
  (6.4), and the caller deletes the row. A retired account answers a repeat of its last
  request for 24 hours and nothing else. Every other closed account is refused as an account
  the centre never held (6.5).
  """
  @spec open(Env.t(), binary, map, Account.t() | nil) ::
          {:replay, binary} | {:opened, Wire.request() | :malformed} | {:refused, atom} | :lapsed
  def open(env, bytes, req, account) do
    cond do
      account == nil ->
        {:refused, :no_account}

      account.status == "pending" and not pending_live?(env, account) ->
        :lapsed

      account.last_response != nil and req.n == account.n - 1 and
        final_kept?(env, account) and eq?(account.last_request_hash, h(bytes)) ->
        {:replay, account.last_response}

      # 6.5: on the wire, as for an account the centre never held.
      account.status not in ["pending", "active"] ->
        {:refused, :closed}

      req.n != account.n ->
        {:refused, :counter}

      true ->
        head =
          ok!(Wire.exchange_head(:exchange_request, env.centre_id, account.account_id, req.n))

        case Core.open(ok!(Core.k_req(account.ck)), Core.z12(), head, req.sealed) do
          {:ok, body} ->
            case Wire.request_from_body(body) do
              {:ok, request} -> {:opened, request}
              # 12.2: once a request opens, the answer is a response with a status.
              {:error, _} -> {:opened, :malformed}
            end

          {:error, _} ->
            {:refused, :open}
        end
    end
  end

  # 6.8: "When an account is retired, its final response is kept for 24 hours."
  defp final_kept?(env, %{status: "retired", closed_at: closed_at}),
    do: env.now <= closed_at + Env.retired_response_life()

  defp final_kept?(_env, _account), do: true

  @doc """
  The second half of an exchange (6.8): seal the response and move the account one step.

  `status` and `response` are what the request's execution gave. `account` carries any change
  that execution made to it. `next_ck` is `CK_{n+1}`: the ratchet of 6.8, or the combination
  of 6.6 when the exchange added a component.

  The caller stores the returned account and sends the bytes only after the commit.
  """
  @spec close(Env.t(), binary, Account.t(), 0..9, 0..6, Wire.response() | nil, binary | nil) ::
          {binary, Account.t()}
  def close(env, bytes, account, req_type, status, response, next_ck) do
    claim = Claims.device(account.components, account.sources)

    payload =
      if status == 0, do: ok!(Wire.response_to_payload(req_type, response)), else: <<>>

    body =
      ok!(
        Wire.encode(:response_body, %{status: status, claim: claim, notices: [], payload: payload})
      )

    head =
      ok!(Wire.exchange_head(:exchange_response, env.centre_id, account.account_id, account.n))

    sealed = ok!(Core.seal(ok!(Core.k_resp(account.ck)), Core.z12(), head, body))

    response_bytes =
      ok!(
        Wire.encode(:exchange_response, %{
          centre_id: env.centre_id,
          account_id: account.account_id,
          n: account.n,
          sealed: sealed
        })
      )

    account = %{
      account
      | ck: next_ck,
        n: account.n + 1,
        last_request_hash: h(bytes),
        last_response: response_bytes,
        status: if(account.status == "pending", do: "active", else: account.status),
        # 6.4: at the account's first exchange the centre deletes the stored response.
        act_request_hash: nil,
        act_response: nil
    }

    {response_bytes, account}
  end

  @doc "`CK_{n+1} = Derive(CK_n, \"MC1 ratchet\", 32)` (6.8)."
  def ratchet(account), do: ok!(Core.ratchet(account.ck))

  # ------------------------------------------------------------------ 6.6: adding a component

  @doc """
  Executes an add-component request (6.6) as exchange `n` of `account`.

  Returns `{status, response, account, next_ck, effects}`. The centre makes the four checks of
  6.4 in their order. An entry it does not know, a wrong `tag1` and a difference in the
  observed values each produce an authenticated refusal with status 4: the exchange completes
  without mixing. A wrong `tag1` counts against the component as in an activation.
  """
  def add_component(env, account, fields, enrolment) do
    plain = {4, nil, account, ratchet(account), []}

    cond do
      # Step 1: time first.
      enrolment != nil and enrolment.state == "pending" and env.now > enrolment.expires_at ->
        put_elem(plain, 4, update: erase(enrolment, "expired"))

      # Step 2.
      enrolment == nil or enrolment.state != "pending" ->
        plain

      true ->
        ak = ok!(Core.activation_key(enrolment.seed, env.centre_id, enrolment.enrol_id))
        request = ok!(Wire.request_to_payload({:add_component, fields}))
        # tag1 covers the 51 bytes of the request payload before it.
        preceding = binary_part(request, 0, 51)
        tag1 = ok!(Core.add1(ak, env.centre_id, account.account_id, account.n, preceding))

        cond do
          # Step 3.
          not eq?(tag1, fields.tag1) ->
            put_elem(plain, 4, update: count_failure(enrolment))

          # Step 4.
          not observed_match?(fields, enrolment) ->
            plain

          true ->
            record = component_record(env, enrolment)
            components = account.components ++ [record]
            sources = sources(account.sources, enrolment)
            # Both claims describe the account after the exchange (6.6).
            claim = Claims.device(components, sources)
            centre_nonce = env.rand.(32)

            before_tag2 =
              centre_nonce <>
                ok!(Wire.encode(:component_record, record)) <> ok!(Wire.encode(:leg_claim, claim))

            t_add =
              ok!(Core.t_add(env.centre_id, account.account_id, account.n, request, before_tag2))

            tag2 = ok!(Core.add2(ak, t_add))

            next_ck =
              ok!(
                Core.chain_after_add(
                  t_add,
                  account.account_id,
                  ratchet(account),
                  enrolment.enrol_id,
                  enrolment.seed
                )
              )

            response =
              {:add_component, %{centre_nonce: centre_nonce, R: record, claim: claim, tag2: tag2}}

            used = %{erase(enrolment, "used") | account_id: account.account_id}

            {0, response, %{account | components: components, sources: sources}, next_ck,
             [update: used]}
        end
    end
  end

  # ------------------------------------------------------------------ 6.7: moving to a new device

  @doc """
  Executes a transfer request (6.7, `req_type` 5): the old device hands the centre `t` for a
  new device to activate.

  The centre stores `t` as a pending component with channel 4, linked to the old account. It
  expires after 600 seconds. With it the centre keeps what the old account's records support
  now: 9.3 resolves a transfer through its source, and a transfer never improves on it.

  `held` is the component the centre already holds under that `enrol_id`, if any. Returns
  `{status, response, effects}`.
  """
  def transfer(env, account, fields, held) do
    if held != nil do
      # 6.7: "A request that names an `enrol_id` the centre already holds is answered with
      # status 4, and what is held stays."
      {4, nil, []}
    else
      {:ok, component} =
        pending_component(env, %{
          enrol_id: fields.enrol_id,
          seed: fields.t,
          channel: @transfer,
          source: account.account_id,
          close_old: fields.close_old == 1,
          source_records: Claims.resolve(account.components, account.sources)
        })

      {0, {:empty, %{}}, [insert: component]}
    end
  end

  # ------------------------------------------------------------------ 6.5: closing an account

  @doc """
  Whether `r` is the revocation secret of `account`: `revoke_commit = H("MC1 revoke" || r)[0..32]`.
  """
  def revokes?(account, r), do: eq?(ok!(Core.revoke_commit(r)), account.revoke_commit)

  @doc """
  A closed account (the table of 6.5). Its chain key is erased in the step that closes it.

  | `status` | What closed it | What is kept |
  | --- | --- | --- |
  | `revoked` | A revoke request whose `r` opens the commitment | Nothing a request could be answered from |
  | `retired` | A retire request (6.8) | The final response, for 24 hours (`keep_response`) |
  | `moved` | The first exchange of the account it was moved to (6.7) | Nothing |

  The component records stay.
  """
  def closed(env, account, status, keep_response) do
    %{
      account
      | status: status,
        ck: nil,
        closed_at: env.now,
        last_response: if(keep_response, do: account.last_response),
        last_request_hash: if(keep_response, do: account.last_request_hash),
        act_request_hash: nil,
        act_response: nil
    }
  end

  # ------------------------------------------------------------------ shared

  # The record R of 6.1 and 12.3, completed with the day of activation.
  defp component_record(env, enrolment) do
    %{
      enrol_id: enrolment.enrol_id,
      channel: enrolment.channel,
      subtype: enrolment.subtype,
      kex_bit: enrolment.kex_bit,
      introducer_id: enrolment.introducer_id,
      root_id: enrolment.root_id,
      issued_at: enrolment.issued_at,
      activated_on: div(env.now, 86_400)
    }
  end

  # What a transfer component rests on, kept beside the account's own records (9.3).
  defp sources(sources, %{channel: @transfer} = enrolment),
    do: Map.put(sources || %{}, enrolment.enrol_id, enrolment.source_records || [])

  defp sources(sources, _enrolment), do: sources || %{}

  defp observed_match?(observed, enrolment) do
    observed.observed_channel == enrolment.channel and
      observed.observed_subtype == enrolment.subtype and
      observed.observed_kex == enrolment.kex_bit
  end

  # One more failed attempt. The third voids the entry and erases its seed (6.4).
  defp count_failure(enrolment) do
    fails = enrolment.fails + 1

    if fails >= Env.max_fails(),
      do: %{erase(enrolment, "void") | fails: fails},
      else: %{enrolment | fails: fails}
  end

  @doc "The enrolment with its seed erased, in the state given (5.10)."
  def erase(enrolment, state), do: %{enrolment | seed: nil, state: state}

  defp refuse(reason, effects \\ []), do: {{:refused, reason}, effects}

  defp h(bytes), do: ok!(Core.h(bytes))

  # Tags and hashes are compared in constant time (5.10).
  defp eq?(a, b) when is_binary(a) and is_binary(b), do: ok!(Core.ct_eq(a, b))
  defp eq?(_, _), do: false

  defp ok!({:ok, value}), do: value
end
