defmodule Centre.Protocol.Ticket do
  @moduledoc """
  Ticket issue (section 7.3): the centre introduces a device to a site.

      K_tkt      = Derive(TK_E, "MC1 tkt" || ticket_id, 32)
      TicketHead = header || centre_id || site_id || g || E || ticket_id
      TicketBody = k_c || bind || device_claim || site_claim || policy_version || issued_at || expires_at
      Ticket     = TicketHead || Seal(K_tkt, Z12, TicketHead, TicketBody)

  The contribution `k_c` goes to the device in the response and to the site inside the ticket.
  The centre keeps neither: after the exchange commits it holds the response only as bytes
  sealed under a key it has deleted (6.8). It stores nothing that links the account to the
  site. The two limits of 7.3 are two separate counters.
  """

  alias Centre.Protocol.{Claims, Env, Site}
  alias Minicrypt.Core
  alias Minicrypt.Core.Wire

  @doc """
  Executes a ticket request (12.6, `req_type` 3) for `account` and the site the request names.

  Returns `{status, response, account, site}`:

  | Status | When |
  | --- | --- |
  | 2 | The site is unknown, is suspended, or has no association with this centre yet |
  | 1 | The account or the site has had its tickets for this epoch |
  | 0 | A ticket, with the fields of the body that the device needs repeated beside it |

  `site` is `nil`, or the row stepped to the present epoch. The caller stores it either way:
  the step deletes the keys of epochs that have ended.
  """
  def issue(_env, account, nil, _fields), do: {2, nil, account, nil}
  def issue(_env, account, %{sc: nil} = site, _fields), do: {2, nil, account, site}
  # 12.6: status 2 is "unknown or inactive site".
  def issue(_env, account, %{status: status} = site, _fields) when status != 1,
    do: {2, nil, account, site}

  def issue(env, account, site, fields) do
    epoch = Env.epoch(env)
    site = Site.step(site, epoch)
    account = roll(account, epoch)
    site = roll(site, epoch)

    if account.ticket_count >= env.tickets_per_account or
         site.ticket_count >= env.tickets_per_site do
      {1, nil, account, site}
    else
      # The model draws the identifier first and the contribution second.
      ticket_id = env.rand.(16)
      k_c = env.rand.(32)

      head = %{
        centre_id: env.centre_id,
        site_id: site.site_id,
        g: site.g,
        E: site.epoch,
        ticket_id: ticket_id
      }

      # What the body and the response share. expires_at is issued_at plus 600, exactly.
      shared = %{
        device_claim: Claims.device(account.components, account.sources),
        site_claim: site.claim,
        policy_version: env.policy_version,
        issued_at: env.now,
        expires_at: env.now + Env.ticket_life()
      }

      body = ok!(Wire.encode(:ticket_body, Map.merge(shared, %{k_c: k_c, bind: fields.bind})))
      aad = ok!(Wire.head(:ticket, Map.put(head, :sealed, <<0::size(108)-unit(8)>>)))
      k_tkt = ok!(Core.k_tkt(Site.ticket_key(site), ticket_id))
      ticket = Map.put(head, :sealed, ok!(Core.seal(k_tkt, Core.z12(), aad, body)))

      # 7.3: the device cannot open the ticket, so the centre states beside it the version of
      # the site's record that it holds, and the epoch in which the site's key here took the
      # generation the ticket names.
      response =
        Map.merge(shared, %{
          k_c: k_c,
          Ticket: ticket,
          record_version: site.record_version,
          E_eff: site.e_eff
        })

      {0, {:ticket, response}, %{account | ticket_count: account.ticket_count + 1},
       %{site | ticket_count: site.ticket_count + 1}}
    end
  end

  # A counter belongs to one epoch. In a new epoch it starts again.
  defp roll(%{ticket_epoch: epoch} = row, epoch), do: row
  defp roll(row, epoch), do: %{row | ticket_epoch: epoch, ticket_count: 0}

  defp ok!({:ok, value}), do: value
end
