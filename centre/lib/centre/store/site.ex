defmodule Centre.Store.Site do
  @moduledoc """
  A registered site and its association with this centre (section 6.10).

  | Field | Section 6.10 |
  | --- | --- |
  | `g`, `epoch`, `sc` | The generation, the epoch and the chain key `SC_E`. `g` is 0 and `sc` is null before the first component. |
  | `claim` | The leg claim tickets carry now. A later component changes it when its generation takes effect. |
  | `comps` | The components in the key, as the site reported them. |
  | `pending` | The one unused component: its id, its secret `sk`, the path, who fetched it, when. |
  | `last_tls` | The request that produced a pending TLS component, and the reply that holds its secret. |
  | `change` | A scheduled change of generation: `sk`, `m`, the transcript `T`, and when it takes effect. |
  | `last_act` | The latest activation request's hash, and the response to it. |
  | `seen` | Nonces of dated requests, each kept until 600 seconds after the time its request names. |
  | `e_eff` | The epoch in which the key took the generation `g`. A ticket states it (7.3). |
  | `accepted` | The generation, the epoch and the component of the last activation accepted. The snapshot shows it (10.2). |

  And its entry in the registry (section 10.7):

  | Field | Section 10 |
  | --- | --- |
  | `status` | 1 active, 2 suspended |
  | `record`, `record_sig`, `record_version` | The `SiteRecord` the centre holds, the identity key's signature on it, and its version |
  | `identity_key`, `identity_hash` | The identity key of that record, and its hash (12.9) |
  | `validated_at`, `method` | When the name was validated against the identity key, and how: 1 over HTTPS, 2 by DNS |
  | `announced` | An announced new identity key: the record under it, its signature, its hash, how the name was validated, and `from`, the date it takes over. `from` is `nil` until a snapshot has shown the announcement. `dates` holds every date the centre gave the request before that one, `again` says that a new manifest came before the date and the next snapshot announces again, and `call` is the time of the snapshot that showed it past its date, the last call. An announcement written before these were kept has none of the three, and is read as one with no earlier date, no mark and no call. |
  """
  use Ecto.Schema

  alias Centre.Store.Term

  @primary_key {:site_id, :binary, autogenerate: false}
  schema "sites" do
    field :service_name, :string
    field :identity_key, :binary
    field :identity_hash, :binary
    field :validated_at, :integer
    field :method, :integer, default: 1
    field :status, :integer, default: 1
    field :record, :binary
    field :record_sig, :binary
    field :record_version, :integer, default: 0
    field :announced, Term
    field :accepted, Term
    field :e_eff, :integer
    field :g, :integer, default: 0
    field :epoch, :integer
    field :sc, :binary, redact: true
    field :claim, Term
    field :comps, Term, default: []
    field :pending, Term, redact: true
    field :last_tls, Term, redact: true
    field :change, Term, redact: true
    field :last_act, Term
    field :seen, Term, default: %{}
    field :ticket_epoch, :integer
    field :ticket_count, :integer, default: 0
  end
end
