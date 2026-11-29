ExUnit.start()

# model_driver/ uses this database outside the sandbox. Start from nothing.
Ecto.Adapters.SQL.Sandbox.unboxed_run(Centre.Repo, fn ->
  Centre.Repo.query!(
    "TRUNCATE enrolments, accounts, sites, site_certs, site_grants, manifests, policy_tables, " <>
      "snapshots, witness_signatures"
  )
end)

Ecto.Adapters.SQL.Sandbox.mode(Centre.Repo, :manual)
