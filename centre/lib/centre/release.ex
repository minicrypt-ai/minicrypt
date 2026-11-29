defmodule Centre.Release do
  @moduledoc """
  What a release does with no Mix and no console: `bin/migrate` runs `migrate/0`, and
  `bin/centre eval` runs the others.

      bin/centre eval 'Centre.Release.learn_policy("/run/centre/policy")'

  The settings are read as for the centre itself, `DATABASE_URL` and `DB_SSL` among them.
  The centre is not started: no listener opens and nothing is published. A centre that runs
  beside it reads the database at each step, and holds what was taken from its next step on.
  """

  @app :centre

  @doc "Brings the database to the schema of this release."
  def migrate do
    Application.load(@app)

    for repo <- Application.fetch_env!(@app, :ecto_repos) do
      {:ok, _, _} = Ecto.Migrator.with_repo(repo, &Ecto.Migrator.run(&1, :up, all: true))
    end

    :ok
  end

  @doc """
  Gives the centre the next manifest, from a file that holds a `ManifestMessage`. The centre
  checks it as a reader does (10.3, 10.10) and holds it, or says why not.
  """
  def learn_manifest(path), do: learn(&Centre.Layer5.learn_manifest/1, path)

  @doc "Gives the centre a newer policy table, from a file that holds a `PolicyMessage`."
  def learn_policy(path), do: learn(&Centre.Layer5.learn_policy/1, path)

  defp learn(take, path) do
    Application.load(@app)
    message = File.read!(path)
    {:ok, result, _} = Ecto.Migrator.with_repo(Centre.Repo, fn _repo -> take.(message) end)

    case result do
      :ok -> IO.puts("taken")
      {:error, reason} -> IO.puts("not taken: #{inspect(reason)}")
    end

    result
  end

  @doc "Takes the database back to the schema of `version`."
  def rollback(repo, version) do
    Application.load(@app)
    {:ok, _, _} = Ecto.Migrator.with_repo(repo, &Ecto.Migrator.run(&1, :down, to: version))
    :ok
  end
end
