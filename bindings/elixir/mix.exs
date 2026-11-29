defmodule Minicrypt.MixProject do
  use Mix.Project

  def project do
    [
      app: :minicrypt,
      version: "0.0.0",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [extra_applications: []]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  # The hex package and the crate in native/minicrypt_nif/Cargo.toml are the same version.
  defp deps do
    [{:rustler, "0.38.0", runtime: false}]
  end
end
