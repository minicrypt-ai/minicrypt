defmodule Centre.Settings do
  @moduledoc """
  The files a centre in service is given, checked once as it starts.

  | Setting | The file | Holds a secret |
  | --- | --- | --- |
  | `CENTRE_TLS_CERT` | The certificate of the TLS listener | No |
  | `CENTRE_TLS_KEY` | Its private key | Yes |
  | `CENTRE_SNAPSHOT_KEY_FILE` | The seed of the snapshot key | Yes |
  | `CENTRE_MANIFEST_FILE` | The manifest the centre starts from | No |

  A file that is named and cannot be read stops the start, with the setting's name in the
  message: a centre that started without its snapshot key would publish nothing and say
  nothing. A file that holds a secret and can be read by its group or by everyone is named
  in a warning. Nothing of a file's content is logged.
  """

  require Logger

  @doc "The files the settings name: `{setting, path, :secret | :public}`."
  def files do
    https = Application.get_env(:centre, CentreWeb.Endpoint, [])[:https] || []

    [
      {"CENTRE_TLS_CERT", https[:certfile], :public},
      {"CENTRE_TLS_KEY", https[:keyfile], :secret},
      {"CENTRE_SNAPSHOT_KEY_FILE", file(Application.get_env(:centre, :snapshot_key)), :secret},
      {"CENTRE_MANIFEST_FILE", file(Application.get_env(:centre, :first_manifest)), :public}
    ]
    |> Enum.filter(fn {_setting, path, _kind} -> is_binary(path) end)
  end

  defp file({:file, path}), do: path
  defp file(_), do: nil

  @doc """
  Raises where a named file cannot be read, or the seed is not one. Returns the settings
  whose secret file others can read, after a warning for each.
  """
  def check!(files \\ files()) do
    for {setting, path, _kind} <- files do
      case File.read(path) do
        {:ok, _bytes} -> :ok
        {:error, reason} -> raise "#{setting} names #{path}, which cannot be read: #{reason}"
      end
    end

    # The seed is read as it will be used, so that a file of the wrong length stops the
    # start too. The key is made here, once, and kept.
    if Enum.any?(files, &match?({"CENTRE_SNAPSHOT_KEY_FILE", _, _}, &1)),
      do: Centre.Layer5.Keys.snapshot_key()

    for {setting, path, :secret} <- files, open?(path) do
      Logger.warning("#{setting} names #{path}, which more than its owner can read.")
      setting
    end
  end

  defp open?(path), do: Bitwise.band(File.stat!(path).mode, 0o077) != 0
end
