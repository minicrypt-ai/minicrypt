defmodule Centre.TlsFiles do
  @moduledoc """
  Serves a renewed certificate without a restart.

  The centre's TLS listener is given two file names, `CENTRE_TLS_CERT` and `CENTRE_TLS_KEY`.
  Erlang's `ssl` reads the files for a handshake and keeps what it read. Left to itself it
  reads a file again only where the file's modification time is later than its last look,
  which it takes every two minutes. A certificate made earlier and moved into place has an
  older time, and `ssl` goes on serving the one it kept.

  So this process reads the two files once a minute. Where either has changed, it tells `ssl`
  to forget what it kept (`:ssl.clear_pem_cache/0`), and the next handshake reads the files
  again. A connection that is open keeps the certificate it was made with. The listener is
  not restarted and no request is dropped.

  The two files are replaced one after the other. A handshake that falls between the two
  reads a certificate and a key that do not belong together, and fails. So after a change
  the process looks again one second later.

  It keeps a SHA-256 of each file, to tell a change by, and nothing else of them.
  """
  use GenServer

  require Logger

  @every :timer.seconds(60)
  @soon :timer.seconds(1)

  @doc "Options: `files`, the two paths, and `every`, the milliseconds between two looks."
  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @impl true
  def init(opts) do
    files = Keyword.fetch!(opts, :files)
    every = Keyword.get(opts, :every, @every)
    Process.send_after(self(), :look, every)
    {:ok, %{files: files, every: every, seen: marks(files)}}
  end

  @impl true
  def handle_info(:look, state) do
    now = marks(state.files)

    if now == state.seen do
      Process.send_after(self(), :look, state.every)
    else
      :ssl.clear_pem_cache()
      Logger.info("The TLS certificate or its key was replaced. New connections get it.")
      Process.send_after(self(), :look, min(state.every, @soon))
    end

    {:noreply, %{state | seen: now}}
  end

  # A file that cannot be read has its error as its mark, so its return is a change too.
  defp marks(files) do
    for file <- files do
      case File.read(file) do
        {:ok, bytes} -> :crypto.hash(:sha256, bytes)
        {:error, reason} -> reason
      end
    end
  end
end
