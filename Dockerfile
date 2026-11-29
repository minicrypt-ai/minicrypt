# The key centre (centre/) as an image. Build it from the repository root, for linux/amd64:
#
#     docker build --platform linux/amd64 -t minicrypt-centre .
#
# Two stages. The first has Rust and Elixir and makes a `mix release`: the build needs
# centre/, bindings/elixir/ and core/, and .dockerignore sends nothing else. The second is
# Debian with that release in /app and nothing to build with.
#
# The centre runs as uid 10001. It listens for TLS on 4443, and for plain HTTP on the
# loopback address only. centre/README.md, "Deploying", has every setting.

ARG ELIXIR_IMAGE=docker.io/hexpm/elixir:1.20.5-erlang-29.1.3-debian-trixie-20261123-slim
ARG RUST_IMAGE=docker.io/library/rust:1.99.0-slim-trixie
ARG RUNTIME_IMAGE=docker.io/library/debian:trixie-20261123-slim

FROM ${RUST_IMAGE} AS rust

# ---------------------------------------------------------------- the build
FROM ${ELIXIR_IMAGE} AS build

# A C compiler and linker for the native library, git for two dependencies that come from
# GitHub, and certificates for the package registries.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# The Rust toolchain, as the official image holds it: 1.99.0, the version the tests ran on.
COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    MIX_ENV=prod \
    LANG=C.UTF-8

RUN mix local.hex --force && mix local.rebar --force

# The dependencies first, so that a change to the centre's own code builds none of them
# again. The binding is a dependency by path, and builds core/ into its native library.
WORKDIR /src/centre
COPY core /src/core
COPY bindings/elixir /src/bindings/elixir
COPY centre/mix.exs centre/mix.lock ./
RUN mix deps.get --only prod
COPY centre/config/config.exs centre/config/prod.exs config/
RUN mix deps.compile

# The pages' stylesheet and script. Tailwind and esbuild are fetched as binaries.
COPY centre/priv priv
COPY centre/assets assets
COPY centre/lib lib
RUN mix assets.setup && mix compile && mix assets.deploy

COPY centre/config/runtime.exs config/
COPY centre/rel rel
RUN mix release --path /release

# ---------------------------------------------------------------- what runs
FROM ${RUNTIME_IMAGE} AS runtime

# What the Erlang runtime and the native library link to, and the roots the centre checks a
# site's certificate against when it fetches the site's record. The runtime looks for libsctp
# as it starts and warns where it is not there. The centre opens no SCTP socket.
RUN apt-get update \
 && apt-get install -y --no-install-recommends libstdc++6 libncurses6 libsctp1 openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# A fixed uid and gid, with no shell and no directory it can write.
RUN groupadd --gid 10001 centre \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app --shell /usr/sbin/nologin centre

# The release belongs to root. The centre can read it and cannot change it.
COPY --from=build --chown=root:root /release /app

# - PHX_SERVER: the listeners open.
# - RELEASE_DISTRIBUTION=none: no Erlang distribution, so no port but the two listeners.
# - ERL_CRASH_DUMP_SECONDS=0: a crash writes no dump. A dump would hold the keys in memory.
ENV LANG=C.UTF-8 \
    PHX_SERVER=true \
    RELEASE_DISTRIBUTION=none \
    ERL_CRASH_DUMP_SECONDS=0

USER 10001:10001
WORKDIR /app
EXPOSE 4443

# Asks the plain listener inside the container for /health.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD ["/app/bin/health"]

# `bin/migrate` first, as a command of its own: /app/bin/migrate.
CMD ["/app/bin/centre", "start"]
