#!/usr/bin/env bash
# demo/container.sh: the demonstration in a container. It needs podman or docker, and
# nothing else of what demo/run.sh needs.
#
#   demo/container.sh          build the image if there is none, then run
#   demo/container.sh build    build the image
#   demo/container.sh run      run only
#
# Settings, all optional:
#   DEMO_ENGINE   podman or docker (default: the first of the two that answers `info`)
#   DEMO_IMAGE    the image's name (default minicrypt-demo)
#   DEMO_JOBS     how many jobs cargo runs at once in the build (default: one for each core)
#   DEMO_PORT DEMO_BENCH_RUNS DEMO_KEX_TRUSTED   given to the run, as demo/run.sh takes them
#
# The run has no network but its own loopback address (--network none), and the container
# is removed when it ends. demo/README.md, "In a container".

set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/.." && pwd -P)
IMAGE=${DEMO_IMAGE:-minicrypt-demo}
MODE=${1:-all}

fail() { printf 'demo: %s\n' "$*" >&2; exit 1; }

case "$MODE" in all | build | run) ;; *) fail "usage: demo/container.sh [build|run]" ;; esac

ENGINE=${DEMO_ENGINE:-}
if [ -z "$ENGINE" ]; then
  for e in podman docker; do
    if command -v "$e" >/dev/null 2>&1 && "$e" info >/dev/null 2>&1; then ENGINE=$e; break; fi
  done
fi
[ -n "$ENGINE" ] || fail "neither podman nor docker answers. Install or start one, or set DEMO_ENGINE."

build() {
  local source=""
  # The image holds no .git: the commit goes in as a word, for the line "built from".
  if [ "$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null)" = "$ROOT" ]; then
    source="commit $(git -C "$ROOT" rev-parse --short HEAD)"
    [ -z "$(git -C "$ROOT" status --porcelain -- core bindings centre witness sitekit device demo)" ] || source="$source, with changes not committed"
  fi
  "$ENGINE" build -f "$HERE/Containerfile" -t "$IMAGE" \
    --build-arg "DEMO_JOBS=${DEMO_JOBS:-}" --build-arg "DEMO_SOURCE=$source" "$ROOT"
}

case "$MODE" in
  build) build ;;
  all) "$ENGINE" image inspect "$IMAGE" >/dev/null 2>&1 || build ;;
esac
[ "$MODE" = build ] && exit 0

exec "$ENGINE" run --rm --network none \
  -e DEMO_PORT -e DEMO_BENCH_RUNS -e DEMO_KEX_TRUSTED "$IMAGE"
