#!/usr/bin/env bash
# demo/run.sh: one run of Minicrypt, Draft 0.8, on one machine.
#
#   demo/run.sh          build what is not built, then run
#   demo/run.sh build    build only
#   demo/run.sh run      run only, with what is built
#
# Two key centres, four witnesses, one site and one device, each the compiled program of
# its directory, on the loopback address, under keys made for the run. README.md says what
# it shows and what it does not.
#
# Settings, all optional:
#   PGHOST PGPORT PGUSER PGPASSWORD   a PostgreSQL to use. Without PGHOST the script starts
#                                     a cluster of its own in the run directory.
#   DEMO_PORT        the first of 40 ports on 127.0.0.1 (default 47100)
#   DEMO_BUILD_DIR   where the build goes (default demo/.build)
#   DEMO_RUN_DIR     where the run's keys, states and logs go (default: a new directory
#                    under /tmp). It is removed at the end.
#   DEMO_KEEP=1      keep the run directory. It holds every key of the run.
#   DEMO_BENCH_RUNS  signatures timed for each parameter set (default 21)
#   DEMO_KEX_TRUSTED the key exchanges the policy table trusts (default 2, the draft's)
#   DEMO_SOURCE      at a build outside a git repository: what the sources are, for the line
#                    "built from" (demo/container.sh sets it)

set -euo pipefail
export LC_ALL=C
umask 077

HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/.." && pwd -P)
BUILD=${DEMO_BUILD_DIR:-$HERE/.build}
BIN=$BUILD/target/release
REL=$BUILD/centre/rel
PORT0=${DEMO_PORT:-47100}
MODE=${1:-all}
MEDIA=application/vnd.minicrypt
WELL=/.well-known/minicrypt

say() { printf '%s\n' "$*"; }
fail() { printf 'demo: %s\n' "$*" >&2; exit 1; }
seconds() { date +%s; }

case "$MODE" in all | build | run) ;; *) fail "usage: demo/run.sh [build|run]" ;; esac

say "Minicrypt demonstration on one host: loopback only, test keys made for this run. Two centres on one machine show the protocol, not independence of operators."
say "$(date -u '+%Y-%m-%d %H:%M:%S UTC'), $(uname -sm)"

# ---------------------------------------------------------------- prerequisites

MISSING=""
miss() { MISSING="$MISSING
  - $*"; }
have() { command -v "$1" >/dev/null 2>&1; }

# PostgreSQL's own programs are often off the PATH.
PGBIN=""
find_pgbin() {
  local d
  if have initdb && have pg_ctl; then PGBIN=$(dirname "$(command -v initdb)"); return 0; fi
  if have pg_config; then d=$(pg_config --bindir 2>/dev/null || true); [ -x "$d/initdb" ] && PGBIN=$d && return 0; fi
  for d in /usr/lib/postgresql/*/bin /opt/homebrew/opt/postgresql*/bin /usr/local/opt/postgresql*/bin /Applications/Postgres.app/Contents/Versions/latest/bin /usr/pgsql-*/bin; do
    [ -x "$d/initdb" ] && [ -x "$d/pg_ctl" ] && PGBIN=$d
  done
  [ -n "$PGBIN" ]
}

# Whether version $1 is at least $2, both as dotted numbers.
at_least() {
  local a b i x y
  IFS=. read -r -a a <<<"$1"
  IFS=. read -r -a b <<<"$2"
  for i in 0 1 2; do
    x=${a[$i]:-0} y=${b[$i]:-0}
    x=${x%%[!0-9]*} y=${y%%[!0-9]*}
    [ "${x:-0}" -gt "${y:-0}" ] && return 0
    [ "${x:-0}" -lt "${y:-0}" ] && return 1
  done
  return 0
}

OTP=""
check() {
  local v
  have curl || miss "curl"
  have openssl || miss "openssl, for the TLS certificates of the run"
  if [ "$MODE" != run ]; then
    if have cargo && have rustc; then
      v=$(rustc --version | awk '{print $2}')
      # The centre's binding asks for the newest of the crates: 1.91.
      at_least "$v" 1.91 || miss "Rust 1.91 or later (found $v)"
    else
      miss "Rust 1.91 or later, with cargo"
    fi
    have mix || miss "Elixir 1.20, with mix"
    have cc || have gcc || have clang || miss "a C compiler, for the build"
  fi
  if have erl; then
    OTP=$(erl -noshell -eval 'R = code:root_dir(), V = erlang:system_info(otp_release), case file:read_file(filename:join([R, "releases", V, "OTP_VERSION"])) of {ok, B} -> io:put_chars(string:trim(B)); _ -> io:put_chars(V) end, halt().' 2>/dev/null || true)
    # The centre reads the group of a TLS handshake from Erlang's ssl, which reports it
    # from OTP 29.1.3 on (centre/README.md, "The connection matters").
    at_least "${OTP:-0}" 29.1.3 || miss "Erlang/OTP 29.1.3 or later (found ${OTP:-none}): an earlier ssl does not report the group of a handshake, and the centre then issues no component"
  elif [ "$MODE" != run ]; then
    miss "Erlang/OTP 29.1.3 or later"
  fi
  if [ "$MODE" != build ] && [ -z "${PGHOST:-}" ]; then
    find_pgbin || miss "PostgreSQL: either PGHOST, PGPORT, PGUSER and PGPASSWORD, or initdb and pg_ctl for a cluster of the run's own"
  fi
  if [ "$MODE" = run ]; then
    for v in "$BIN/mc" "$BIN/minicrypt-site" "$BIN/minicrypt-site-key" "$BIN/minicrypt-witness" "$BIN/demo-governance" "$BIN/demo-util" "$REL/bin/centre"; do
      [ -x "$v" ] || miss "$v: not built. Run demo/run.sh build."
    done
  fi
  [ -z "$MISSING" ] || fail "missing:$MISSING"
}
check

# ---------------------------------------------------------------- build

# The commit the sources are at, and which of the directories built differ from it.
built_from() {
  local head d changed=""
  if have git && head=$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null); then
    for d in core bindings centre witness sitekit device demo; do
      [ -z "$(git -C "$ROOT" status --porcelain -- "$d" 2>/dev/null)" ] || changed="$changed $d"
    done
    if [ -n "$changed" ]; then
      echo "commit $head, with changes not committed in:$changed"
    else
      echo "commit $head"
    fi
  else
    # An export or an image holds no .git. Whoever builds there may say what the sources are.
    echo "${DEMO_SOURCE:-sources that are not in a git repository}"
  fi
}

build() {
  local t0 crate
  t0=$(seconds)
  mkdir -p "$BUILD"
  for crate in "sitekit:--features cli --bin minicrypt-site --bin minicrypt-site-key" "witness:--features server --bin minicrypt-witness" "device:--features cli --bin mc" "demo/tool:--bins"; do
    # shellcheck disable=SC2086
    cargo build --release --locked --manifest-path "$ROOT/${crate%%:*}/Cargo.toml" ${crate#*:} --target-dir "$BUILD/target" >>"$BUILD/build.log" 2>&1 || fail "the build of ${crate%%:*} failed: see $BUILD/build.log"
  done
  (
    cd "$ROOT/centre"
    export MIX_ENV=prod MIX_BUILD_PATH="$BUILD/centre/_build" MIX_DEPS_PATH="$BUILD/centre/deps"
    mix local.hex --force --if-missing && mix local.rebar --force --if-missing && mix deps.get --only prod && mix compile && mix release --path "$REL" --overwrite
  ) >>"$BUILD/build.log" 2>&1 || fail "the build of centre failed: see $BUILD/build.log"
  built_from >"$BUILD/built-from"
  say "build: $(($(seconds) - t0)) s, in $BUILD"
}

if [ "$MODE" != run ]; then
  mkdir -p "$BUILD"
  : >"$BUILD/build.log"
  build
fi
[ "$MODE" = build ] && exit 0
say "built from $(cat "$BUILD/built-from" 2>/dev/null || echo "an unrecorded commit"); Erlang/OTP $OTP"

# ---------------------------------------------------------------- the run directory, and leaving nothing behind

if [ -n "${DEMO_RUN_DIR:-}" ]; then
  RUN=$DEMO_RUN_DIR
  [ ! -e "$RUN" ] || fail "$RUN exists. The run directory is made new."
  mkdir -p "$RUN"
else
  RUN=$(mktemp -d /tmp/minicrypt-demo.XXXXXX)
fi
chmod 700 "$RUN"
RUN=$(cd "$RUN" && pwd -P)
T0=$(seconds)

PIDS=""
OWN_PG=""
DATABASES=""
started() { PIDS="$1 $PIDS"; }

cleanup() {
  local status=$? pid i
  trap - EXIT INT TERM
  if [ "$status" -ne 0 ]; then
    say "demo: failed. The last lines of each log:" >&2
    for i in "$RUN"/log/*.log; do
      [ -s "$i" ] && { say "--- $i" >&2; tail -n 8 "$i" >&2; }
    done
  fi
  # Each process the script started, by its process id, the newest first.
  for pid in $PIDS; do
    kill "$pid" 2>/dev/null || true
  done
  for pid in $PIDS; do
    for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.25
    done
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null || true
  done
  # The databases the script made, and no other. A cluster of the run's own goes whole.
  [ -z "$OWN_PG" ] || DATABASES=""
  for i in $DATABASES; do
    case "${i#*=}" in minicrypt_demo_*) DATABASE_URL=$(database_url "${i#*=}") centre_eval "${i%%=*}" 'case Centre.Repo.__adapter__().storage_down(Centre.Repo.config()) do :ok -> :ok; _ -> raise "not dropped" end' >/dev/null 2>&1 || say "demo: database ${i#*=} was not dropped" >&2 ;; esac
  done
  if [ -n "$OWN_PG" ]; then
    "$PGBIN/pg_ctl" -D "$RUN/pg" -m immediate -w stop >/dev/null 2>&1 || true
  fi
  if [ "${DEMO_KEEP:-}" = 1 ]; then
    say "kept: $RUN. It holds every key of the run."
  else
    rm -rf "$RUN"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$RUN/log" "$RUN/gov" "$RUN/tls" "$RUN/site" "$RUN/device" "$RUN/wire"

# Ports, all on 127.0.0.1.
port() { echo $((PORT0 + $1)); }
C_TLS=("" "$(port 1)" "$(port 3)")     # each centre's TLS listener
C_PLAIN=("" "$(port 2)" "$(port 4)")   # each centre's plain listener, for /health
W_PORT=("" "$(port 11)" "$(port 12)" "$(port 13)" "$(port 14)")
SITE_PLAIN=$(port 20)
SITE_TLS=$(port 21)
PG_PORT=$(port 30)
SITE_NAME=localhost:$SITE_TLS
SITE_URL=https://$SITE_NAME$WELL
CA=$RUN/tls/ca.pem

for p in "${C_TLS[1]}" "${C_PLAIN[1]}" "${C_TLS[2]}" "${C_PLAIN[2]}" "${W_PORT[@]:1}" "$SITE_PLAIN" "$SITE_TLS"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then fail "port $p on 127.0.0.1 is in use. Set DEMO_PORT."; fi
done

# One POST of the profile (section 3): the body is the message, and so is the answer.
# post URL REQUEST-FILE ANSWER-FILE [curl options]
post() {
  local url=$1 in=$2 out=$3 status
  shift 3
  status=$(curl -sS --cacert "$CA" --max-time 30 -o "$out" -w '%{http_code}' -H "Content-Type: $MEDIA" --data-binary "@$in" "$@" "$url") || fail "no answer from $url"
  [ "$status" = 200 ] || fail "$url answered status $status"
}
# fetch URL ANSWER-FILE: a GET of what layer 5 publishes (the profile, 7.1). False on 404.
fetch() {
  local status
  status=$(curl -sS --cacert "$CA" --max-time 30 -o "$2" -w '%{http_code}' -H "Accept: $MEDIA" "$1") || return 1
  [ "$status" = 200 ]
}
size() { wc -c <"$1" | tr -d ' '; }
refused() { [ "$(size "$1")" = 6 ] && [ "$(od -An -tx1 -j5 -N1 "$1" | tr -d ' ')" = 0f ]; }
wait_for() { # wait_for SECONDS WHAT COMMAND...
  local n=$(($1 * 4)) what=$2
  shift 2
  while ! "$@" >/dev/null 2>&1; do
    n=$((n - 1))
    [ "$n" -gt 0 ] || fail "$what did not come"
    sleep 0.25
  done
}
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
# One row of the table of sizes: wire STEP BETWEEN REQUEST BYTES REPLY BYTES
wire() { printf '%s|%s|%s|%s|%s|%s\n' "$@" >>"$RUN/wire/table"; }
# The exchanges `mc --verbose` logged in file $2, as rows of step $1.
mcwire() {
  local host req sent rep got who
  "$BIN/demo-util" sizes <"$2" | while IFS='|' read -r host req sent rep got; do
    case "$host" in
      "localhost:${C_TLS[1]}") who="device, centre 1" ;;
      "localhost:${C_TLS[2]}") who="device, centre 2" ;;
      "$SITE_NAME") who="device, site" ;;
      *) who="device, $host" ;;
    esac
    wire "$1" "$who" "$req" "$sent" "$rep" "$got"
  done
}

# ---------------------------------------------------------------- PostgreSQL

urlenc() {
  local s=$1 out="" c i
  for ((i = 0; i < ${#s}; i++)); do
    c=${s:i:1}
    case "$c" in [a-zA-Z0-9._~-]) out="$out$c" ;; *) out="$out$(printf '%%%02X' "'$c")" ;; esac
  done
  printf '%s' "$out"
}

if [ -n "${PGHOST:-}" ]; then
  PG_SAID="the PostgreSQL the environment names"
else
  OWN_PG=1
  PGHOST=127.0.0.1 PGPORT=$PG_PORT PGUSER=minicrypt PGPASSWORD=$(openssl rand -hex 24)
  printf '%s\n' "$PGPASSWORD" >"$RUN/pg.pw"
  "$PGBIN/initdb" -D "$RUN/pg" -U "$PGUSER" --auth=scram-sha-256 --pwfile="$RUN/pg.pw" -E UTF8 --locale=C --no-sync >"$RUN/log/postgres-init.log" 2>&1 || fail "initdb failed"
  "$PGBIN/pg_ctl" -D "$RUN/pg" -l "$RUN/log/postgres.log" -w -o "-c listen_addresses=127.0.0.1 -c port=$PG_PORT -c unix_socket_directories=''" start >>"$RUN/log/postgres-init.log" 2>&1 || fail "the PostgreSQL cluster of the run did not start"
  PG_SAID="a PostgreSQL cluster of the run's own ($("$PGBIN/postgres" --version | awk '{print $3}'))"
fi
database_url() { printf 'ecto://%s:%s@%s:%s/%s' "$(urlenc "$PGUSER")" "$(urlenc "${PGPASSWORD:-}")" "$PGHOST" "${PGPORT:-5432}" "$1"; }
DB_TAG=minicrypt_demo_$(seconds)_$$

# ---------------------------------------------------------------- the centres

# The settings of centre $1 (centre/README.md, "Every setting"), then a command of its release.
centre_env() {
  local i=$1
  shift
  env PHX_HOST=localhost CENTRE_ORIGIN_PORT="${C_TLS[$i]}" CENTRE_ID="$i" \
    CENTRE_TLS_CERT="$RUN/tls/centre$i.pem" CENTRE_TLS_KEY="$RUN/tls/centre$i.key" CENTRE_TLS_PORT="${C_TLS[$i]}" CENTRE_TLS_IP=127.0.0.1 \
    PORT="${C_PLAIN[$i]}" CENTRE_HTTP_IP=127.0.0.1 \
    CENTRE_SNAPSHOT_KEY_FILE="$RUN/centre$i/snapshot.seed" CENTRE_MANIFEST_FILE="$RUN/gov/manifest.msg" \
    CENTRE_WITNESSES="1=http://127.0.0.1:${W_PORT[1]}$WELL,2=http://127.0.0.1:${W_PORT[2]}$WELL,3=http://127.0.0.1:${W_PORT[3]}$WELL,4=http://127.0.0.1:${W_PORT[4]}$WELL" \
    SECRET_KEY_BASE="$(cat "$RUN/centre$i/secret_key_base")" \
    RELEASE_DISTRIBUTION=none ERL_CRASH_DUMP_SECONDS=0 ELIXIR_ERL_OPTIONS=+fnu RELEASE_TMP="$RUN/centre$i/tmp" RELEASE_VM_ARGS="$RUN/centre$i/vm.args" \
    "$@"
}
# centre_eval N EXPRESSION, with DATABASE_URL in the environment.
centre_eval() { centre_env "$1" "$REL/bin/centre" eval "$2"; }

# ---------------------------------------------------------------- WireGuard

# One sentence, for step 7. In a network namespace of the script's own, with no root and no
# change to the host's network: a WireGuard interface for each end, the device's key file as
# the pre-shared key of one and the site's of the other, a handshake, and one ping across.
# A second pair has the device's key at one end and another key at the other: it must
# complete no handshake, or the first would show nothing.
wireguard() {
  local ns out tool
  have wg || { echo "wg is not installed: no WireGuard handshake was tried."; return 0; }
  for tool in ip unshare nsenter ping; do
    have "$tool" || { echo "wg is installed, but $tool is not (the step needs Linux's network namespaces): no WireGuard handshake was tried."; return 0; }
  done
  # A namespace this user may make: as root, as itself, or the one rootless podman keeps.
  if [ "$(id -u)" = 0 ]; then
    ns="unshare -n"
  elif unshare -Urn true 2>/dev/null; then
    ns="unshare -Urn"
  elif have podman && podman unshare unshare -n true 2>/dev/null; then
    ns="podman unshare unshare -n"
  else
    echo "wg is installed, but this user may make no network namespace: no WireGuard handshake was tried."
    return 0
  fi
  $ns sh -c 'ip link add mcdemo0 type wireguard' 2>/dev/null || { echo "wg is installed, but this user may make no WireGuard interface in a namespace of its own: no WireGuard handshake was tried."; return 0; }
  mkdir -p "$RUN/wg"
  cp "$RUN/site/wg.psk" "$RUN/wg/site.psk"
  cp "$RUN/device/wg.psk" "$RUN/wg/device.psk"
  cat >"$RUN/wg/inner.sh" <<'INNER'
set -e
umask 077
cd "$1"
ip link set lo up
# wg is given every key through a pipe: where a system confines it to /etc/wireguard it
# can open no file of the run.
wg genkey | cat >a.key
wg genkey | cat >b.key
wg genpsk | cat >other.psk
apub=$(cat a.key | wg pubkey)
bpub=$(cat b.key | wg pubkey)
# Each end is a network namespace of its own, so that a ping has to cross the tunnel.
unshare -n sleep 120 &
A=$!
unshare -n sleep 120 &
B=$!
trap 'kill $A $B 2>/dev/null' EXIT
own=$(readlink /proc/self/ns/net)
n=0
until [ "$(readlink /proc/$A/ns/net)" != "$own" ] && [ "$(readlink /proc/$B/ns/net)" != "$own" ]; do
  n=$((n + 1))
  if [ "$n" -gt 100 ]; then echo "no network namespace was made"; exit 0; fi
  sleep 0.05
done
# link NAME PORT KEY PEER PEER-PORT PRE-SHARED-KEY ALLOWED
link() {
  ip link add "$1" type wireguard
  cat "$3" | wg set "$1" listen-port "$2" private-key /dev/stdin
  cat "$6" | wg set "$1" peer "$4" preshared-key /dev/stdin endpoint "127.0.0.1:$5" allowed-ips "$7"
}
link mcdemo0 51820 a.key "$bpub" 51821 device.psk 10.255.0.2/32
link mcdemo1 51821 b.key "$apub" 51820 site.psk 10.255.0.1/32
link mcdemo2 51822 a.key "$bpub" 51823 device.psk 10.255.1.2/32
link mcdemo3 51823 b.key "$apub" 51822 other.psk 10.255.1.1/32
# The UDP sockets stay on this namespace's loopback address. The tunnels move to the ends.
ip link set mcdemo0 netns $A
ip link set mcdemo2 netns $A
ip link set mcdemo1 netns $B
ip link set mcdemo3 netns $B
a() { nsenter -t $A -n "$@"; }
b() { nsenter -t $B -n "$@"; }
a ip addr add 10.255.0.1/24 dev mcdemo0
a ip addr add 10.255.1.1/24 dev mcdemo2
b ip addr add 10.255.0.2/24 dev mcdemo1
b ip addr add 10.255.1.2/24 dev mcdemo3
a ip link set mcdemo0 up
a ip link set mcdemo2 up
b ip link set mcdemo1 up
b ip link set mcdemo3 up
a ping -q -c 1 -W 3 10.255.1.2 >control.out 2>&1 &
C=$!
if a ping -q -c 1 -W 3 10.255.0.2 >ping.out 2>&1; then good=yes; else good=no; fi
if wait $C; then control=answered; else control=silent; fi
shake=$(a wg show mcdemo0 latest-handshakes | cut -f2)
noshake=$(a wg show mcdemo2 latest-handshakes | cut -f2)
echo "ping $good handshake $shake control $control control-handshake $noshake"
INNER
  out=$($ns sh "$RUN/wg/inner.sh" "$RUN/wg" 2>"$RUN/log/wireguard.log") || out="wg failed: $(tail -n 1 "$RUN/log/wireguard.log")"
  case "$out" in
    "ping yes handshake 0 "*) fail "WireGuard: $out" ;;
    "ping yes handshake "*" control silent control-handshake 0")
      echo "WireGuard, in a network namespace of the script's own: two interfaces, the device's file as the pre-shared key of one and the site's of the other, completed a handshake and carried one ping. A second pair, with another key at one end, completed none in 3 s."
      ;;
    *) fail "WireGuard: $out" ;;
  esac
}

# ================================================================ 1. governance

# TLS for the loopback address: one authority for the run, and a certificate for each server.
# It stands in for the web's certificate authorities. No Minicrypt key is made here.
cat >"$RUN/tls/openssl.cnf" <<EOF
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
[server]
basicConstraints = CA:FALSE
subjectAltName = DNS:localhost, IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF
(
  cd "$RUN/tls"
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -new -x509 -key ca.key -out ca.pem -days 2 -config openssl.cnf -extensions ca -subj "/CN=Minicrypt demonstration, one run"
  for s in centre1 centre2 site; do
    openssl ecparam -name prime256v1 -genkey -noout -out $s.key
    openssl req -new -key $s.key -out $s.csr -config openssl.cnf
    openssl x509 -req -in $s.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out $s.pem -days 2 -extfile openssl.cnf -extensions server
  done
) >"$RUN/log/openssl.log" 2>&1 || fail "openssl made no certificates: see $RUN/log/openssl.log"

# Each party makes its own key. Governance is told the public halves.
CENTRES=""
for i in 1 2; do
  mkdir -p "$RUN/centre$i/tmp"
  openssl rand -hex 48 >"$RUN/centre$i/secret_key_base"
  # The centre has no command that makes its snapshot key: the stand-in makes the seed.
  CENTRES="$CENTRES --centre $i:$i:$("$BIN/demo-governance" snapshot-key --seed-out "$RUN/centre$i/snapshot.seed")"
  # The registry's fetch of a site's URL (10.7) refuses a private address and trusts the
  # system's roots. A release has no setting for either: these two are given to the VM.
  {
    cat "$REL/releases/"*/vm.args
    # The path goes as a list of its bytes: a quoted string does not survive the file.
    printf -- "-centre \"'Elixir.Centre.Registry.Fetch'\" [{allow_private,true},{cacertfile,[%s]}]\n" "$(printf '%s' "$CA" | od -An -v -tu1 | tr -s ' \n' ',' | sed 's/^,//; s/,$//')"
  } >"$RUN/centre$i/vm.args"
done
WITNESSES=""
for w in 1 2 3 4; do
  mkdir -p "$RUN/witness$w"
  WITNESSES="$WITNESSES --witness $w:$((100 + w)):$("$BIN/minicrypt-witness" keygen --key "$RUN/witness$w/key")"
done
"$BIN/demo-governance" keys --dir "$RUN/gov" --count 3 >/dev/null
# shellcheck disable=SC2086
"$BIN/demo-governance" manifest --dir "$RUN/gov" --threshold 2 --quorum 3 $CENTRES $WITNESSES --out "$RUN/gov/manifest.msg" --bare-out "$RUN/gov/manifest" >/dev/null
# 5.9 and 10.3: the key exchanges the table trusts, as a number. 2 is the draft's default:
# the hybrid exchange, identifier 1, and no other.
KEX_TRUSTED=${DEMO_KEX_TRUSTED:-2}
"$BIN/demo-governance" policy --dir "$RUN/gov" --manifest "$RUN/gov/manifest.msg" --kex-trusted "$KEX_TRUSTED" --out "$RUN/gov/policy.msg" >/dev/null

# The witnesses start from the manifest. A witness holds no policy table and is sent none
# (10.3, and 7.2 of the profile).
for w in 1 2 3 4; do
  "$BIN/minicrypt-witness" init --state "$RUN/witness$w/state" --key "$RUN/witness$w/key" --manifest "$RUN/gov/manifest.msg" >"$RUN/log/witness$w.log" 2>&1 || fail "witness $w did not take the manifest"
  "$BIN/minicrypt-witness" serve --state "$RUN/witness$w/state" --key "$RUN/witness$w/key" --listen "127.0.0.1:${W_PORT[$w]}" >>"$RUN/log/witness$w.log" 2>&1 &
  started $!
done
for w in 1 2 3 4; do
  wait_for 20 "witness $w" listening "${W_PORT[$w]}"
done

# The centres: a database each, the schema, the manifest as configuration, then the table.
for i in 1 2; do
  DATABASES="$DATABASES $i=${DB_TAG}_c$i"
  (
    export DATABASE_URL
    DATABASE_URL=$(database_url "${DB_TAG}_c$i")
    centre_eval "$i" 'case Centre.Repo.__adapter__().storage_up(Centre.Repo.config()) do :ok -> :ok; other -> raise inspect(other) end' &&
      centre_env "$i" "$REL/bin/migrate"
  ) >"$RUN/log/centre$i-setup.log" 2>&1 &
  eval "SETUP$i=$!"
done
wait "$SETUP1" || fail "centre 1 has no database"
wait "$SETUP2" || fail "centre 2 has no database"
for i in 1 2; do
  DATABASE_URL=$(database_url "${DB_TAG}_c$i") PHX_SERVER=true centre_env "$i" "$REL/bin/centre" start >"$RUN/log/centre$i.log" 2>&1 &
  started $!
done
for i in 1 2; do
  wait_for 40 "centre $i" fetch "https://localhost:${C_TLS[$i]}/health" /dev/null
  wait_for 40 "the manifest at centre $i" fetch "https://localhost:${C_TLS[$i]}$WELL/manifest/1" "$RUN/centre$i/manifest.served"
  cmp -s "$RUN/centre$i/manifest.served" "$RUN/gov/manifest.msg" || fail "centre $i serves another manifest than it was given"
  (DATABASE_URL=$(database_url "${DB_TAG}_c$i") centre_eval "$i" "Centre.Release.learn_policy(\"$RUN/gov/policy.msg\")") >"$RUN/log/centre$i-policy.log" 2>&1 &
  eval "SETUP$i=$!"
done
wait "$SETUP1" && wait "$SETUP2" || fail "a centre did not take the policy table"
for i in 1 2; do
  fetch "https://localhost:${C_TLS[$i]}$WELL/policy" "$RUN/centre$i/policy.served" && cmp -s "$RUN/centre$i/policy.served" "$RUN/gov/policy.msg" || fail "centre $i does not serve the policy table"
done
STOPGAP=""
[ "$KEX_TRUSTED" = 2 ] || STOPGAP=" STOP-GAP, set by DEMO_KEX_TRUSTED=$KEX_TRUSTED: this table is not the draft's default, which trusts key exchange 1 alone."
say "1. Governance, by the demonstration's stand-in: 3 keys of which 2 sign. $("$BIN/demo-util" show "$RUN/gov/manifest.msg" | sed 's/^[^:]*: //'). $("$BIN/demo-util" show "$RUN/gov/policy.msg" | sed 's/^[^:]*: //'). Both centres ($PG_SAID, a database each) hold both, and the four witnesses the manifest.$STOPGAP"

# ================================================================ 2. the site

K=$BIN/minicrypt-site-key
S="$BIN/minicrypt-site"
ST=$RUN/site/state
"$K" generate --alg 1 --out "$RUN/site/identity.key"
"$K" public --key "$RUN/site/identity.key" --out "$RUN/site/identity.pub"
"$K" generate --alg 3 --out "$RUN/site/online.key"
"$K" public --key "$RUN/site/online.key" --out "$RUN/site/online.pub"
"$K" certificate --identity "$RUN/site/identity.key" --name "$SITE_NAME" --online "$RUN/site/online.pub" --days 30 --out "$RUN/site/online.cert" >/dev/null
# The site's policy (7.1): two centres under profile F, and level 1 or better.
"$K" record --identity "$RUN/site/identity.key" --name "$SITE_NAME" --version 1 --cert "$RUN/site/online.cert" --min-centres 2 --min-assurance 1 --out "$RUN/site/record"
"$S" init "$ST" --name "$SITE_NAME" --identity "$RUN/site/identity.pub"
"$S" record "$ST" --in "$RUN/site/record" >/dev/null
"$S" online-key "$ST" --cert "$RUN/site/online.cert" --key "$RUN/site/online.key" >/dev/null
"$S" pin-manifest "$ST" --in "$RUN/gov/manifest"
"$S" policy "$ST" --in "$RUN/gov/policy.msg" >/dev/null
SITE_ID=$("$S" status "$ST" | awk '$1 == "site_id" {print $2}')
"$S" serve "$ST" --listen "127.0.0.1:$SITE_PLAIN" --echo >"$RUN/log/site.log" 2>&1 &
started $!
"$BIN/demo-util" tls-front --listen "127.0.0.1:$SITE_TLS" --to "127.0.0.1:$SITE_PLAIN" --cert "$RUN/tls/site.pem" --key "$RUN/tls/site.key" >"$RUN/log/site-tls.log" 2>&1 &
started $!
wait_for 20 "the site" fetch "$SITE_URL" "$RUN/site/record.served"
cmp -s "$RUN/site/record.served" "$RUN/site/record" || fail "the site does not serve its record"

# The group of the TLS connection a component crosses, as curl is told to make it, so that
# the site states the key exchange the connection had (6.10, and 4.1 of the profile).
if curl -sS --cacert "$CA" --tlsv1.3 --curves X25519MLKEM768 -o /dev/null "https://localhost:${C_TLS[1]}/health" 2>/dev/null; then
  CURVE=X25519MLKEM768 KEX=1
else
  CURVE=X25519 KEX=0
fi
# 9.5: a leg counts only where the table trusts its key exchange, and a refresh has no
# exchange of its own. With the site's components at key exchange 0 under a table that does
# not trust it, step 6 would end at the refresh. The script says so here instead.
if [ "$KEX" = 0 ] && [ $((KEX_TRUSTED & 1)) = 0 ]; then
  fail "this curl has no X25519MLKEM768, so the site's component would cross a classical key exchange, which the policy table does not trust: the refresh of step 6 would be refused. Use a curl built on OpenSSL 3.5 or later, or set DEMO_KEX_TRUSTED=3 for a table that also trusts key exchange 0."
fi

"$S" registration "$ST" --out "$RUN/site/registration"
GEN=""
for i in 1 2; do
  C=https://localhost:${C_TLS[$i]}$WELL
  post "$C" "$RUN/site/registration" "$RUN/site/registration.answer$i"
  [ "$(size "$RUN/site/registration.answer$i")" = 0 ] || fail "centre $i did not take the registration"
  "$S" component-request "$ST" --centre "$i" --out "$RUN/site/component.request$i"
  post "$C" "$RUN/site/component.request$i" "$RUN/site/component.reply$i" --tlsv1.3 --curves "$CURVE"
  refused "$RUN/site/component.reply$i" && fail "centre $i refused the site's request for a component"
  "$S" component-reply "$ST" --centre "$i" --request "$RUN/site/component.request$i" --kex "$KEX" --in "$RUN/site/component.reply$i" >/dev/null
  "$S" activate-begin "$ST" --centre "$i" --out "$RUN/site/activate.request$i"
  post "$C" "$RUN/site/activate.request$i" "$RUN/site/activate.response$i"
  refused "$RUN/site/activate.response$i" && fail "centre $i refused the site's activation"
  GEN="$GEN centre $i: $("$S" activate-finish "$ST" --centre "$i" --in "$RUN/site/activate.response$i" | tr -d '\n')."
  wire 2 "site, centre $i" SiteRegistration "$(size "$RUN/site/registration")" "(empty body)" 0
  wire 2 "centre $i, site" "GET of the site's URL" - SignedRecord "$(size "$RUN/site/record")"
  wire 2 "site, centre $i" SiteComponentRequest "$(size "$RUN/site/component.request$i")" SiteComponentReply "$(size "$RUN/site/component.reply$i")"
  wire 2 "site, centre $i" SiteActivateRequest "$(size "$RUN/site/activate.request$i")" SiteActivateResponse "$(size "$RUN/site/activate.response$i")"
done
say "2. The site $SITE_NAME sent its record to both centres, each of which fetched it again from the site over HTTPS. It took a component from each over TLS 1.3 with $CURVE (key exchange $KEX) and activated.$GEN"

# ================================================================ 3. snapshots, and the witnesses

# The centres publish at their minute's tick. SLH-DSA is timed while the script waits.
BENCH_RUNS=${DEMO_BENCH_RUNS:-21}
"$BIN/demo-util" bench --runs "$BENCH_RUNS" >"$RUN/bench.out" 2>"$RUN/log/bench.log" &
BENCH_PID=$!
started "$BENCH_PID"

# A centre publishes at its minute's tick, and asks the witnesses in the same tick. The
# site is the reader here: it takes each snapshot by the six rules of 10.3, and its own
# entry by its proof (10.7).
WITNESSED=""
SIGNERS=("" "" "")
for i in 1 2; do
  C=https://localhost:${C_TLS[$i]}$WELL
  n=150
  while :; do
    if fetch "$C/snapshot" "$RUN/site/snapshot$i" && "$S" snapshot "$ST" --in "$RUN/site/snapshot$i" >/dev/null 2>&1 && fetch "$C/site/$SITE_ID" "$RUN/site/answer$i"; then
      VIEW=$("$S" answer "$ST" --centre "$i" --in "$RUN/site/answer$i" 2>/dev/null || true)
      case "$VIEW" in *"witnessed: true"*"entry: Some"*) break ;; esac
    fi
    n=$((n - 1))
    [ "$n" -gt 0 ] || fail "centre $i published no witnessed snapshot that holds the site"
    sleep 1
  done
  # Three signatures are the quorum. The centre asks the witnesses one after another, so the
  # fourth may come a moment later: the sizes below are of the snapshot with all it gets.
  n=20
  until "$BIN/demo-util" show "$RUN/site/snapshot$i" | grep -q 'from \[1,2,3,4\]' || [ "$n" = 0 ]; do
    sleep 0.5
    n=$((n - 1))
    fetch "$C/snapshot" "$RUN/site/snapshot$i.next" && "$S" snapshot "$ST" --in "$RUN/site/snapshot$i.next" >/dev/null 2>&1 && mv "$RUN/site/snapshot$i.next" "$RUN/site/snapshot$i"
  done
  SHOWN=$("$BIN/demo-util" show "$RUN/site/snapshot$i" | sed 's/^[^:]*: //')
  WITNESSED="$WITNESSED $SHOWN."
  SIGNERS[$i]=${SHOWN##*from }
  wire 3 "site, centre $i" "GET /snapshot" - SnapshotMessage "$(size "$RUN/site/snapshot$i")"
  wire 3 "site, centre $i" "GET /site/<site_id>" - SiteAnswer "$(size "$RUN/site/answer$i")"
done
# 10.7: the owner reads its entry at each witness, under that witness's own signature. A
# witness serves a centre's registry once it has signed for it under the manifest it holds,
# and answers 404 before (10.5), so this comes after the witnessed snapshot.
for i in 1 2; do
  SAME=yes
  for w in 1 2 3 4; do
    W="http://127.0.0.1:${W_PORT[$w]}$WELL/witness/$i"
    wait_for 15 "centre $i's snapshot at witness $w" fetch "$W/snapshot" "$RUN/site/witness$w.snapshot$i"
    fetch "$W/site/$SITE_ID" "$RUN/site/witness$w.answer$i" || fail "witness $w serves no entry for the site at centre $i"
    "$S" witness "$ST" --witness "$w" --centre "$i" --in "$RUN/site/witness$w.snapshot$i" --answer "$RUN/site/witness$w.answer$i" >"$RUN/site/witness$w.read$i" 2>&1 || { cat "$RUN/site/witness$w.read$i" >&2; fail "the site did not accept its entry at centre $i as witness $w serves it"; }
    [ "$(size "$RUN/site/witness$w.snapshot$i") $(size "$RUN/site/witness$w.answer$i")" = "$(size "$RUN/site/witness1.snapshot$i") $(size "$RUN/site/witness1.answer$i")" ] || SAME=no
  done
  if [ "$SAME" = yes ]; then
    wire 3 "site, witnesses 1 to 4" "GET /witness/$i/snapshot" - SnapshotMessage "$(size "$RUN/site/witness1.snapshot$i")"
    wire 3 "site, witnesses 1 to 4" "GET /witness/$i/site/<site_id>" - SiteAnswer "$(size "$RUN/site/witness1.answer$i")"
  else
    for w in 1 2 3 4; do
      wire 3 "site, witness $w" "GET /witness/$i/snapshot" - SnapshotMessage "$(size "$RUN/site/witness$w.snapshot$i")"
      wire 3 "site, witness $w" "GET /witness/$i/site/<site_id>" - SiteAnswer "$(size "$RUN/site/witness$w.answer$i")"
    done
  fi
done
say "3. Each centre published a snapshot that holds the site, and the witnesses signed it. The site accepted both and proved its entry under each. It then read the same entry at each of the four witnesses, under that witness's own signature (10.7).$WITNESSED"

# ================================================================ 4. the device enrols

MC() { "$BIN/mc" --state "$RUN/device/mc.state" --ca "$CA" --verbose "$@"; }
# The GETs that `mc --sizes` printed in file $2, as rows of step $1.
fetchwire() {
  local bytes url who what
  awk '$1 == "fetched" && $3 == "bytes" {print $2, $4}' "$2" | while read -r bytes url; do
    case "$url" in
      "https://localhost:${C_TLS[1]}"/*) who="device, centre 1" ;;
      "https://localhost:${C_TLS[2]}"/*) who="device, centre 2" ;;
      *) who="device, site" ;;
    esac
    case "$url" in
      */manifest/*) what="GET /manifest/${url##*/}|ManifestMessage" ;;
      */policy) what="GET /policy|PolicyMessage" ;;
      */snapshot) what="GET /snapshot|SnapshotMessage" ;;
      */site/*) what="GET /site/<site_id>|SiteAnswer" ;;
      */cert/*) what="GET /cert/<cert_id>|OnlineKeyCert" ;;
      *) what="GET of the site's URL|SignedRecord" ;;
    esac
    wire "$1" "$who" "${what%|*}" - "${what#*|}" "$bytes"
  done
}
# A reader begins from a manifest it was given out of band (10.3): here, the file.
MC sync --manifest-file "$RUN/gov/manifest" --from "https://localhost:${C_TLS[1]}$WELL" --from "https://localhost:${C_TLS[2]}$WELL" --sizes >"$RUN/device/sync.out" 2>"$RUN/log/mc-sync.log" || fail "mc did not read layer 5"
fetchwire 4 "$RUN/device/sync.out"
ENROLLED=""
for i in 1 2; do
  LINK="minicrypt:centre?v=1&u=https%3A%2F%2Flocalhost%3A${C_TLS[$i]}&c=$i"
  # The account and its revocation secret are printed once, to this file. The script shows
  # the line that says the enrolment was made, and no secret.
  echo y | MC enrol "$LINK" >"$RUN/device/enrol$i.out" 2>"$RUN/log/mc-enrol$i.log" || fail "mc did not enrol at centre $i"
  mcwire 4 "$RUN/log/mc-enrol$i.log"
  ENROLLED="$ENROLLED $(grep '^enrolled' "$RUN/device/enrol$i.out")."
done
say "4. The device began from manifest 1, given to it as a file, and read the policy table and both snapshots from the centres, checking every signature. It opened a link to each centre, fetched a network component over its own TLS connection and activated; kex is the key exchange that connection had (5.9):$ENROLLED"

# ================================================================ 5. the pin

MC pin "$SITE_URL" --profile f --centres 1,2 --sizes >"$RUN/device/pin.out" 2>"$RUN/log/mc-pin.log" || fail "mc did not pin the site"
fetchwire 5 "$RUN/device/pin.out"
grep -q '^pinned .* profile F centres 2 .* witnessed true ' "$RUN/device/pin.out" || fail "the pin is not one under profile F from two witnessed snapshots"
say "5. The device pinned the site from the answers of both centres, each proved under a witnessed snapshot, and from the site itself (10.8): $(grep '^pinned' "$RUN/device/pin.out")."

# ================================================================ 6. first contact, a session, an advance, a refresh

MC pair "$SITE_URL" --profile f --centres 1,2 >"$RUN/device/pair.out" 2>"$RUN/log/mc-pair.log" || fail "mc did not pair"
mcwire "6 pair" "$RUN/log/mc-pair.log"
PAIRING=$(awk '$1 == "paired" {print $5}' "$RUN/device/pair.out")
# The site echoes what a session carries, and what it has waiting goes out with its next
# answer (the HTTP profile, 6.1). So the first echo comes back with the answer to the second
# record, and the second with the state record that answers the advance.
MC sign-in "$SITE_NAME" --send "hello from the device" --send "and again" --advance >"$RUN/device/sign-in.out" 2>"$RUN/log/mc-sign-in.log" || fail "mc did not sign in"
mcwire "6 sign-in" "$RUN/log/mc-sign-in.log"
grep -q '^received hello from the device$' "$RUN/device/sign-in.out" && grep -q '^received and again$' "$RUN/device/sign-in.out" || fail "the device did not get its data back from the site"
grep -q "^data .* 21 bytes$" "$RUN/log/site.log" && grep -q "^data .* 9 bytes$" "$RUN/log/site.log" || fail "the site did not get the device's data"
MC refresh "$SITE_NAME" >"$RUN/device/refresh.out" 2>"$RUN/log/mc-refresh.log" || fail "mc did not refresh the pairing"
mcwire "6 refresh" "$RUN/log/mc-refresh.log"
grep -q '^refreshed' "$RUN/log/site.log" || fail "the site did not commit the refresh"
say "6. First contact under profile F with a ticket from each centre: $(grep '^paired' "$RUN/device/pair.out"). In a sealed session the device sent 21 bytes and then 9, the site received both and sent both back, and the device read both, the second beside the state record of its advance. $(grep '^advanced' "$RUN/device/sign-in.out" | sed 's/^advanced/The device advanced to/'); the site: $(grep '^advanced' "$RUN/log/site.log" | tail -n 1 | sed 's/^advanced [0-9a-f]* to //'). A refresh with a new ticket from each centre: $(grep '^refreshed' "$RUN/device/refresh.out"); the site: $(grep '^refreshed' "$RUN/log/site.log" | sed 's/^refreshed [0-9a-f]* to //')."

# ================================================================ 7. the WireGuard pre-shared key

sha() { openssl dgst -sha256 -r <"$1" | cut -c1-64; }
"$S" pairings "$ST" >"$RUN/site/pairings"
grep -q "^$PAIRING generation .* active " "$RUN/site/pairings" || fail "the site does not hold the pairing as active"
# Derive(PK_i, "MC1 wg psk", 32) at each end (8.6), each to a file of its own: one line of
# base64, which is how wg reads a key. Neither is printed. The files are compared byte for
# byte, and the script shows SHA-256 of each.
"$S" wg-psk "$ST" --pairing "$PAIRING" --out "$RUN/site/wg.psk"
MC wg-psk "$SITE_NAME" --out "$RUN/device/wg.psk" >"$RUN/device/wg-psk.out" 2>>"$RUN/log/mc.log" || fail "mc exported no WireGuard key"
[ "$(size "$RUN/site/wg.psk")" = 45 ] && [ "$(size "$RUN/device/wg.psk")" = 45 ] || fail "a WireGuard key is not 32 bytes in base64"
cmp -s "$RUN/device/wg.psk" "$RUN/site/wg.psk" || fail "the two ends derive different WireGuard keys: SHA-256 $(sha "$RUN/device/wg.psk") at the device, $(sha "$RUN/site/wg.psk") at the site"
WIREGUARD=$(wireguard)
say "7. Both ends exported Derive(PK_i, \"MC1 wg psk\", 32), the device at generation $(awk '{print $5}' "$RUN/device/wg-psk.out") and the site at generation $(awk '{print $3}' "$RUN/site/pairings"). The two files are equal byte for byte. SHA-256 of the device's: $(sha "$RUN/device/wg.psk"). Of the site's: $(sha "$RUN/site/wg.psk"). $WIREGUARD"

# ================================================================ 8. what was measured

say "8. Measured in this run."
say ""
say "   Each exchange, in bytes of HTTP body. A GET has no body."
awk -F'|' '
  BEGIN { f = "   %-10s %-23s %-30s %7s  %-21s %7s\n"; printf f, "step", "between", "request", "bytes", "response", "bytes" }
  { printf f, $1, $2, $3, $4, $5, $6 }' "$RUN/wire/table"
say ""
say "   What a device fetches from one centre before it pins a site (10.8, 12.11), as mc fetched it at steps 4 and 5:"
for i in 1 2; do
  SNAP=$(awk -v c="https://localhost:${C_TLS[$i]}$WELL/snapshot" '$1 == "fetched" && $4 == c {print $2}' "$RUN/device/sync.out" "$RUN/device/pin.out" | tail -n 1)
  ANSWER=$(awk -v c="https://localhost:${C_TLS[$i]}$WELL/site/$SITE_ID" '$1 == "fetched" && $4 == c {print $2}' "$RUN/device/pin.out" | tail -n 1)
  WITH="with the signatures of witnesses ${SIGNERS[$i]}"
  [ "$SNAP" = "$(size "$RUN/site/snapshot$i")" ] || WITH="of another size than the site read at step 3"
  say "   centre $i: SnapshotMessage $WITH $SNAP + SiteAnswer $ANSWER = $((SNAP + ANSWER)) bytes. The draft says about 210,000."
done
say "   Beside it: PolicyMessage $(size "$RUN/gov/policy.msg") bytes, and ManifestMessage $(size "$RUN/gov/manifest.msg") bytes, which this device was given as a file ($(size "$RUN/gov/manifest") without governance's signatures). The site's own answer: SignedRecord $(size "$RUN/site/record") bytes."
say "   All that mc fetched: $(grep '^fetched total' "$RUN/device/sync.out" | sed 's/^fetched total //') at step 4, $(grep '^fetched total' "$RUN/device/pin.out" | sed 's/^fetched total //') at step 5."
say "   Roster of the manifest: 4 witnesses, quorum 3. The site's record lists 1 certificate, and each tree has 3 leaves."
say ""
CPU=$( (sed -n 's/^model name[^:]*: *//p' /proc/cpuinfo 2>/dev/null || true) | head -n 1)
[ -n "$CPU" ] || CPU=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || uname -m)
say "   SLH-DSA through minicrypt-core on one thread of $CPU, median of $BENCH_RUNS. Signing is hedged and verifies before it returns (5.5)."
wait "$BENCH_PID" || fail "the timing of SLH-DSA failed"
PIDS=" $PIDS "
PIDS=${PIDS/ $BENCH_PID / }
sed 's/^/   /' "$RUN/bench.out"
say ""
say "run: $(($(seconds) - T0)) s of wall time, from the first key to this line"
