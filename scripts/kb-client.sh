#!/usr/bin/env bash
# Drive an UNMODIFIED upstream Keybase client (bin/keybase + bin/kbfsfuse,
# built from ../client) against a stack started with `make run`.
#
# Each <profile> gets its own isolated KEYBASE_HOME under ./clients/<profile>,
# so several users (alice, bob, ...) can run side by side.
#
# Usage:
#   scripts/kb-client.sh <profile> up          start the service + KBFS (no FUSE mount) in the background
#                                               (TLS=1 for a stack started with TLS=1)
#   scripts/kb-client.sh <profile> down        stop them
#   scripts/kb-client.sh <profile> <args...>   run the keybase CLI, e.g.
#       scripts/kb-client.sh alice signup
#       scripts/kb-client.sh alice chat send bob "hi"
#       scripts/kb-client.sh alice fs ls /keybase/private/alice
#
# Endpoints follow the PORT_* variables used by run-all.sh. Set
# KB_HOST=<host> to point at a stack on another machine (e.g. a remote
# deployment; its port plan is 13000/17443/17444/19911).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

profile="${1:?usage: $0 <profile> up|down|<keybase args...>}"
shift
[[ $# -ge 1 ]] || { echo "usage: $0 <profile> up|down|<keybase args...>"; exit 2; }

# 127.0.0.1, not localhost: in devel mode libkb's proxy hook (libkb/client.go)
# rewrites a localhost request URL to keybase.io:<port> in place, so new
# connections dial the real keybase.io and time out.
KB_HOST="${KB_HOST:-127.0.0.1}"
PORT_API="${PORT_API:-3000}"
PORT_KBFS_BLOCK="${PORT_KBFS_BLOCK:-7443}"
PORT_KBFS_MD="${PORT_KBFS_MD:-7444}"
PORT_GREGOR="${PORT_GREGOR:-9911}"

# The daemon must trust the key the api signs merkle roots with, or every
# root fails verification. It is read from the server's instance description
# (MERKLE_KID overrides); the fallback is the built-in development key, which
# a stack started without -merkle-seed-file uses.
BUILTIN_MERKLE_KID="012026d48f3c21661722df186218875782b79f83951814f68866f514d4d6fb42aaba0a"

home="$ROOT/clients/$profile"
mkdir -p "$home"/{config,cache,data,run}
chmod 700 "$home"

export KEYBASE_HOME="$home"
export KEYBASE_RUN_MODE=devel
if [[ "${TLS:-0}" == 1 ]]; then
  export KEYBASE_SERVER_URI="https://$KB_HOST:$PORT_API"
  export KEYBASE_PUSH_SERVER_URI="fmprpc+tls://$KB_HOST:$PORT_GREGOR"
else
  export KEYBASE_SERVER_URI="http://$KB_HOST:$PORT_API"
  export KEYBASE_PUSH_SERVER_URI="fmprpc://$KB_HOST:$PORT_GREGOR"
fi
# libkbfs always dials the kbfs servers over TLS; trust the stack's CA.
KB_CA="${KB_CA:-$ROOT/tls/ca.crt}"
[[ -f "$KB_CA" ]] && export KEYBASE_TEST_ROOT_CERT_PEM="$(cat "$KB_CA")"
if [[ -z "${MERKLE_KID:-}" ]]; then
  ca_arg=()
  [[ -f "$KB_CA" ]] && ca_arg=(--cacert "$KB_CA")
  MERKLE_KID=$(curl -fsS "${ca_arg[@]}" "$KEYBASE_SERVER_URI/.well-known/keybase-instance.json" 2>/dev/null |
    grep -o '"merkle_kids":\["[0-9a-f]*' | grep -o '[0-9a-f]*$' || true)
  if [[ -z "$MERKLE_KID" ]]; then
    echo "[$profile] could not read the merkle key from $KEYBASE_SERVER_URI; assuming the built-in development key" >&2
    MERKLE_KID="$BUILTIN_MERKLE_KID"
  fi
fi
export KEYBASE_MERKLE_KIDS="$MERKLE_KID"
# The CLI must never fork its own background daemon: `up` owns the one
# service per profile, and a stray auto-forked daemon outlives `down`.
export KEYBASE_NO_AUTO_FORK=1
export XDG_CONFIG_HOME="$home/config" XDG_CACHE_HOME="$home/cache"
export XDG_DATA_HOME="$home/data" XDG_RUNTIME_DIR="$home/run"

kb="$ROOT/bin/keybase"
kbfs="$ROOT/bin/kbfsfuse"
[[ -x "$kb" ]] || { echo "missing $kb — run 'make bin/keybase'"; exit 1; }

running() { [[ -f "$1" ]] && kill -0 "$(cat "$1")" 2>/dev/null; }

# With TLS=1 the api and gregor certificates chain to the stack's CA, which
# libkb only trusts as config bundled_ca.<host> (gregor has no system-roots
# fallback). Written before the service starts: `keybase config set` would
# reload the config under a running service.
pin_ca() {
  local cfg="$home/config/keybase.devel/config.json"
  mkdir -p "$(dirname "$cfg")"
  python3 - "$cfg" "$KB_HOST" "$KB_CA" <<'PY'
import json, os, sys
cfg, host, ca = sys.argv[1:]
c = json.load(open(cfg)) if os.path.exists(cfg) else {}
c.setdefault("bundled_ca", {})[host] = open(ca).read()
json.dump(c, open(cfg, "w"), indent=2)
PY
}

case "$1" in
  up)
    [[ "${TLS:-0}" == 1 ]] && pin_ca
    if running "$home/service.pid"; then
      echo "[$profile] service already running (pid $(cat "$home/service.pid"))"
    else
      "$kb" --debug service >"$home/service.log" 2>&1 &
      echo $! >"$home/service.pid"
      echo "[$profile] service pid=$! log=$home/service.log"
      for _ in $(seq 1 50); do "$kb" status >/dev/null 2>&1 && break; sleep 0.2; done
    fi
    if [[ -x "$kbfs" ]]; then
      if running "$home/kbfs.pid"; then
        echo "[$profile] kbfs already running"
      else
        "$kbfs" -debug -mount-type=none \
          -bserver="$KB_HOST:$PORT_KBFS_BLOCK" -mdserver="$KB_HOST:$PORT_KBFS_MD" \
          >"$home/kbfs.log" 2>&1 &
        echo $! >"$home/kbfs.pid"
        echo "[$profile] kbfs pid=$! log=$home/kbfs.log (no FUSE mount; use 'keybase fs ...')"
      fi
    else
      echo "[$profile] no $kbfs — 'keybase fs' needs it: make bin/kbfsfuse"
    fi
    ;;
  down)
    # Whatever daemon owns this profile's socket (including one started
    # outside this script), then the processes we started.
    "$kb" ctl stop >/dev/null 2>&1 || true
    for p in kbfs service; do
      if running "$home/$p.pid"; then
        pid=$(cat "$home/$p.pid")
        kill -TERM "$pid" 2>/dev/null || true
        # wait for it to release its pid lock, or a following `up` fails
        # with "server already running"
        for _ in $(seq 1 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
        kill -0 "$pid" 2>/dev/null && kill -KILL "$pid"
        echo "[$profile] stopped $p"
      fi
      rm -f "$home/$p.pid"
    done
    ;;
  *)
    exec "$kb" "$@"
    ;;
esac
