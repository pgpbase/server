#!/usr/bin/env bash
# Start (or stop) the three server processes (api, kbfs, chat), persisting
# state under ./state/{api,kbfs,chat}/. Log output goes under ./logs/.
#
# By default everything listens in PLAIN mode (http:// + fmprpc://), which is
# what an unmodified daemon in devel run mode dials (libkb/constants.go:
# DevelServerURI=http://localhost:3000, DevelGregorServerURI=
# fmprpc://localhost:9911) and what cmd/integration-test runs.
# Set TLS=1 to also serve api over https and gregor over TLS; the daemon must
# then be given https:// / fmprpc+tls:// URIs and trust tls/ca.crt.
#
# KBFS is the exception: libkbfs always dials its block/MD servers with TLS
# (bserver_remote.go / mdserver_remote.go use NewTLSConnectionWithDialable,
# no plain option), so the kbfs server always uses the shared cert in ./tls/
# and clients must trust tls/ca.crt via KEYBASE_TEST_ROOT_CERT_PEM (which
# scripts/kb-client.sh sets).
#
# Usage:
#   ./scripts/run-all.sh         — start all three; PIDs written to logs/*.pid
#   ./scripts/run-all.sh stop    — kill them via the .pid files
#
# Ports — override via env vars before invoking:
#
#   PORT_API           (default 3000   — matches upstream DevelServerURI for devel-mode clients)
#   PORT_KBFS_BLOCK    (default 7443)
#   PORT_KBFS_MD       (default 7444)
#   PORT_GREGOR        (default 9911   — matches upstream DevelGregorServerURI)
#   PORT_ATTACHMENTS   (default 9913)
#
# If port 3000 is busy on your machine (common — many dev tools default there),
# either free it or override: PORT_API=18080 ./scripts/run-all.sh
# Then point your client at the chosen port via its devel config.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BIN_DIR="bin"
TLS_DIR="tls"
STATE_DIR="state"
LOG_DIR="logs"

CERT="$TLS_DIR/server.crt"
KEY="$TLS_DIR/server.key"

PORT_API="${PORT_API:-3000}"
PORT_KBFS_BLOCK="${PORT_KBFS_BLOCK:-7443}"
PORT_KBFS_MD="${PORT_KBFS_MD:-7444}"
PORT_GREGOR="${PORT_GREGOR:-9911}"
PORT_ATTACHMENTS="${PORT_ATTACHMENTS:-9913}"
PORT_KBFS_ADMIN="${PORT_KBFS_ADMIN:-9915}"   # plain-HTTP /__emulator/public/* (kbfs-public)
TLS="${TLS:-0}"
# The api signs merkle roots with its own key, kept in state/api/merkle.seed
# (created on first start). MERKLE_SEED=builtin uses the development key
# from the source instead, which anyone can sign with.
# Where KBFS blocks and chat attachments are kept: memory (in the JSON
# snapshots, the default), fs (state/{kbfs,chat}/blobs), fs:<dir>, or
# s3://bucket[/prefix]. For s3, S3_ENDPOINT/S3_REGION/AWS_ACCESS_KEY_ID/
# AWS_SECRET_ACCESS_KEY must be set; BLOB_STORE=garage starts the local
# Garage from scripts/garage.sh and uses its bucket.
BLOB_STORE="${BLOB_STORE:-memory}"
# Name/IP other machines (the Android app) reach this stack by. It goes into
# the attachment URLs handed to clients and the instance description; the
# TLS cert must cover it too (CERT_HOSTS=... make certs).
PUBLIC_HOST="${PUBLIC_HOST:-localhost}"
PORT_INSTANCE="${PORT_INSTANCE:-3001}"

mkdir -p "$LOG_DIR" "$STATE_DIR"/{api,kbfs,chat}

port_check() {
  local port="$1" name="$2"
  if ss -tln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$port\$"; then
    echo "$0: port $port is already in use (needed for $name)."
    echo "   override with: $name_var=<another-port> $0"
    return 1
  fi
}

start_one() {
  local name="$1"; shift
  local pidfile="$LOG_DIR/$name.pid"
  if [[ -f "$pidfile" ]] && kill -0 "$(cat "$pidfile")" 2>/dev/null; then
    echo "[$name] already running (pid $(cat "$pidfile"))"
    return 0
  fi
  echo "[$name] starting: $*"
  "$@" > "$LOG_DIR/$name.log" 2>&1 &
  local pid=$!
  echo $pid > "$pidfile"
  echo "[$name] pid=$pid log=$LOG_DIR/$name.log"
}

stop_one() {
  local name="$1"
  local pidfile="$LOG_DIR/$name.pid"
  if [[ ! -f "$pidfile" ]]; then
    echo "[$name] no pidfile, nothing to stop"
    return 0
  fi
  local pid; pid=$(cat "$pidfile")
  if kill -0 "$pid" 2>/dev/null; then
    echo "[$name] sending SIGTERM to pid $pid"
    kill -TERM "$pid"
    # give it 3s to write its persistence snapshot then exit
    for _ in 1 2 3 4 5 6; do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.5
    done
    if kill -0 "$pid" 2>/dev/null; then
      echo "[$name] still alive after 3s, SIGKILL"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  else
    echo "[$name] pid $pid not running"
  fi
  rm -f "$pidfile"
}

case "${1:-start}" in
  stop)
    stop_one chat
    stop_one kbfs
    stop_one api
    if [[ -f "$LOG_DIR/garage.pid" ]]; then "$ROOT/scripts/garage.sh" down; fi
    exit 0
    ;;
  start)
    if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
      echo "$0: $CERT or $KEY is missing (kbfs always needs TLS) — run 'make certs' first"
      exit 1
    fi
    tls_api=() instance_http=() tls_rpc=(-no-tls) tls_kbfs=(-cert "$CERT" -key "$KEY")
    scheme=http rpc_scheme=fmprpc
    if [[ "$TLS" == 1 ]]; then
      tls_api=(-cert "$CERT" -key "$KEY") instance_http=(-instance-http-addr ":$PORT_INSTANCE")
      tls_rpc=(-cert "$CERT" -key "$KEY")
      scheme=https rpc_scheme=fmprpc+tls
    fi
    if [[ "$BLOB_STORE" == garage ]]; then
      "$ROOT/scripts/garage.sh" up
      # shellcheck disable=SC1091
      set -a; . "$STATE_DIR/garage/s3.env"; set +a
      BLOB_STORE="s3://$S3_BUCKET"
    fi
    blob_args=(-blob-store "$BLOB_STORE")
    for b in api kbfs chat; do
      if [[ ! -x "$BIN_DIR/$b" ]]; then
        echo "$0: missing $BIN_DIR/$b — run 'make build' first"
        exit 1
      fi
    done

    # Pre-flight: fail loudly if a port is occupied. Better than a silent
    # binary-died exit with a tiny line in a log file.
    fail=0
    name_var=PORT_API           port_check "$PORT_API"         PORT_API         || fail=1
    name_var=PORT_KBFS_BLOCK    port_check "$PORT_KBFS_BLOCK"  PORT_KBFS_BLOCK  || fail=1
    name_var=PORT_KBFS_MD       port_check "$PORT_KBFS_MD"     PORT_KBFS_MD     || fail=1
    name_var=PORT_KBFS_ADMIN    port_check "$PORT_KBFS_ADMIN"  PORT_KBFS_ADMIN  || fail=1
    name_var=PORT_GREGOR        port_check "$PORT_GREGOR"      PORT_GREGOR      || fail=1
    name_var=PORT_ATTACHMENTS   port_check "$PORT_ATTACHMENTS" PORT_ATTACHMENTS || fail=1
    if [[ $fail -ne 0 ]]; then
      echo
      echo "$0: one or more ports are taken. Free them or override the PORT_* env vars above."
      exit 1
    fi

    # Same flag set as cmd/integration-test/harness.go. -chat-admin-url lets
    # the api push explicit-team memberships to chat so team convs reach
    # every member.
    merkle_args=(-merkle-seed-file "$STATE_DIR/api/merkle.seed")
    [[ "${MERKLE_SEED:-}" == builtin ]] && merkle_args=()
    start_one api  ./$BIN_DIR/api  -addr :$PORT_API "${tls_api[@]}" -state-dir "$STATE_DIR/api" "${merkle_args[@]}" \
      -chat-admin-url "http://localhost:$PORT_ATTACHMENTS/__emulator" \
      -instance-ca "$TLS_DIR/ca.crt" -instance-host "$PUBLIC_HOST" -instance-push-port "$PORT_GREGOR" \
      -instance-push-tls="$([[ $TLS == 1 ]] && echo true || echo false)" \
      -instance-bserver-port "$PORT_KBFS_BLOCK" -instance-mdserver-port "$PORT_KBFS_MD" \
      "${instance_http[@]}"
    start_one kbfs ./$BIN_DIR/kbfs -block-addr :$PORT_KBFS_BLOCK -md-addr :$PORT_KBFS_MD \
      -admin-addr 127.0.0.1:$PORT_KBFS_ADMIN "${tls_kbfs[@]}" -state-dir "$STATE_DIR/kbfs" "${blob_args[@]}" \
      -api-url "$scheme://localhost:$PORT_API" -api-ca "$TLS_DIR/ca.crt"
    start_one chat ./$BIN_DIR/chat -gregor-addr :$PORT_GREGOR \
      -attachments-addr :$PORT_ATTACHMENTS -attachments-url "http://$PUBLIC_HOST:$PORT_ATTACHMENTS" \
      "${tls_rpc[@]}" -state-dir "$STATE_DIR/chat" "${blob_args[@]}" \
      -api-url "$scheme://localhost:$PORT_API" -api-ca "$TLS_DIR/ca.crt"

    echo
    echo "api, kbfs and chat running ($([[ $TLS == 1 ]] && echo TLS || echo plain))."
    echo "  api          $scheme://localhost:$PORT_API/_/api/1.0/"
    echo "  kbfs block   tls://localhost:$PORT_KBFS_BLOCK  (always TLS, trust tls/ca.crt)"
    echo "  kbfs md      tls://localhost:$PORT_KBFS_MD"
    echo "  kbfs admin   http://localhost:$PORT_KBFS_ADMIN/__emulator/public/"
    echo "  gregor+chat  $rpc_scheme://localhost:$PORT_GREGOR"
    echo "  attachments  http://localhost:$PORT_ATTACHMENTS"
    echo "  file storage $BLOB_STORE (kbfs blocks, chat attachments)"
    if [[ "$TLS" == 1 ]]; then
      echo "  app setup    enter http://$PUBLIC_HOST:$PORT_INSTANCE in the app (plain-http description; the https api's CA comes with it)"
    else
      echo "  app setup    enter http://$PUBLIC_HOST:$PORT_API in the app"
    fi
    echo
    if [[ "$TLS" == 1 ]]; then
      echo "real client:  TLS=1 scripts/kb-client.sh <profile> up && TLS=1 scripts/kb-client.sh <profile> signup"
    else
      echo "real client:  scripts/kb-client.sh <profile> up && scripts/kb-client.sh <profile> signup"
    fi
    echo "logs: tail -F $LOG_DIR/*.log"
    echo "stop: ./scripts/run-all.sh stop   (or 'make stop')"
    ;;
  *)
    echo "usage: $0 [start|stop]"
    exit 2
    ;;
esac
