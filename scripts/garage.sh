#!/usr/bin/env bash
# Run a single-node Garage (https://garagehq.deuxfleurs.fr, AGPL S3-compatible
# object store) for the stack to keep KBFS blocks and chat attachments in.
#
#   scripts/garage.sh up      start it (first run: create the layout, bucket and key)
#   scripts/garage.sh down    stop it
#   scripts/garage.sh status
#
# Everything lives in state/garage/: config, metadata, data, and s3.env with
# the S3_* / AWS_* variables kbfs and chat need (mode 600; never commit it).
# Garage listens on 127.0.0.1 only. `BLOB_STORE=garage make run` uses it.
#
# Needs the garage binary on PATH or in GARAGE_BIN; release builds are at
# https://garagehq.deuxfleurs.fr/download/ (one static binary).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$ROOT/state/garage"
LOG_DIR="$ROOT/logs"
CONF="$DIR/garage.toml"
ENV_FILE="$DIR/s3.env"
PIDFILE="$LOG_DIR/garage.pid"
PORT_S3="${PORT_GARAGE_S3:-3900}"
PORT_RPC="${PORT_GARAGE_RPC:-3901}"
PORT_ADMIN="${PORT_GARAGE_ADMIN:-3903}"
BUCKET="${GARAGE_BUCKET:-keybase}"
GARAGE="${GARAGE_BIN:-$(command -v garage || true)}"

if [[ -z "$GARAGE" || ! -x "$GARAGE" ]]; then
  echo "$0: no garage binary (set GARAGE_BIN or put it on PATH; https://garagehq.deuxfleurs.fr/download/)" >&2
  exit 1
fi
g() { "$GARAGE" -c "$CONF" "$@"; }

running() { [[ -f "$PIDFILE" ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; }

write_config() {
  mkdir -p "$DIR/meta" "$DIR/data" "$LOG_DIR"
  chmod 700 "$DIR"
  [[ -f "$CONF" ]] && return
  local secret
  secret=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
  umask 077
  cat > "$CONF" <<EOF
metadata_dir = "$DIR/meta"
data_dir = "$DIR/data"
db_engine = "sqlite"
replication_factor = 1

rpc_bind_addr = "127.0.0.1:$PORT_RPC"
rpc_public_addr = "127.0.0.1:$PORT_RPC"
rpc_secret = "$secret"

[s3_api]
s3_region = "garage"
api_bind_addr = "127.0.0.1:$PORT_S3"
root_domain = ".s3.garage.localhost"

[admin]
api_bind_addr = "127.0.0.1:$PORT_ADMIN"
EOF
}

start() {
  if running; then return; fi
  "$GARAGE" -c "$CONF" server > "$LOG_DIR/garage.log" 2>&1 &
  echo $! > "$PIDFILE"
  for _ in $(seq 1 50); do
    if g status > /dev/null 2>&1; then return; fi
    sleep 0.2
  done
  echo "$0: garage did not come up; see $LOG_DIR/garage.log" >&2
  exit 1
}

provision() {
  [[ -f "$ENV_FILE" ]] && return
  local node
  node=$(g node id -q 2>/dev/null | cut -d@ -f1)
  g layout assign -z local -c 10G "$node" > /dev/null
  g layout apply --version 1 > /dev/null
  g bucket create "$BUCKET" > /dev/null
  local info key_id secret
  g key create pgpbase-server > /dev/null
  info=$(g key info --show-secret pgpbase-server)
  key_id=$(awk -F': *' '/^Key ID/ {print $2; exit}' <<< "$info")
  secret=$(awk -F': *' '/^Secret key/ {print $2; exit}' <<< "$info")
  if [[ -z "$key_id" || -z "$secret" ]]; then
    echo "$0: could not read the new key from 'garage key info' output" >&2
    exit 1
  fi
  g bucket allow --read --write --owner "$BUCKET" --key pgpbase-server > /dev/null
  umask 077
  cat > "$ENV_FILE" <<EOF
S3_ENDPOINT=http://127.0.0.1:$PORT_S3
S3_REGION=garage
S3_BUCKET=$BUCKET
AWS_ACCESS_KEY_ID=$key_id
AWS_SECRET_ACCESS_KEY=$secret
EOF
  echo "garage: created bucket '$BUCKET' and key $key_id; settings in ${ENV_FILE#"$ROOT"/}"
}

case "${1:-}" in
  up)
    write_config
    start
    provision
    echo "garage: S3 on http://127.0.0.1:$PORT_S3 (pid $(cat "$PIDFILE"), log logs/garage.log)"
    ;;
  down)
    if running; then
      kill -TERM "$(cat "$PIDFILE")" || true
      echo "garage: stopped"
    fi
    rm -f "$PIDFILE"
    ;;
  status)
    if running; then g status; else echo "garage: not running"; exit 1; fi
    ;;
  *)
    echo "usage: $0 up|down|status" >&2
    exit 2
    ;;
esac
