#!/usr/bin/env bash
# Generate a single self-signed root CA + leaf certificate that all four
# emulators can share. The CA is the only thing the client needs to trust;
# pinning a single CA covers gregor :9911, kbfs block :7443,
# kbfs md :7444, api server :3000 — all of them. SANs include "localhost",
# 127.0.0.1, and the conventional upstream devel hostnames.
#
# Usage:
#   ./scripts/gencert.sh [out_dir]
#     out_dir defaults to ./tls/
#   CERT_HOSTS=kb.example.com,192.0.2.10 ./scripts/gencert.sh
#     adds those names/IPs to the leaf, for clients on other machines (the
#     Android app). To add hosts later, delete only server.crt/server.key and
#     rerun: the existing CA is kept, so clients that trust it keep working.
#
# Produces:
#   tls/ca.crt        — root CA cert (trust this in the client)
#   tls/ca.key        — root CA key (keep private; only needed to issue more leaves)
#   tls/server.crt    — leaf cert chained to ca.crt
#   tls/server.key    — leaf private key
#
# Each emulator binary takes -cert tls/server.crt -key tls/server.key.

set -euo pipefail

OUT_DIR="${1:-./tls}"
mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

if [[ -f server.crt && -f server.key && -f ca.crt ]]; then
  echo "gencert: $OUT_DIR already has server.crt/server.key/ca.crt — refusing to overwrite. rm server.crt server.key to reissue the leaf from the same CA."
  exit 0
fi

# --- root CA (kept if present) ---
if [[ ! -f ca.crt || ! -f ca.key ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -sha256 -days 3650 \
    -subj "/CN=pgpbase-dev-ca/O=pgpbase dev" \
    -out ca.crt
fi

# --- leaf ---
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key \
  -subj "/CN=localhost/O=pgpbase dev leaf" \
  -out server.csr

cat > server.ext <<'EOF'
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @san
[san]
DNS.1 = localhost
DNS.2 = localhost.localdomain
DNS.3 = kbfs server
DNS.4 = chat server
DNS.5 = api server
IP.1  = 127.0.0.1
IP.2  = ::1
EOF
dns=6 ip=3
IFS=',' read -ra extra <<<"${CERT_HOSTS:-}"
for h in "${extra[@]}"; do
  h="${h// /}"
  [[ -z "$h" ]] && continue
  if [[ "$h" =~ ^[0-9.]+$ || "$h" == *:* ]]; then
    echo "IP.$ip = $h" >>server.ext; ip=$((ip + 1))
  else
    echo "DNS.$dns = $h" >>server.ext; dns=$((dns + 1))
  fi
done

openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -out server.crt -days 825 -sha256 -extfile server.ext

rm -f server.csr server.ext ca.srl

chmod 600 ca.key server.key
chmod 644 ca.crt server.crt

echo "gencert: wrote $OUT_DIR/{ca.crt,ca.key,server.crt,server.key}"
echo "gencert: trust $OUT_DIR/ca.crt in your client (or set GODEBUG=x509ignoreCN=0 if testing with curl)"
