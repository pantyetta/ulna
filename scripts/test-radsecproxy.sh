#!/usr/bin/env bash
# radclient and eapol_test -> UDP -> radsecproxy -> TLS -> ulna.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ulna-test-radsecproxy-$$
dir=$(mktemp -d)
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then cat "$dir/ulna.log" >&2; podman logs --tail 40 "$name" >&2; fi || true
  if [ -n "${ulna:-}" ]; then kill "$ulna" 2>/dev/null || true; fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT

key=(-newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes)
openssl req -x509 "${key[@]}" -days 2 -subj /CN=ca -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
for who in ulna:IP:127.0.0.1 proxy:DNS:proxy.example; do
  openssl req -x509 "${key[@]}" -days 2 -subj "/CN=${who%%:*}" -addext "subjectAltName=${who#*:}" \
    -addext basicConstraints=critical,CA:FALSE -CA "$dir/ca.pem" -CAkey "$dir/ca.key" \
    -keyout "$dir/${who%%:*}.key" -out "$dir/${who%%:*}.pem" 2>/dev/null
done

cat >"$dir/ulna.toml" <<EOF
[server]
listen = []
[radsec]
listen = ["127.0.0.1:0"]
certificate_file = "ulna.pem"
private_key_file = "ulna.key"
client_ca_file = "ca.pem"
[[radsec.clients]]
name = "proxy"
certificate_name = "proxy.example"
[eap]
methods = ["ttls"]
certificate_file = "ulna.pem"
private_key_file = "ulna.key"
[[users]]
name = "alice"
password = "wonderland"
EOF

retry() { # description, command...
  local what=$1; shift
  for _ in $(seq 100); do if "$@"; then return; fi; sleep 0.1; done
  echo "timed out: $what" >&2
  return 1
}

cargo build -q --locked -p ulna-server
target/debug/ulna --config "$dir/ulna.toml" 2>"$dir/ulna.log" &
ulna=$!
retry "startup" grep -q 'listening for RadSec' "$dir/ulna.log"
port=$(sed -n 's/.*listening for RadSec address=127.0.0.1://p' "$dir/ulna.log")

proxy=18130
cat >"$dir/proxy.conf" <<EOF
ListenUDP 127.0.0.1:$proxy
LogLevel 2
tls default {
  CACertificateFile /test/ca.pem
  CertificateFile /test/proxy.pem
  CertificateKeyFile /test/proxy.key
}
client 127.0.0.1 {
  type udp
  secret 0123456789abcdef
}
server 127.0.0.1 {
  type tls
  port $port
  secret radsec
  StatusServer on
}
realm * {
  server 127.0.0.1
}
EOF
podman build -q -f packaging/test/Containerfile.radsecproxy -t localhost/ulna-radsecproxy:test packaging/test >/dev/null
podman create --name "$name" --network host localhost/ulna-radsecproxy:test \
  radsecproxy -f -c /test/proxy.conf >/dev/null
podman cp "$dir" "$name:/test"
podman start "$name" >/dev/null
retry "connection" grep -q 'RadSec client connected' "$dir/ulna.log"

for case in wonderland:Accept wrong:Reject; do
  out=$(printf 'User-Name = alice\nUser-Password = %s\nMessage-Authenticator = 0x00\n' "${case%:*}" |
    radclient -x -r 2 -t 3 "127.0.0.1:$proxy" auth 0123456789abcdef 2>&1) || true
  grep -q "Received Access-${case#*:}" <<<"$out" || { echo "$out" >&2; exit 1; }
done
cat >"$dir/eapol.conf" <<EOF
network={
  key_mgmt=WPA-EAP
  eap=TTLS
  phase2="auth=PAP"
  ca_cert="$dir/ca.pem"
  identity="alice"
  password="wonderland"
}
EOF
out=$(eapol_test -c "$dir/eapol.conf" -a 127.0.0.1 -p $proxy -s 0123456789abcdef -t 10 2>&1) ||
  { tail -40 <<<"$out" >&2; exit 1; }
echo "radsecproxy: OK"
