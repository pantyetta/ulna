#!/usr/bin/env bash
# Starts and stops ulna-admin from the container image or the systemd unit.
# Without a database: scripts/test-system.sh tests what it does with one.
# Usage: packaging/test/ulna-admin.sh container|systemd
set -euo pipefail

kind=${1:?usage: ulna-admin.sh container|systemd}
name=ulna-admin-test-$kind-$$
config=$(mktemp -d)
case $kind in
  container) port=18133 ;;
  systemd) port=18134 ;;
  *) echo "unknown target: $kind" >&2; exit 2 ;;
esac

logs() {
  if [ "$kind" = container ]; then podman logs "$name" 2>&1
  else podman exec "$name" journalctl -u ulna-admin --no-pager -o cat; fi
}
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then logs >&2 || true; fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -rf "$config"
}
trap cleanup EXIT

echo ulna_test >"$config/token"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 1 -subj /CN=test \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$config/tls.key" -out "$config/tls.pem" 2>/dev/null
cat >"$config/ulna-admin.toml" <<TOML
[server]
listen = "127.0.0.1:$port"
public_url = "https://127.0.0.1:$port"
certificate_file = "tls.pem"
private_key_file = "tls.key"
web_directory = "/usr/share/ulna-admin/web"
[database]
url = "postgres://127.0.0.1:1/none"
[ulna_api]
url = "http://127.0.0.1:1"
token_file = "token"
TOML
chmod 755 "$config"
chmod 644 "$config"/*

if [ "$kind" = container ]; then
  podman run -d --name "$name" --network host --read-only --cap-drop all \
    -v "$config:/etc/ulna-admin:ro,Z" localhost/ulna-admin:test >/dev/null
else
  podman run -d --name "$name" --network host --systemd always --cap-add SYS_ADMIN \
    localhost/ulna-systemd:test >/dev/null
  for _ in $(seq 100); do
    if podman exec "$name" systemctl show --property Version >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
  podman cp "$config/." "$name:/etc/ulna-admin/"
  podman exec "$name" sh -c 'chown root:ulna-admin /etc/ulna-admin /etc/ulna-admin/* &&
    chmod 750 /etc/ulna-admin && chmod 640 /etc/ulna-admin/*'
  podman exec "$name" systemctl reset-failed ulna-admin || true
  podman exec "$name" systemctl restart ulna-admin
fi

expect() { # status, path, curl arguments...
  local status=$1 path=$2 got; shift 2
  got=$(curl -s -m 10 -o /dev/null -w '%{http_code}' --cacert "$config/tls.pem" "$@" "https://127.0.0.1:$port$path") || true
  [ "$got" = "$status" ] || { echo "expected $status for $path, got $got" >&2; return 1; }
}

for _ in $(seq 100); do if expect 200 /live 2>/dev/null; then break; fi; sleep 0.1; done
expect 200 /live
expect 503 /ready
expect 200 /
expect 401 /api/users
expect 503 /api/users -H 'Cookie: __Host-ulna-admin=x'

if [ "$kind" = container ]; then
  podman stop -t 25 "$name" >/dev/null
  result=$(podman inspect -f '{{.State.ExitCode}}' "$name")
else
  podman exec "$name" systemctl stop ulna-admin
  result=$(podman exec "$name" systemctl show ulna-admin -P ExecMainStatus)
fi
[ "$result" = 0 ] || { echo "exit status $result" >&2; exit 1; }
echo "ulna-admin $kind: OK"
