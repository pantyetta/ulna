#!/usr/bin/env bash
# Runs ulna-api from the container image or the systemd unit. Without a
# database: `mise run test-database` tests what it does with one.
# Usage: packaging/test/ulna-api.sh container|systemd
set -euo pipefail
cd "$(dirname "$0")/../.."

kind=${1:?usage: ulna-api.sh container|systemd}
name=ulna-api-test-$kind-$$
config=$(mktemp -d)
case $kind in
  container) port=18123 ;;
  systemd) port=18124 ;;
  *) echo "unknown target: $kind" >&2; exit 2 ;;
esac

logs() {
  if [ "$kind" = container ]; then podman logs "$name" 2>&1
  else podman exec "$name" journalctl -u ulna-api --no-pager -o cat; fi
}

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then logs >&2 || true; fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -rf "$config"
}
trap cleanup EXIT

made=$(podman run --rm --network none localhost/ulna-api:test new-token)
token=$(sed -n 2p <<<"$made" | tr -d ' ')
openssl rand -base64 32 >"$config/clients-key"
cat >"$config/ulna-api.toml" <<TOML
[server]
listen = "127.0.0.1:$port"
[database]
url = "postgres://127.0.0.1:1/none"
clients_key_file = "clients-key"
[[tokens]]
name = "test"
sha256 = "$(sed -n 4p <<<"$made" | tr -d ' ')"
TOML
chmod 755 "$config"
chmod 644 "$config"/*

if [ "$kind" = container ]; then
  podman run -d --name "$name" --network host --read-only --cap-drop all \
    -v "$config:/etc/ulna-api:ro,Z" localhost/ulna-api:test >/dev/null
else
  podman run -d --name "$name" --network host --systemd always --cap-add SYS_ADMIN \
    localhost/ulna-systemd:test >/dev/null
  for _ in $(seq 100); do
    if podman exec "$name" systemctl show --property Version >/dev/null 2>&1; then break; fi
    sleep 0.1
  done
  podman cp "$config/." "$name:/etc/ulna-api/"
  podman exec "$name" sh -c 'chown root:ulna-api /etc/ulna-api /etc/ulna-api/* &&
    chmod 750 /etc/ulna-api && chmod 640 /etc/ulna-api/*'
  podman exec "$name" systemctl reset-failed ulna-api || true
  podman exec "$name" systemctl restart ulna-api
fi

expect() { # status, path, curl arguments...
  local status=$1 path=$2 got; shift 2
  got=$(curl -s -m 10 -o /dev/null -w '%{http_code}' "$@" "http://127.0.0.1:$port$path") || true
  [ "$got" = "$status" ] || { echo "expected $status for $path, got $got" >&2; return 1; }
}

for _ in $(seq 100); do if expect 200 /live 2>/dev/null; then break; fi; sleep 0.1; done
expect 200 /live
expect 503 /ready
expect 401 /v1/users
expect 503 /v1/users -H "Authorization: Bearer $token"

if [ "$kind" = container ]; then
  podman stop -t 20 "$name" >/dev/null
  result=$(podman inspect -f '{{.State.ExitCode}}' "$name")
else
  # Neither service may read the configuration of the other.
  if podman exec "$name" runuser -u ulna -- cat /etc/ulna-api/ulna-api.toml 2>/dev/null; then exit 1; fi
  podman exec "$name" systemctl stop ulna-api
  result=$(podman exec "$name" systemctl show ulna-api -P ExecMainStatus)
fi
[ "$result" = 0 ] || { echo "exit status $result" >&2; exit 1; }
echo "ulna-api $kind: OK"
