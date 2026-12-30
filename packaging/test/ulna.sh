#!/usr/bin/env bash
# Runs the same scenario against the container image and the systemd unit.
# Usage: packaging/test/ulna.sh container|systemd
set -euo pipefail
cd "$(dirname "$0")/../.."

kind=${1:?usage: ulna.sh container|systemd}
name=ulna-test-$kind-$$
secret=packaging-test-secret
config=$(mktemp -d)
case $kind in
  container) port=18121 ;;
  systemd) port=18122 ;;
  *) echo "unknown target: $kind" >&2; exit 2 ;;
esac

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then logs >&2 || true; fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -rf "$config"
}
trap cleanup EXIT

write_config() { # users...
  {
    printf '[server]\nlisten = ["127.0.0.1:%s"]\n' "$port"
    printf '[[clients]]\nname = "test"\naddress = "127.0.0.1"\nsecret_file = "client-secret"\n'
    for user in "$@"; do printf '[[users]]\nname = "%s"\npassword = "%s-password"\n' "$user" "$user"; done
  } >"$config/ulna.toml"
  echo "$secret" >"$config/client-secret"
  chmod 755 "$config"
  chmod 644 "$config"/*
  if [ "$kind" = systemd ] && [ -n "${running:-}" ]; then install_config; fi
}

# As an administrator would: readable by root and the service only.
install_config() {
  podman cp "$config/." "$name:/etc/ulna/"
  podman exec "$name" sh -c 'chown root:ulna /etc/ulna /etc/ulna/* && chmod 750 /etc/ulna && chmod 640 /etc/ulna/*'
}

start() {
  if [ "$kind" = container ]; then
    podman run -d --name "$name" --network host --read-only --cap-drop all \
      -v "$config:/etc/ulna:ro,Z" localhost/ulna:test >/dev/null
  else
    # SYS_ADMIN (inside the user namespace) lets systemd apply its sandboxing.
    podman run -d --name "$name" --network host --systemd always --cap-add SYS_ADMIN \
      localhost/ulna-systemd:test >/dev/null
    running=1
    retry "systemd" podman exec "$name" systemctl show --property Version
    install_config
    podman exec "$name" systemctl reset-failed ulna || true
    podman exec "$name" systemctl restart ulna
  fi
}

reload() {
  if [ "$kind" = container ]; then podman kill -s HUP "$name" >/dev/null
  else podman exec "$name" systemctl reload ulna; fi
}

logs() {
  if [ "$kind" = container ]; then podman logs "$name" 2>&1
  else podman exec "$name" journalctl -u ulna --no-pager -o cat; fi
}

retry() { # description, command...
  local what=$1; shift
  for _ in $(seq 100); do if "$@" >/dev/null 2>&1; then return; fi; sleep 0.1; done
  echo "timed out: $what" >&2
  return 1
}

logged() { logs | grep -qF "$1"; }

expect() { # Accept|Reject, user, password
  local out
  out=$(printf 'User-Name = %s\nUser-Password = %s\nMessage-Authenticator = 0x00\n' "$2" "$3" |
    radclient -x -r 3 -t 2 "127.0.0.1:$port" auth "$secret" 2>&1) || true
  if ! grep -q "Received Access-$1" <<<"$out"; then
    echo "expected Access-$1 for $2, got: $out" >&2
    return 1
  fi
}

write_config alice
start
retry "startup" logged started
expect Accept alice alice-password
expect Reject alice wrong
expect Reject bob bob-password

write_config alice bob
reload
retry "reload" logged "configuration reloaded"
expect Accept bob bob-password

echo 'not valid' >"$config/ulna.toml"
if [ "$kind" = container ]; then
  reload
  retry "rejected reload" logged "reload failed"
else
  install_config
  if reload 2>/dev/null; then echo "systemctl reload accepted a bad file" >&2; exit 1; fi
fi
expect Accept bob bob-password

if [ "$kind" = container ]; then
  podman stop -t 20 "$name" >/dev/null
  result=$(podman inspect -f '{{.State.ExitCode}}' "$name")
else
  podman exec "$name" systemctl stop ulna
  result=$(podman exec "$name" systemctl show ulna -P ExecMainStatus)
  [ "$(podman exec "$name" systemctl show ulna -P Result)" = success ]
fi
[ "$result" = 0 ] || { echo "exit status $result" >&2; exit 1; }
logged stopping
echo "$kind: OK"
