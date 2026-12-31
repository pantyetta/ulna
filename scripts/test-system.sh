#!/usr/bin/env bash
# Uses the image as administrators do, with a real ulna-api and PostgreSQL.
# ULNA_IMAGE and ULNA_API_IMAGE: from `mise run image`.
set -euo pipefail
cd "$(dirname "$0")/.."

ulna=${ULNA_IMAGE:-localhost/ulna:test}
api=${ULNA_API_IMAGE:-localhost/ulna-api:test}
image=localhost/ulna-admin:test
name=ulna-admin-test-$$
dir=$(mktemp -d)
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    for part in api admin; do podman logs --tail 20 "$name-$part" >&2 2>&1 || true; done
  fi
  podman rm -f -t 0 "$name-db" "$name-api" "$name-admin" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }

free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
db_port=$(free_port)
api_port=$(free_port)
port=$(free_port)
url=http://127.0.0.1:$port
wait_for() { for _ in $(seq 150); do if "$@" >/dev/null 2>&1; then return; fi; sleep 0.2; done; fail "gave up: $*"; }
sql() { podman exec -i "$name-db" psql -qAtX -v ON_ERROR_STOP=1 -U postgres -p "$db_port" "$@"; }

podman run -d --name "$name-db" --network host --tmpfs /var/lib/postgresql -e POSTGRES_PASSWORD=admin \
  docker.io/library/postgres:18 -c listen_addresses=127.0.0.1 -c port="$db_port" >/dev/null
wait_for podman exec "$name-db" pg_isready -q -h 127.0.0.1 -p "$db_port"
sql -c 'CREATE DATABASE ulna_admin'

mkdir "$dir/api" "$dir/admin"
echo "postgres://postgres:admin@127.0.0.1:$db_port/postgres" >"$dir/api/url"
openssl rand -base64 32 >"$dir/api/key"
# From here to ulna-api with TLS; packaging/test/ulna-admin.sh does the same for browsers.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 1 -subj /CN=test \
  -addext basicConstraints=critical,CA:FALSE -addext subjectAltName=IP:127.0.0.1 \
  -keyout "$dir/api/tls.key" -out "$dir/api/tls.pem" 2>/dev/null
cp "$dir/api/tls.pem" "$dir/admin/ca.pem"
token=ulna_$(openssl rand -hex 32)
cat >"$dir/api/ulna-api.toml" <<EOF
[server]
listen = "127.0.0.1:$api_port"
certificate_file = "tls.pem"
private_key_file = "tls.key"
[database]
url_file = "url"
clients_key_file = "key"
[[tokens]]
name = "ulna-admin"
sha256 = "$(printf %s "$token" | sha256sum | cut -d' ' -f1)"
EOF
echo "$token" >"$dir/admin/token"
cat >"$dir/admin/ulna-admin.toml" <<EOF
[server]
listen = "127.0.0.1:$port"
public_url = "$url"
web_directory = "/usr/share/ulna-admin/web"
# For tests that must not count as the same address.
client_address_header = "X-Test-Address"
[database]
url = "postgres://postgres:admin@127.0.0.1:$db_port/ulna_admin"
[ulna_api]
url = "https://127.0.0.1:$api_port"
token_file = "token"
ca_file = "ca.pem"
[telemetry]
log_filter = "debug"
EOF
chmod -R a+rX "$dir"

podman run --rm --network host -v "$dir/api:/etc/ulna-api:ro" "$ulna" database migrate --url-file /etc/ulna-api/url
sql <<'EOF'
-- Nobody logs in as one of them.
INSERT INTO ulna_users (name, encrypted_password) SELECT 'many-' || lpad(n::text, 3, '0'), 'v1:' FROM generate_series(1, 150) n;
INSERT INTO ulna_sessions (client, nas, session_id, user_name, calling_station, framed_ip, started_at, updated_at, stopped_at, duration_seconds, input_octets, output_octets, terminate_cause) VALUES
  ('switch-9', 'switch-9', '1', 'carol', '02:00:00:00:00:01', '192.0.2.50', now() - interval '3 hours', now() - interval '1 hour', now() - interval '1 hour', 7200, 1500000, 25000000, 'User-Request'),
  ('switch-9', 'switch-9', '2', 'carol', '02:00:00:00:00:01', '192.0.2.50', now() - interval '5 minutes', now(), NULL, NULL, 1000, 2000, NULL),
  ('ap-9', 'ap-9', '1', 'dave', '02:00:00:00:00:02', '192.0.2.51', now() - interval '5 minutes', now(), NULL, NULL, NULL, NULL, NULL);
EOF
podman run -d --name "$name-api" --network host -v "$dir/api:/etc/ulna-api:ro" "$api" >/dev/null
podman run -d --name "$name-admin" --network host --read-only --cap-drop all \
  -v "$dir/admin:/etc/ulna-admin:ro" "$image" >/dev/null
admin() { podman run --rm -i --network host -v "$dir/admin:/etc/ulna-admin:ro" "$image" "$@"; }
status() { curl -s -m 20 -o "$dir/body" -w '%{http_code}' "$@"; }
expect() { # status, code or text in the body, curl arguments...
  local wanted=$1 text=$2 got; shift 2
  got=$(status "$@") || true
  if [ "$got" != "$wanted" ] || ! grep -qF -- "$text" "$dir/body"; then
    fail "expected $wanted $text, got $got $(head -c 300 "$dir/body"): ${*: -1}"
  fi
}

wait_for curl -fsS "$url/live"
expect 503 wrong_version "$url/ready"
admin database migrate | grep -q 'from version 0 to 1' || fail "migrate"
if admin database migrate --to 0 2>/dev/null; then fail "went back without --allow-data-loss"; fi
admin database migrate --to 0 --allow-data-loss >/dev/null
[ "$(sql -d ulna_admin -c '\dt' | grep -vc migrations)" = 0 ] || fail "tables are left"
admin database migrate >/dev/null
admin database status | grep -q 'current version: 1' || fail "status"
wait_for curl -fsS "$url/ready"

password='correct horse battery'
for who in test shell; do echo "$password" | admin administrator add "$who" >/dev/null; done
if echo "$password" | admin administrator add test 2>/dev/null; then fail "the same name twice"; fi
if echo short | admin administrator add other 2>/dev/null; then fail "a short password"; fi
[ "$(admin administrator list | tr '\n' ' ')" = "shell test " ] || fail "list"

(cd web && ULNA_ADMIN_URL="$url" ULNA_ADMIN_PASSWORD="$password" npx playwright test "$@")

# What only someone at the command line, or a fault, brings about.
log_in() { status "$url/api/login" -H "Origin: $url" -H "X-Test-Address: 203.0.113.9" -c "$dir/cookies" \
  --json "{\"name\": \"shell\", \"password\": \"$1\"}"; }
[ "$(log_in "$password")" = 200 ] || fail "log in"
expect 200 shell -b "$dir/cookies" "$url/api/me"
echo 'another long one' | admin administrator set-password shell >/dev/null
expect 401 unauthorized -b "$dir/cookies" "$url/api/me"
[ "$(log_in "$password")" = 403 ] || fail "the old password"
[ "$(log_in 'another long one')" = 200 ] || fail "the new password"
sql -d ulna_admin -c "UPDATE logins SET used_at = now() - interval '61 minutes'"
expect 401 unauthorized -b "$dir/cookies" "$url/api/me"
[ "$(log_in 'another long one')" = 200 ] || fail "log in again"
sql -d ulna_admin -c "UPDATE logins SET started_at = now() - interval '12 hours'"
expect 401 unauthorized -b "$dir/cookies" "$url/api/me"
[ "$(log_in 'another long one')" = 200 ] || fail "log in again"

change() { status -b "$dir/cookies" -H "Origin: $url" -X PATCH --json '{"vlan": 77}' "$url/api/users/many-007"; }
last() { sql -d ulna_admin -c "SELECT action, name, fields, coalesce(result, '?') FROM actions ORDER BY id DESC LIMIT 1"; }
podman stop -t 0 "$name-api" >/dev/null 2>&1
[ "$(change)" = 503 ] || fail "without ulna-api"
grep -q ulna_api_unreachable "$dir/body" || fail "the code without ulna-api"
[ "$(last)" = 'change|many-007|{vlan}|ulna_api_unreachable' ] || fail "the record without ulna-api: $(last)"
podman start "$name-api" >/dev/null
wait_for curl -fsS "$url/ready"
sql -d ulna_admin -c 'ALTER TABLE actions RENAME TO gone'
[ "$(change)" = 503 ] || fail "without a record"
grep -q admin_database_unavailable "$dir/body" || fail "the code without a record"
[ "$(sql -c "SELECT vlan IS NULL FROM ulna_users WHERE name = 'many-007'")" = t ] || fail "changed without a record"
sql -d ulna_admin -c 'ALTER TABLE gone RENAME TO actions'
[ "$(change)" = 200 ] || fail "the change"
[ "$(last)" = 'change|many-007|{vlan}|ok' ] || fail "the record of the change"
admin administrator remove shell >/dev/null
expect 401 unauthorized -b "$dir/cookies" "$url/api/me"

# Nothing that must stay secret may be in the log or in the database.
podman logs "$name-admin" >"$dir/log" 2>&1
podman exec "$name-db" pg_dump -U postgres -p "$db_port" --data-only ulna_admin >"$dir/dump"
cookie=$(awk '/ulna-admin/ { print $7 }' "$dir/cookies")
[ -n "$cookie" ] || fail "no cookie to look for"
for secret in "$token" "$cookie" "$password" 'another long one' 'a new long password' 'wonder land' 'typed by mistake'; do
  if grep -qF -- "$secret" "$dir/log" "$dir/dump"; then fail "a secret was written: $secret"; fi
done
grep -q 'action="log_in"' "$dir/log" || fail "the log has no actions"
podman stop -t 25 "$name-admin" >/dev/null
[ "$(podman inspect -f '{{.State.ExitCode}}' "$name-admin")" = 0 ] || fail "exit status"
echo "system: OK"
