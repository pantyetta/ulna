#!/usr/bin/env bash
# Runs the tests that need a database, against PostgreSQL in a container.
set -euo pipefail
cd "$(dirname "$0")/.."

name=ulna-test-database-$$
dir=$(mktemp -d)
cleanup() {
  status=$?
  if [ $status -ne 0 ]; then podman logs --tail 20 "$name" >&2 || true; fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
  -subj /CN=ulna-test -addext subjectAltName=IP:127.0.0.1 -addext basicConstraints=critical,CA:FALSE \
  -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null

podman create --name "$name" -p 127.0.0.1::5432 --tmpfs /var/lib/postgresql \
  -e POSTGRES_PASSWORD=admin docker.io/library/postgres:18 \
  sh -c 'chown -R postgres /tls && chmod 600 /tls/key.pem &&
    exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tls/cert.pem -c ssl_key_file=/tls/key.pem' \
  >/dev/null
podman cp "$dir" "$name:/tls"
podman start "$name" >/dev/null

psql() { podman exec -i "$name" psql -qX -v ON_ERROR_STOP=1 -U postgres "$@"; }
# Over TCP: while it initialises, the server listens on a local socket only.
ready() { podman exec "$name" pg_isready -q -U postgres -h 127.0.0.1; }
for _ in $(seq 300); do
  if ready 2>/dev/null; then break; fi
  [ "$(podman inspect -f '{{.State.Running}}' "$name")" = true ] || break
  sleep 0.1
done
ready

psql -c "CREATE ROLE ulna LOGIN PASSWORD 'read-only'" -c "CREATE ROLE ulna_api LOGIN PASSWORD 'may-write'" \
  -c 'CREATE DATABASE radius' -c 'CREATE DATABASE legacy' -c 'CREATE DATABASE api'

port=$(podman port "$name" 5432/tcp)
port=${port##*:}
cargo build -q --locked -p ulna-server
for database in radius api; do
  echo "postgres://postgres:admin@127.0.0.1:$port/$database?sslmode=verify-full&sslrootcert=$dir/cert.pem" >"$dir/url"
  target/debug/ulna database migrate --url-file "$dir/url"
  psql -d $database -c 'GRANT SELECT ON ulna_users, ulna_devices, ulna_clients, ulna_radsec_clients, ulna_clients_version TO ulna' \
    -c 'GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_sessions TO ulna'
done
# What the design says, and no more.
psql -d api -c 'GRANT SELECT, INSERT, UPDATE, DELETE ON ulna_users, ulna_devices, ulna_clients, ulna_radsec_clients TO ulna_api' \
  -c 'GRANT SELECT, UPDATE ON ulna_clients_version TO ulna_api' -c 'GRANT SELECT, DELETE ON ulna_sessions TO ulna_api'

export ULNA_TEST_DATABASE_CONTAINER=$name
export ULNA_TEST_DATABASE_PORT=$port
export ULNA_TEST_DATABASE_CA=$dir/cert.pem
export ULNA_TEST_SERVER=$PWD/target/debug/ulna
cargo test --locked -p ulna-server -p ulna-api --test integration -- --ignored
