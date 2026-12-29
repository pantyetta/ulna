#!/usr/bin/env bash
# Measures ulna with its users in PostgreSQL, in a container. Takes about
# a minute. Usage: scripts/benchmark.sh [arguments of ulna-bench]
#
# ulna gets two cores (or ULNA_CORES), the load and the database share the
# others. They need many more, or they would be measured instead of ulna.
set -euo pipefail
cd "$(dirname "$0")/.."

users=10000
secret=benchmark-only-secret
name=ulna-benchmark-$$
dir=$(mktemp -d)
cleanup() {
  status=$?
  if [ -n "${servers:-}" ]; then kill "${servers[@]}" 2>/dev/null || true; fi
  if [ $status -ne 0 ]; then grep -hE " (WARN|ERROR) " "$dir"/*.log | tail >&2 || true; fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap cleanup EXIT

cargo build -q --release --locked -p ulna-server -p ulna-bench
ulna=$PWD/target/release/ulna

# Logical CPUs of the cores that ulna gets, and of the others.
cores=${ULNA_CORES:-2}
cpus() { lscpu -p=CPU,CORE | awk -F, -v cores="$cores" "!/^#/ && \$2 $1 cores { print \$1 }" | paste -sd,; }
own=$(cpus '<')
others=$(cpus '>=')
if [ -z "$own" ] || [ -z "$others" ]; then echo "too few cores" >&2; exit 1; fi
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

certificate() { # file, name, usage
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$2" \
    -addext "subjectAltName=DNS:$2" -addext basicConstraints=critical,CA:FALSE -addext "extendedKeyUsage=$3" \
    -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -keyout "$dir/$1.key" -out "$dir/$1.pem" 2>/dev/null
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=benchmark \
  -addext keyUsage=critical,keyCertSign -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
certificate server radius.example.com serverAuth
certificate client device.example.com clientAuth

# On the network of the host: the proxy of rootless containers would be measured, too.
db_port=$(free_port)
podman run -d --name "$name" --network host --tmpfs /var/lib/postgresql -e POSTGRES_PASSWORD=admin \
  docker.io/library/postgres:18 taskset -c "$others" docker-entrypoint.sh postgres \
  -c listen_addresses=127.0.0.1 -c port="$db_port" >/dev/null
psql() { podman exec -i "$name" psql -qX -v ON_ERROR_STOP=1 -U postgres -p "$db_port" "$@"; }
for _ in $(seq 300); do
  if podman exec "$name" pg_isready -q -h 127.0.0.1 -p "$db_port" 2>/dev/null; then break; fi
  sleep 0.1
done
psql -c "CREATE ROLE ulna LOGIN PASSWORD 'read-only'" -c 'CREATE DATABASE radius'
echo "postgres://postgres:admin@127.0.0.1:$db_port/radius" >"$dir/admin-url"
echo "postgres://ulna:read-only@127.0.0.1:$db_port/radius" >"$dir/url"
"$ulna" database migrate --url-file "$dir/admin-url" >/dev/null
psql -d radius -v argon2="$(echo wonderland | "$ulna" hash-password)" \
  -v nt="$(echo wonderland | "$ulna" hash-password --nt)" -v last=$((users - 1)) <<'SQL'
GRANT SELECT ON ulna_users, ulna_devices TO ulna;
INSERT INTO ulna_users (name, password) SELECT 'clear-' || i, 'wonderland' FROM generate_series(0, :last) i;
INSERT INTO ulna_users (name, nt_hash) SELECT 'nt-' || i, :'nt' FROM generate_series(0, :last) i;
INSERT INTO ulna_users (name, password_hash) SELECT 'argon2-' || i, :'argon2' FROM generate_series(0, :last) i;
VACUUM ANALYZE ulna_users;
SQL

# A server for each method: it begins with the first that it offers, and asking
# for another would cost a round trip.
servers=()
arguments=()
for method in md5 peap tls ttls; do
  port=$(free_port)
  radsec_port=$(free_port)
  {
    printf '[server]\nlisten = ["127.0.0.1:%s"]\n' "$port"
    printf '[[clients]]\nname = "bench"\naddress = "127.0.0.1"\nsecret = "%s"\n' "$secret"
    printf '[radsec]\nlisten = ["127.0.0.1:%s"]\ncertificate_file = "server.pem"\n' "$radsec_port"
    printf 'private_key_file = "server.key"\nclient_ca_file = "ca.pem"\n'
    printf '[[radsec.clients]]\nname = "bench-radsec"\ncertificate_name = "device.example.com"\n'
    printf '[database]\nurl_file = "url"\n[eap]\nmethods = ["%s"]\n' "$method"
    if [ $method != md5 ]; then printf 'certificate_file = "server.pem"\nprivate_key_file = "server.key"\n'; fi
    if [ $method = tls ]; then printf '[eap.tls]\nclient_ca_file = "ca.pem"\n'; fi
  } >"$dir/$method.toml"
  taskset -c "$own" "$ulna" --config "$dir/$method.toml" 2>"$dir/$method.log" &
  servers+=($!)
  arguments+=(--server "$method,127.0.0.1:$port,127.0.0.1:$radsec_port,$!")
  for _ in $(seq 100); do if grep -q 'database ready' "$dir/$method.log"; then break; fi; sleep 0.1; done
  grep -q 'database ready' "$dir/$method.log"
done

group=$(podman inspect -f '{{.State.CgroupPath}}' "$name")
echo "$(lscpu | sed -n 's/^Model name: *//p'); ulna on $cores cores (CPUs $own); load and PostgreSQL on CPUs $others"
taskset -c "$others" target/release/ulna-bench "${arguments[@]}" --secret "$secret" \
  --certificates "$dir" --users "$users" --database-cpu "/sys/fs/cgroup$group/cpu.stat" "$@"
