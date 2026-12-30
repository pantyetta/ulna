#!/usr/bin/env bash
# Measures ulna with its users in PostgreSQL, in a container.
# Usage: scripts/benchmark.sh [arguments of ulna-bench]     about a minute
#        scripts/benchmark.sh all [arguments of ulna-bench] about six: 1, 2
#                                             and 4 cores, with UDP and RadSec
#
# With ULNA_OTLP=http://127.0.0.1:4317 ulna sends its telemetry there: to look at
# it under load, and to see what it costs.
#
# Certificates have ECDSA P-384 keys, or others with ULNA_KEY=p256 or rsa.
#
# ulna gets two cores (or ULNA_CORES), the load and the database share the
# others. They need many more, or they would be measured instead of ulna.
set -euo pipefail
cd "$(dirname "$0")/.."

cores_list=${ULNA_CORES:-2}
transports=
if [ "${1:-}" = all ]; then
  shift
  cores_list=${ULNA_CORES:-1 2 4}
  transports='udp radsec'
  # ulna keeps replies for ten seconds, so its memory grows for that long.
  set -- --rounds 1 --seconds 12 "$@"
fi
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

# Logical CPUs whose core has a number `$1` (< or >=) `$2`.
cpus() { lscpu -p=CPU,CORE | awk -F, "!/^#/ && \$2 $1 $2 { print \$1 }" | paste -sd,; }
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

case ${ULNA_KEY:-p384} in
  p256) key=(-newkey ec -pkeyopt ec_paramgen_curve:P-256) ;;
  p384) key=(-newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384) ;;
  rsa) key=(-newkey rsa:2048) ;;
  *) echo "ULNA_KEY must be p256, p384 or rsa" >&2; exit 2 ;;
esac
certificate() { # file, name, usage
  openssl req -x509 "${key[@]}" -nodes -days 2 -subj "/CN=$2" \
    -addext "subjectAltName=DNS:$2" -addext basicConstraints=critical,CA:FALSE -addext "extendedKeyUsage=$3" \
    -CA "$dir/ca.pem" -CAkey "$dir/ca.key" -keyout "$dir/$1.key" -out "$dir/$1.pem" 2>/dev/null
}
openssl req -x509 "${key[@]}" -nodes -days 2 -subj /CN=benchmark \
  -addext keyUsage=critical,keyCertSign -keyout "$dir/ca.key" -out "$dir/ca.pem" 2>/dev/null
certificate server radius.example.com serverAuth
certificate client device.example.com clientAuth

# On the network of the host: the proxy of rootless containers would be measured, too.
db_port=$(free_port)
podman run -d --name "$name" --network host --tmpfs /var/lib/postgresql -e POSTGRES_PASSWORD=admin \
  docker.io/library/postgres:18 docker-entrypoint.sh postgres \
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

# A server for each of the scenarios of ulna-bench.
start_servers() { # CPUs
  servers=()
  arguments=()
  for server_name in md5 peap tls ttls-mschapv2 ttls-pap; do
    method=${server_name%-*}
    port=$(free_port)
    radsec_port=$(free_port)
    local file=$dir/$server_name
    {
      printf '[server]\nlisten = ["127.0.0.1:%s"]\n' "$port"
      printf '[[clients]]\nname = "bench"\naddress = "127.0.0.1"\nsecret = "%s"\n' "$secret"
      printf '[radsec]\nlisten = ["127.0.0.1:%s"]\ncertificate_file = "server.pem"\n' "$radsec_port"
      printf 'private_key_file = "server.key"\nclient_ca_file = "ca.pem"\n'
      printf '[[radsec.clients]]\nname = "bench-radsec"\ncertificate_name = "device.example.com"\n'
      if [ -n "${ULNA_OTLP:-}" ]; then printf '[telemetry]\notlp_endpoint = "%s"\n' "$ULNA_OTLP"; fi
      printf '[database]\nurl_file = "url"\n[eap]\nmethods = ["%s"]\n' "$method"
      if [ "$method" != md5 ]; then printf 'certificate_file = "server.pem"\nprivate_key_file = "server.key"\n'; fi
      if [ "$method" = tls ]; then printf '[eap.tls]\nclient_ca_file = "ca.pem"\n'; fi
    } >"$file.toml"
    OTEL_METRIC_EXPORT_INTERVAL=5000 taskset -c "$1" "$ulna" --config "$file.toml" 2>"$file.log" &
    servers+=($!)
    arguments+=(--server "$server_name,127.0.0.1:$port,127.0.0.1:$radsec_port,$!")
    for _ in $(seq 100); do if grep -q 'database ready' "$file.log"; then break; fi; sleep 0.1; done
    grep -q 'database ready' "$file.log"
  done
}

stop_servers() {
  kill "${servers[@]}"
  wait "${servers[@]}" || true
  servers=()
}

group=$(podman inspect -f '{{.State.CgroupPath}}' "$name")

# The processes of PostgreSQL, and those that they start later.
move_database() { # CPUs
  local pid
  # shellcheck disable=SC2046 # one for each file
  for pid in $(cat "/sys/fs/cgroup$group/cgroup.procs" $(find "/sys/fs/cgroup$group" -mindepth 2 -name cgroup.procs)); do
    taskset -apc "$1" "$pid" >/dev/null 2>&1 || true
  done
}

measure() { # cores, transport or nothing, arguments of ulna-bench
  local cores=$1 transport=$2 own others
  shift 2
  own=$(cpus '<' "$cores")
  others=$(cpus '>=' "$cores")
  if [ -z "$own" ] || [ -z "$others" ]; then echo "too few cores" >&2; exit 1; fi
  move_database "$others"
  start_servers "$own"
  echo "ulna on $cores cores (CPUs $own); load and PostgreSQL on CPUs $others"
  taskset -c "$others" target/release/ulna-bench "${arguments[@]}" --secret "$secret" --certificates "$dir" \
    --users "$users" --database-cpu "/sys/fs/cgroup$group/cpu.stat" --summary "$dir/summary" \
    ${transport:+--transport "$transport"} "$@"
  echo
  awk -v cores="$cores" -v transport="$transport" -v cpus="$(tr , '\n' <<<"$own" | wc -l)" \
    '{ print cores "\t" transport "\t" cpus "\t" $0 }' "$dir/summary" >>"$dir/all"
  stop_servers
}

# For each transport what was reached, and the memory that it took.
tables() {
  awk -F'\t' '
    function table(title, value, t,   c, m) {
      print "\n" name[t] ", " title "\n"
      printf "| method |"; for (c = 1; c <= counts; c++) printf " %s cores |", count[c]
      printf "\n|---|"; for (c = 1; c <= counts; c++) printf "---|"; print ""
      for (m = 1; m <= methods; m++) {
        printf "| %s |", method[m]
        for (c = 1; c <= counts; c++) printf " %s |", value[t, count[c], method[m]]
        print ""
      }
    }
    BEGIN { name["udp"] = "RADIUS (UDP)"; name["radsec"] = "RadSec" }
    {
      if (!($4 in seen)) { seen[$4]; method[++methods] = $4 }
      if (!($1 in known)) { known[$1]; count[++counts] = $1 }
      # Then the load came to its end before ulna did.
      rate[$2, $1, $4] = ($8 < 0.9 * $3 ? ">" : "") $6
      memory[$2, $1, $4] = $7
    }
    END {
      split("udp radsec", order, " ")
      for (i = 1; i <= 2; i++) {
        table("logins per second (> if ulna still had CPU time left)", rate, order[i])
        table("most memory of ulna in MB", memory, order[i])
      }
    }
  ' "$dir/all"
}

lscpu | sed -n 's/^Model name: *//p'
for cores in $cores_list; do
  if [ -z "$transports" ]; then measure "$cores" '' "$@"; fi
  for transport in $transports; do measure "$cores" "$transport" "$@"; done
done
if [ -n "$transports" ]; then tables; fi
