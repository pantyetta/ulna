#!/usr/bin/env bash
# Runs ulna, ulna-api, ulna-admin and PostgreSQL on this computer, to look around,
# with Vector, VictoriaMetrics, VictoriaLogs, VictoriaTraces and Perses to watch them.
# Only this computer can reach them. Stopping throws everything away.
#
#   scripts/demo.sh start
#   scripts/demo.sh login USER PASSWORD   as a switch would ask; needs radclient
#   scripts/demo.sh links                 where to watch
#   scripts/demo.sh stop
set -euo pipefail
cd "$(dirname "$0")/.."

ulna=${ULNA_IMAGE:-localhost/ulna:test}
api=${ULNA_API_IMAGE:-localhost/ulna-api:test}
admin=${ULNA_ADMIN_IMAGE:-localhost/ulna-admin:test}
port=${PORT:-3000}
url=http://localhost:$port
dir=$PWD/target/demo
secret=demo-secret-for-this-computer
db=postgres://postgres:demo@127.0.0.1:15432

stop() {
  podman rm -f -t 5 ulna-demo-{admin,api,radius,db,vector,metrics,logs,traces,perses} >/dev/null 2>&1 || true
  rm -rf "$dir"
}
wait_for() { for _ in $(seq 100); do if "$@" >/dev/null 2>&1; then return; fi; sleep 0.2; done; echo "gave up: $*" >&2; return 1; }
# Metrics every 10 seconds, not every minute: nobody wants to wait here.
run() {
  podman run -d --name "$1" --network host --read-only --cap-drop all -v "$2:$3:ro" \
    -e OTEL_METRIC_EXPORT_INTERVAL=10000 "$4" >/dev/null
}
# Name, port, image, arguments...
victoria() {
  local name=$1 port=$2 image=$3; shift 3
  podman run -d --name "ulna-demo-$name" --network host --read-only --cap-drop all --tmpfs /data \
    "docker.io/victoriametrics/$image" -storageDataPath=/data -httpListenAddr="127.0.0.1:$port" "$@" >/dev/null
  wait_for curl -fsS "http://127.0.0.1:$port/health"
}

links() {
  echo "dashboard: http://127.0.0.1:8090/projects/ulna/dashboards/overview"
  echo "metrics:   http://127.0.0.1:8428/vmui/"
  echo "logs:      http://127.0.0.1:9428/select/vmui/"
  echo "traces:    http://127.0.0.1:10428/select/vmui/"
}

observe() {
  victoria metrics 8428 victoria-metrics:v1.159.0 -vmui.defaultTimezone=Local -search.latencyOffset=5s \
    -opentelemetry.usePrometheusNaming -opentelemetry.promoteScopeMetadata=false
  victoria logs 9428 victoria-logs:v1.57.0
  victoria traces 10428 victoria-traces:v0.13.0 -search.latencyOffset=5s
  podman run -d --name ulna-demo-vector --network host --read-only --cap-drop all --tmpfs /var/lib/vector \
    -v "$PWD/config/observability/vector.yaml:/etc/vector/vector.yaml:ro" \
    docker.io/timberio/vector:0.64.0-distroless-static >/dev/null
  # It unpacks its plugins when it starts.
  podman run -d --name ulna-demo-perses --network host --read-only --cap-drop all \
    --tmpfs /perses:mode=1777 --tmpfs /etc/perses/plugins:mode=1777 --tmpfs /tmp \
    -v "$PWD/config/observability/perses/config.yaml:/etc/perses/config.yaml:ro" \
    -v "$PWD/config/observability/perses/provisioning:/etc/perses/provisioning:ro" \
    docker.io/persesdev/perses:v0.55.2 --config=/etc/perses/config.yaml --web.listen-address=127.0.0.1:8090 >/dev/null
  wait_for curl -fsS http://127.0.0.1:8090/api/v1/projects/ulna/dashboards/overview
}

start() {
  if podman container exists ulna-demo-db; then echo "it runs already: scripts/demo.sh stop" >&2; exit 1; fi
  trap 'echo "it did not start" >&2; for c in radius api admin vector perses; do podman logs --tail 5 ulna-demo-$c >&2 2>&1 || true; done; stop' ERR
  mkdir -p "$dir"/{ulna,api,admin}
  podman run -d --name ulna-demo-db --network host --tmpfs /var/lib/postgresql -e POSTGRES_PASSWORD=demo \
    docker.io/library/postgres:18 -c listen_addresses=127.0.0.1 -c port=15432 >/dev/null
  wait_for podman exec ulna-demo-db pg_isready -q -h 127.0.0.1 -p 15432
  podman exec ulna-demo-db psql -qX -U postgres -p 15432 -c 'CREATE DATABASE radius' -c 'CREATE DATABASE ulna_admin'

  openssl rand -base64 32 | tee "$dir/ulna/key" >"$dir/api/key"
  echo "$db/radius" | tee "$dir/ulna/url" >"$dir/api/url"
  local token password watch='[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"'
  token=ulna_$(openssl rand -hex 32)
  password=$(openssl rand -hex 8)
  echo "$token" >"$dir/admin/token"
  cat >"$dir/ulna/ulna.toml" <<EOF
[server]
listen = ["127.0.0.1:1812"]
[database]
url_file = "url"
clients_key_file = "key"
[accounting]
listen = ["127.0.0.1:1813"]
keep_days = 1
$watch
EOF
  cat >"$dir/api/ulna-api.toml" <<EOF
[server]
listen = "127.0.0.1:18080"
[database]
url_file = "url"
clients_key_file = "key"
[[tokens]]
name = "ulna-admin"
sha256 = "$(printf %s "$token" | sha256sum | cut -d' ' -f1)"
$watch
EOF
  cat >"$dir/admin/ulna-admin.toml" <<EOF
[server]
listen = "127.0.0.1:$port"
public_url = "$url"
web_directory = "/usr/share/ulna-admin/web"
[database]
url = "$db/ulna_admin"
[ulna_api]
url = "http://127.0.0.1:18080"
token_file = "token"
$watch
EOF
  chmod -R a+rX "$dir"
  podman run --rm --network host -v "$dir/ulna:/etc/ulna:ro" "$ulna" database migrate --url-file /etc/ulna/url >/dev/null
  local once=(podman run --rm -i --network host -v "$dir/admin:/etc/ulna-admin:ro" "$admin")
  "${once[@]}" database migrate >/dev/null
  echo "$password" | "${once[@]}" administrator add admin >/dev/null
  observe
  run ulna-demo-radius "$dir/ulna" /etc/ulna "$ulna"
  run ulna-demo-api "$dir/api" /etc/ulna-api "$api"
  run ulna-demo-admin "$dir/admin" /etc/ulna-admin "$admin"
  wait_for curl -fsS "$url/ready"

  # Something to look at, entered as a person would.
  local post=(curl -fsS -o /dev/null -H "Origin: $url" -b "$dir/cookies" -c "$dir/cookies" --json)
  "${post[@]}" "{\"name\": \"admin\", \"password\": \"$password\"}" "$url/api/login"
  "${post[@]}" "{\"name\": \"demo-switch\", \"address\": \"127.0.0.1\", \"secret\": \"$secret\"}" "$url/api/clients"
  "${post[@]}" '{"name": "alice", "password": "wonderland", "vlan": 10}' "$url/api/users"
  "${post[@]}" '{"name": "bob", "password": "builder", "storage": "nt_hash"}' "$url/api/users"
  "${post[@]}" '{"mac": "02:00:00:00:00:01", "vlan": 30}' "$url/api/devices"
  curl -fsS -H "Origin: $url" -b "$dir/cookies" -X POST "$url/api/logout"
  rm "$dir/cookies"
  echo "$url  name: admin  password: $password"
  links
}

login() {
  local yes user=${1:?a user} password=${2:?a password}
  # In quotes for radclient.
  user=${user//\\/\\\\} password=${password//\\/\\\\}
  user=${user//\"/\\\"} password=${password//\"/\\\"}
  local who="User-Name = \"$user\", NAS-Identifier = \"demo-switch\", Calling-Station-Id = \"02-00-00-00-00-99\""
  echo "$who, User-Password = \"$password\", Message-Authenticator = 0x00" |
    radclient -x -r 1 -t 3 127.0.0.1:1812 auth "$secret" >"$dir/answer" && yes=1 || yes=0
  sed -n '/^Received/,$p' "$dir/answer"
  # A switch reports a connection only after the answer was yes.
  if [ $yes = 1 ]; then
    echo "$who, Acct-Status-Type = Start, Acct-Session-Id = \"$(openssl rand -hex 4)\", Framed-IP-Address = 192.0.2.50" |
      radclient -q -r 1 -t 3 127.0.0.1:1813 acct "$secret"
  fi
}

case ${1:-} in
  start) start ;;
  links) links ;;
  stop) stop ;;
  login) shift; login "$@" ;;
  *) sed -n '2,10s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
