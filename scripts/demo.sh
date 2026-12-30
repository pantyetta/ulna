#!/usr/bin/env bash
# Runs ulna, ulna-api, ulna-admin and PostgreSQL on this computer, to look around,
# with Vector, VictoriaMetrics, VictoriaLogs, VictoriaTraces and Grafana to watch them.
# Only this computer can reach them. Stopping throws everything away.
#
#   scripts/demo.sh start
#   scripts/demo.sh login USER PASSWORD [METHOD]
#       as a switch would ask. METHOD: pap (the default; needs radclient), or as a
#       PC would on Wi-Fi (needs eapol_test): ttls, ttls-mschapv2, peap,
#       tls (a certificate, no password) and distrust (of the server's certificate)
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
  podman rm -f -t 5 ulna-demo-{admin,api,radius,db,vector,metrics,logs,traces,grafana} >/dev/null 2>&1 || true
  rm -rf "$dir"
}
wait_for() { for _ in $(seq 300); do if "$@" >/dev/null 2>&1; then return; fi; sleep 0.2; done; echo "gave up: $*" >&2; return 1; }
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
  echo "dashboard: http://127.0.0.1:8091/d/ulna-overview"
  echo "metrics:   http://127.0.0.1:8428/vmui/"
  echo "logs:      http://127.0.0.1:9428/select/vmui/"
  echo "traces:    http://127.0.0.1:10428/select/vmui/"
}

# A CA, and from it one certificate for ulna and one for a laptop.
certificates() {
  mkdir -p "$dir/device"
  local new=(openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30)
  "${new[@]}" -subj "/CN=ulna demo CA" -keyout "$dir/device/ca.key" -out "$dir/device/ca.pem" 2>/dev/null
  leaf() { # directory and name, subject, usage
    "${new[@]}" -subj "/CN=$2" -addext "subjectAltName=DNS:$2" -addext basicConstraints=critical,CA:FALSE \
      -addext "extendedKeyUsage=$3" -CA "$dir/device/ca.pem" -CAkey "$dir/device/ca.key" \
      -keyout "$dir/$1.key" -out "$dir/$1.pem" 2>/dev/null
  }
  leaf ulna/server radius.demo.example serverAuth
  leaf device/laptop laptop.demo.example clientAuth
  cp "$dir/device/ca.pem" "$dir/ulna/ca.pem"
}
eap='[eap]
methods = ["ttls", "peap", "tls"]
certificate_file = "server.pem"
private_key_file = "server.key"
[eap.tls]
client_ca_file = "ca.pem"'

observe() {
  victoria metrics 8428 victoria-metrics:v1.159.0 -vmui.defaultTimezone=Local -search.latencyOffset=5s \
    -opentelemetry.usePrometheusNaming -opentelemetry.promoteScopeMetadata=false
  victoria logs 9428 victoria-logs:v1.57.0
  victoria traces 10428 victoria-traces:v0.13.0 -search.latencyOffset=5s -insert.indexFlushInterval=2s
  podman run -d --name ulna-demo-vector --network host --read-only --cap-drop all --tmpfs /var/lib/vector \
    -v "$PWD/config/observability/vector.yaml:/etc/vector/vector.yaml:ro" \
    docker.io/timberio/vector:0.64.0-distroless-static >/dev/null
  # Downloads the plugin for VictoriaLogs when it starts. Without a login, because
  # only this computer can reach it.
  podman run -d --name ulna-demo-grafana --network host --read-only --cap-drop all \
    --tmpfs /var/lib/grafana:mode=1777 --tmpfs /tmp \
    -e GF_SERVER_HTTP_ADDR=127.0.0.1 -e GF_SERVER_HTTP_PORT=8091 \
    -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Admin -e GF_AUTH_DISABLE_LOGIN_FORM=true \
    -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false \
    -e GF_ANALYTICS_CHECK_FOR_PLUGIN_UPDATES=false -e GF_NEWS_NEWS_FEED_ENABLED=false \
    -e GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH=/etc/grafana/provisioning/dashboards/overview.json \
    -e GF_PLUGINS_PREINSTALL_SYNC=victoriametrics-logs-datasource@0.36.1 \
    -v "$PWD/config/observability/grafana/provisioning:/etc/grafana/provisioning:ro" \
    docker.io/grafana/grafana:13.4.1 >/dev/null
  wait_for curl -fsS http://127.0.0.1:8091/api/dashboards/uid/ulna-overview
}

start() {
  if podman container exists ulna-demo-db; then echo "it runs already: scripts/demo.sh stop" >&2; exit 1; fi
  # shellcheck disable=SC2154 # the loop in the trap sets it
  trap 'echo "it did not start" >&2; for c in radius api admin vector grafana; do podman logs --tail 5 ulna-demo-$c >&2 2>&1 || true; done; stop' ERR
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
$eap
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
  certificates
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
  # ulna looks for changes every few seconds, and does not answer an unknown switch.
  knows_switch() { podman logs ulna-demo-radius 2>&1 | grep -q 'read the clients in the database.*clients=1'; }
  wait_for knows_switch
  echo "$url  name: admin  password: $password"
  links
}

login() {
  local yes class="" name=${1:?a user} user password method=${3:-pap}
  password=${2:-}
  # In quotes for radclient.
  user=${name//\\/\\\\} user=${user//\"/\\\"}
  local who="NAS-Identifier = \"demo-switch\", Calling-Station-Id = \"02-00-00-00-00-99\""
  if [ "$method" = pap ]; then
    password=${password//\\/\\\\} password=${password//\"/\\\"}
    echo "$who, User-Name = \"$user\", User-Password = \"$password\", Message-Authenticator = 0x00" |
      radclient -x -r 1 -t 3 127.0.0.1:1812 auth "$secret" >"$dir/answer" && yes=1 || yes=0
    sed -n '/^Received/,$p' "$dir/answer"
  else
    device "$name" "$password" "$method" >"$dir/answer" && yes=1 || yes=0
    # The server's words about the name, which the switch only passes on.
    class=$(sed -n '/Attribute 25 (Class)/{n;s/.*Value: //p}' "$dir/answer" | tail -1)
    user=anonymous
    describe
  fi
  # A switch reports a connection only after the answer was yes.
  if [ $yes = 1 ]; then
    echo "$who, User-Name = \"$user\", Acct-Status-Type = Start, Acct-Session-Id = \"$(openssl rand -hex 4)\"" \
      ", Framed-IP-Address = 192.0.2.50${class:+, Class = 0x$class}" |
      radclient -q -r 1 -t 3 127.0.0.1:1813 acct "$secret"
  fi
}

# What a PC does. wpa_supplicant takes strings in hexadecimal, so nothing needs quotes.
device() {
  local inner="" ca=$dir/device/ca.pem
  hex() { printf %s "$1" | od -An -tx1 -v | tr -d ' \n'; }
  case $3 in
    ttls) inner='eap=TTLS phase2="auth=PAP"' ;;
    ttls-mschapv2) inner='eap=TTLS phase2="auth=MSCHAPV2"' ;;
    peap) inner='eap=PEAP phase2="auth=MSCHAPV2"' ;;
    tls) inner="eap=TLS client_cert=\"$dir/device/laptop.pem\" private_key=\"$dir/device/laptop.key\"" ;;
    distrust) inner='eap=TTLS phase2="auth=PAP"' ca=$dir/device/laptop.pem ;;
    *) echo "unknown method: $3" >&2; exit 2 ;;
  esac
  {
    echo 'network={'
    echo 'key_mgmt=WPA-EAP'
    echo 'phase1="tls_disable_tlsv1_3=0"'
    echo "ca_cert=\"$ca\""
    echo 'anonymous_identity="anonymous"'
    if [ "$3" = tls ]; then echo 'identity="anonymous"'; else
      echo "identity=$(hex "$1")"
      echo "password=\"$2\""
    fi
    printf '%s\n' "$inner" | sed 's/ \(phase2\|client_cert\|private_key\)=/\n\1=/g'
    echo '}'
  } >"$dir/device/network.conf"
  eapol_test -c "$dir/device/network.conf" -a 127.0.0.1 -s "$secret" -M 02:00:00:00:00:99 -t 5
}

describe() {
  echo "round trips: $(grep -c 'Received RADIUS message' "$dir/answer" || true)"
  sed -n 's/.*Using TLS version /TLS: /p' "$dir/answer" | tail -1
  grep -E 'TLS: Certificate verification failed|CTRL-EVENT-EAP-TLS-CERT-ERROR' "$dir/answer" | head -1 || true
  if grep -q 'code=2 (Access-Accept)' "$dir/answer"; then echo "Access-Accept"
  elif grep -q 'code=3 (Access-Reject)' "$dir/answer"; then echo "Access-Reject"
  else echo "the device gave up"; fi
  local vlan
  vlan=$(sed -n '/Attribute 81 (Tunnel-Private-Group-Id)/{n;s/.*Value: //p}' "$dir/answer" | tail -1)
  # In hexadecimal, after an octet for the tag.
  if [ -n "$vlan" ]; then echo "VLAN: $(sed 's/^00//;s/../\\x&/g' <<<"$vlan" | xargs -0 printf %b)"; fi
}

case ${1:-} in
  start) start ;;
  links) links ;;
  stop) stop ;;
  login) shift; login "$@" ;;
  *) sed -n '2,13s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
