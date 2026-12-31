#!/usr/bin/env bash
# Installs the package in a container with systemd and uses it as an
# administrator, a switch and a PC would.
set -euo pipefail
cd "$(dirname "$0")/../.."

name=ulna-deb-test-$$
# An older and a newer package with the same content.
logs=target/test-deb
mkdir -p $logs
packaging/deb/build.sh 0.0.1 >$logs/old & jobs=($!)
packaging/deb/build.sh 0.0.2 >$logs/new & jobs+=($!)
podman build -q -f packaging/test/Containerfile.deb -t localhost/ulna-deb-test packaging/test >$logs/image.log 2>&1 & jobs+=($!)
for job in "${jobs[@]}"; do wait "$job"; done
old=$(cat $logs/old) new=$(cat $logs/new)

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    podman exec "$name" journalctl --no-pager -o short -u 'ulna*' 2>&1 | tail -40 >&2 || true
  fi
  podman rm -f -t 0 "$name" >/dev/null 2>&1 || true
  rm -f "$old" "$new"
}
trap cleanup EXIT

inside() { podman exec -i "$name" "$@"; }
step() { echo "- $*"; }
retry() { for _ in $(seq 100); do if "$@" >/dev/null 2>&1; then return; fi; sleep 0.2; done; echo "timed out: $*" >&2; "$@"; }
same() { [ "$1" = "$2" ] || { echo "expected '$2', got '$1' (line ${BASH_LINENO[0]})" >&2; return 1; }; }
fails() { if "$@" >/dev/null 2>&1; then echo "should have failed: $*" >&2; return 1; fi; }
booted() { inside sh -c '[ "$(systemctl is-system-running)" = running ]'; }
healthy() {
  retry booted
  same "$(inside systemctl list-units --failed --plain --no-legend)" ""
  for service in postgresql ulna ulna-api ulna-admin ulna-setup.timer; do inside systemctl is-active -q $service; done
}

# As in an unprivileged LXC, root is nobody outside. SYS_ADMIN, inside the user
# namespace, lets systemd apply its sandboxing: what "nesting" does in an LXC.
podman run -d --name "$name" --hostname radius-1 --systemd always --cap-add SYS_ADMIN localhost/ulna-deb-test >/dev/null
retry booted
podman cp "$old" "$name:/old.deb"
podman cp "$new" "$name:/new.deb"

step install
inside apt-get install -y ./old.deb >$logs/install.log 2>&1 || { cat $logs/install.log >&2; exit 1; }
healthy
address=$(inside hostname -I | cut -d' ' -f1)
grep -q "https://$address:8443" $logs/install.log
password=$(inside cat /var/lib/ulna-setup/initial-password)
grep -q "first login: *admin, .*/initial-password" $logs/install.log
fails grep -q "$password" $logs/install.log
fails inside runuser -u ulna-admin -- cat /var/lib/ulna-setup/initial-password

step "log in to the pages, add a switch, a user and a device"
site=$address
call() { # method, path, body
  inside curl -sS --fail-with-body --cacert /var/lib/ulna-setup/ca.pem -b /cookies -c /cookies -H "Origin: https://$site:8443" \
    --resolve "$site:8443:127.0.0.1" -X "$1" ${3:+--json "$3"} "https://$site:8443$2"
}
inside ulna-setup administrator second <<<correct-horse-battery >/dev/null
login() { call POST /api/login "{\"name\": \"admin\", \"password\": \"$password\"}" >/dev/null; }
login
call POST /api/clients '{"name": "switch", "address": "127.0.0.1", "secret": "a-secret-for-the-test", "mac_authentication": true}' >/dev/null
call POST /api/users '{"name": "alice", "password": "wonderland", "vlan": 10}' >/dev/null
call POST /api/users '{"name": "bob", "password": "builder"}' >/dev/null
call POST /api/devices '{"mac": "02:00:00:00:00:01", "vlan": 30}' >/dev/null

pap() { inside radclient -x -r 1 -t 3 127.0.0.1:1812 auth a-secret-for-the-test <<<"User-Name = \"$1\", User-Password = \"$2\", Message-Authenticator = 0x00"; }
wifi() { # user, password, method, server name
  inside sh -c 'cat >/pc.conf; eapol_test -c /pc.conf -a 127.0.0.1 -s a-secret-for-the-test -t 5' <<EOF
network={
  key_mgmt=WPA-EAP
  eap=$3
  identity="$1"
  anonymous_identity="anonymous"
  password="$2"
  phase2="auth=$([ "$3" = TTLS ] && echo PAP || echo MSCHAPV2)"
  ca_cert="/var/lib/ulna-setup/ca.pem"
  domain_match="$4"
}
EOF
}
works() {
  retry pap alice wonderland
  fails pap alice wrong
  # Any user, with any method.
  wifi alice wonderland PEAP "$1" >/dev/null
  wifi alice wonderland TTLS "$1" >/dev/null
  wifi bob builder PEAP "$1" >/dev/null
  fails wifi bob builder PEAP another.example.com
}
step "authenticate: PAP, EAP-TTLS, PEAP, MAC"
works radius-1
pap alice wonderland | grep 'Tunnel-Private-Group-Id.*"10"' >/dev/null
inside radclient -r 1 -t 3 127.0.0.1:1812 auth a-secret-for-the-test \
  <<<'User-Name = "020000000001", User-Password = "020000000001", Calling-Station-Id = "02-00-00-00-00-01", Service-Type = Call-Check, Message-Authenticator = 0x00' >/dev/null

step "record a connection from beginning to end"
for what in Start Interim-Update Stop; do
  inside radclient -r 1 -t 3 127.0.0.1:1813 acct a-secret-for-the-test \
    <<<"User-Name = \"alice\", Acct-Session-Id = \"1\", Acct-Status-Type = $what, Acct-Session-Time = 5" >/dev/null
done
sql() { inside runuser -u postgres -- psql -qXAt -d "$1" -c "$2"; }
same "$(sql radius 'SELECT count(*) FROM ulna_sessions WHERE stopped_at IS NOT NULL')" 1

step "each service reaches only what is its own"
for pair in ulna:ulna-api ulna:ulna-admin ulna-api:ulna-admin ulna-admin:ulna ulna-admin:ulna-api; do
  fails inside runuser -u "${pair%:*}" -- ls "/etc/${pair#*:}"
done
as() { inside runuser -u "$1" -- psql -qXAt -h /run/postgresql -d "$2" -c "$3"; }
fails as ulna radius 'DELETE FROM ulna_users'
fails as ulna ulna-admin 'SELECT 1'
fails as ulna-api ulna-admin 'SELECT 1'
fails as ulna-admin radius 'SELECT 1'
fails inside runuser -u nobody -- psql -h /run/postgresql -d radius -c 'SELECT 1'
fails inside runuser -u ulna -- cat /var/lib/ulna-setup/ca.key
listening=$(inside sh -c 'cat /proc/net/tcp /proc/net/udp' | awk '$2 ~ /^00000000:/ && ($4 == "0A" || $4 == "07") {print $2}' | sort -u | xargs)
# Only 1812, 1813 and 8443 can be reached from outside.
same "$listening" "00000000:0714 00000000:0715 00000000:20FB"

step "start again"
podman restart -t 30 "$name" >/dev/null
healthy
works radius-1
login

step "update: keeps the data and what was changed in the configuration"
inside sh -c 'echo "# changed by hand" >>/etc/ulna/ulna.toml'
before=$(inside sh -c 'sha256sum /etc/ulna*/*.* /etc/ulna*/secrets/* /var/lib/ulna-setup/ca.*')
inside apt-get install -y ./new.deb >$logs/update.log 2>&1 || { cat $logs/update.log >&2; exit 1; }
healthy
same "$(inside sh -c 'sha256sum /etc/ulna*/*.* /etc/ulna*/secrets/* /var/lib/ulna-setup/ca.*')" "$before"
works radius-1
login
same "$(inside sh -c 'ls /var/backups/ulna | cut -d- -f1,2 | xargs')" "radius-0.0.1 ulna-admin"
inside sh -c 'runuser -u postgres -- createdb restored && cat /var/backups/ulna/radius-*.dump | runuser -u postgres -- pg_restore -d restored'
same "$(sql restored 'SELECT count(*) FROM ulna_users')" 2

step "another name, with certificates for it"
fails inside ulna-setup name 'x"y'
inside ulna-setup name radius.example.com >/dev/null
site=radius.example.com
retry login
works radius.example.com

step "renew certificates that end soon, but not those of the administrator"
serial() { inside openssl x509 -in "$1" -noout -serial; }
soon() { # directory, name, days
  inside sh -c "cd /var/lib/ulna-setup && openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days $3 \
    -subj /CN=radius.example.com -addext subjectAltName=DNS:radius.example.com -addext basicConstraints=critical,CA:FALSE \
    $4 -keyout /tmp/key -out /tmp/pem 2>/dev/null && cat /tmp/key >/etc/$1/$2.key && cat /tmp/pem >/etc/$1/$2.pem"
}
soon ulna eap 20 '-CA ca.pem -CAkey ca.key'
soon ulna-admin admin 20 ''
eap=$(serial /etc/ulna/eap.pem) pages=$(serial /etc/ulna-admin/admin.pem)
inside systemctl start ulna-setup
fails same "$(serial /etc/ulna/eap.pem)" "$eap"
retry inside sh -c 'journalctl -u ulna --no-pager -o cat | grep -q "configuration reloaded"'
same "$(serial /etc/ulna-admin/admin.pem)" "$pages"
works radius.example.com

step "remove, and install again with the same data"
inside apt-get remove -y ulna >$logs/remove.log 2>&1
fails inside systemctl is-active -q ulna
inside apt-get install -y ./new.deb >$logs/again.log 2>&1 || { cat $logs/again.log >&2; exit 1; }
healthy
inside systemctl is-enabled -q ulna ulna-api ulna-admin ulna-setup.service ulna-setup.timer
inside apt-get purge -y ulna >$logs/remove.log 2>&1
fails inside systemctl is-active -q ulna
inside test -e /etc/ulna/secrets/database-key
inside apt-get install -y ./new.deb >$logs/again.log 2>&1 || { cat $logs/again.log >&2; exit 1; }
healthy
works radius.example.com

step "install while an image is built, and set up at the first start"
podman rm -f -t 0 "$name" >/dev/null
podman run --name "$name" --hostname radius-2 --systemd always --cap-add SYS_ADMIN -v "$PWD/$new:/new.deb:ro" \
  localhost/ulna-deb-test sh -c '[ -e /installed ] && exec /usr/lib/systemd/systemd
    apt-get install -y /new.deb && touch /installed' >$logs/image-install.log 2>&1
podman start "$name" >/dev/null
healthy
inside ulna-setup status | grep '^ulna: *active' >/dev/null
echo OK
