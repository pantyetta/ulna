#!/usr/bin/env bash
# Makes target/ulna_VERSION_ARCHITECTURE.deb from the images that `mise run image`
# makes in the repositories of ulna and ulna-admin: they have the programs for
# Debian 13.
# Usage: scripts/build.sh [VERSION]
set -euo pipefail
cd "$(dirname "$0")/.."

version=${1:-$(cat VERSION)}
ulna=${ULNA_SOURCE:-../radius}
admin=${ULNA_ADMIN_SOURCE:-../ulna-admin}
mkdir -p target
root=$(mktemp -d "$PWD/target/root.XXXXXX")
containers=()
trap 'podman rm "${containers[@]}" >/dev/null 2>&1 || true; rm -rf "$root"' EXIT

cp -r package/. "$root/"
mkdir -p "$root"/usr/{bin,lib/sysusers.d,share/doc/ulna}
take() { # image, paths...
  local container path
  container=$(podman create "localhost/$1:test"); shift
  containers+=("$container")
  for path in "$@"; do
    mkdir -p "$root/$(dirname "${path#*:}")"
    podman cp "$container:${path%%:*}" "$root/${path#*:}"
  done
}
take ulna /usr/local/bin/ulna:usr/bin/ulna /usr/share/doc/ulna/.:usr/share/doc/ulna
take ulna-api /usr/local/bin/ulna-api:usr/bin/ulna-api
take ulna-admin /usr/local/bin/ulna-admin:usr/bin/ulna-admin \
  /usr/share/ulna-admin:usr/share/ulna-admin /usr/share/doc/ulna-admin:usr/share/doc/ulna-admin

unit() { # directory, name
  sed 's|/usr/local/bin/|/usr/bin/|' "$1/packaging/systemd/$2.service" >"$root/usr/lib/systemd/system/$2.service"
  cp "$1/packaging/systemd/$2.sysusers" "$root/usr/lib/sysusers.d/$2.conf"
}
unit "$ulna" ulna
unit "$ulna" ulna-api
unit "$admin" ulna-admin
cp "$ulna"/config/*.example.toml "$admin/config/ulna-admin.example.toml" README.md "$root/usr/share/doc/ulna/"
cp LICENSE "$root/usr/share/doc/ulna/copyright"

architecture=$(podman image inspect -f '{{.Architecture}}' localhost/ulna:test)
sed -i "s/@VERSION@/$version/; s/@ARCHITECTURE@/$architecture/" "$root/DEBIAN/control"
chmod -R u=rwX,go=rX "$root"
chmod 755 "$root"/DEBIAN/{postinst,prerm,postrm} "$root"/usr/sbin/* "$root"/usr/bin/*
deb=target/ulna_${version}_$architecture.deb
dpkg-deb --root-owner-group --build "$root" "$deb" >/dev/null
echo "$deb"
