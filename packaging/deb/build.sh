#!/usr/bin/env bash
# Makes target/ulna_VERSION_ARCHITECTURE.deb from the images that `mise run image`
# makes: they have the programs for Debian 13.
# Usage: packaging/deb/build.sh [VERSION]
set -euo pipefail
cd "$(dirname "$0")/../.."

version=${1:-$(cat packaging/deb/VERSION)}
mkdir -p target
root=$(mktemp -d "$PWD/target/root.XXXXXX")
containers=()
trap 'podman rm "${containers[@]}" >/dev/null 2>&1 || true; rm -rf "$root"' EXIT

cp -r packaging/deb/root/. "$root/"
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
take ulna-admin /usr/local/bin/ulna-admin:usr/bin/ulna-admin /usr/share/ulna-admin:usr/share/ulna-admin

for unit in ulna ulna-api ulna-admin; do
  sed 's|/usr/local/bin/|/usr/bin/|' "packaging/systemd/$unit.service" >"$root/usr/lib/systemd/system/$unit.service"
  cp "packaging/systemd/$unit.sysusers" "$root/usr/lib/sysusers.d/$unit.conf"
done
cp config/*.example.toml "$root/usr/share/doc/ulna/"
cp docs/guide/one-machine.md "$root/usr/share/doc/ulna/README.md"
cp LICENSE "$root/usr/share/doc/ulna/copyright"

architecture=$(podman image inspect -f '{{.Architecture}}' localhost/ulna:test)
sed -i "s/@VERSION@/$version/; s/@ARCHITECTURE@/$architecture/" "$root/DEBIAN/control"
chmod -R u=rwX,go=rX "$root"
chmod 755 "$root"/DEBIAN/{postinst,prerm,postrm} "$root"/usr/sbin/* "$root"/usr/bin/*
deb=target/ulna_${version}_$architecture.deb
dpkg-deb --root-owner-group --build "$root" "$deb" >/dev/null
echo "$deb"
