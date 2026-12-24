#!/usr/bin/env bash
# Installs, updates and removes the Linux packages in throwaway containers. It needs Docker and the
# internet, and builds two made-up versions of its own, so nothing here is a release.
# Usage: scripts/try-packages.sh [IMAGE...]
set -euo pipefail
cd "$(dirname "$0")/.."

images=("$@")
[[ $# -gt 0 ]] || images=(debian:12 debian:13 ubuntu:22.04 ubuntu:24.04 ubuntu:26.04
  fedora:latest almalinux:8 almalinux:9 almalinux:10 opensuse/leap:15.6)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
arch=$(go env GOARCH)
for number in v0.0.1 v0.0.2; do
  folder=$work/besfort-$number-linux-$arch
  mkdir "$folder"
  CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.number=$number" -o "$folder/besfort" ./cmd/besfort
  cp LICENSE NOTICE THIRD_PARTY_NOTICES service/besfort.service "$folder/"
  go run ./scripts/pack "$folder" 1766600000
  rm -r "$folder"
done

# This part runs in the container.
cat > "$work/try.sh" <<'TRY'
set -eu
cd /files
stop() { echo "FAILED: $1" >&2; exit 1; }
# The commands of docs/linux-packages.md. There is no network here, so nothing else can get installed.
look() { rpm -V besfort-relay; }
purge() { :; }
if command -v apt-get >/dev/null; then
  put() { apt-get install -y ./besfort-"$1"-linux-*.deb; }
  back() { apt-get install -y --allow-downgrades ./besfort-"$1"-linux-*.deb; }
  drop() { apt-get remove -y besfort-relay; }
  look() { dpkg -V besfort-relay; }
  purge() { apt-get purge -y besfort-relay; }
elif command -v dnf >/dev/null; then
  put() { dnf install -y --disablerepo='*' ./besfort-"$1"-linux-*.rpm; }
  back() { dnf downgrade -y --disablerepo='*' ./besfort-"$1"-linux-*.rpm; }
  drop() { dnf remove -y --disablerepo='*' besfort-relay; }
else
  rm -f /etc/zypp/repos.d/* # without them zypper doesn't ask the internet
  put() { zypper --non-interactive --no-refresh install --allow-unsigned-rpm ./besfort-"$1"-linux-*.rpm; }
  back() { zypper --non-interactive --no-refresh install --oldpackage --allow-unsigned-rpm ./besfort-"$1"-linux-*.rpm; }
  drop() { zypper --non-interactive --no-refresh remove besfort-relay; }
fi
said() { besfort --version | grep -q "^besfort $1 (" || stop "besfort --version: $(besfort --version)"; }

# There is no systemd in a container. This one writes down what the package asks of it.
mkdir -p /run/systemd/system
printf '#!/bin/sh\necho "$*" >> /files/asked\n' > /usr/bin/systemctl
chmod 755 /usr/bin/systemctl
: > asked
# Red Hat's systems call it on their own, too, so more lines are fine.
quiet() { grep -qx 'try-restart besfort.service' asked && ! grep -qE '^(start|restart|stop|enable|disable)' asked; }

put v0.0.1 > out 2>&1 || { cat out; stop "install"; }
quiet || { cat asked; stop "the first install must start nothing"; }
said v0.0.1
[ "$(readlink -f "$(command -v besfort)")" = /usr/bin/besfort ] || stop "another place: $(command -v besfort)" # /usr/sbin is the same folder on Fedora
look || stop "the files are not as in the package"
getent passwd besfort | grep -q ':Besfort relay:.*nologin$' || stop "the user: $(getent passwd besfort)"
grep -q '^ExecStart=/usr/bin/besfort --config /etc/besfort/relay/config.json run$' /usr/lib/systemd/system/besfort.service || stop "the service"
! grep -q 'besfort-relay:' out || { cat out; stop "a warning without a reason"; }

besfort init > /dev/null
mkdir -p /var/lib/besfort
echo record > /var/lib/besfort/audit.jsonl
sum=$(sha256sum /etc/besfort/relay/config.json)
put v0.0.2 > out 2>&1 || { cat out; stop "update"; }
quiet || { cat asked; stop "an update must only start a relay again that runs"; }
said v0.0.2
look || stop "the files after the update"
[ "$sum" = "$(sha256sum /etc/besfort/relay/config.json)" ] || stop "the update changed the config"
back v0.0.1 > out 2>&1 || { cat out; stop "go back"; }
said v0.0.1
put v0.0.2 > out 2>&1 || { cat out; stop "update again"; }
said v0.0.2

: > asked
drop > out 2>&1 || { cat out; stop "remove"; }
grep -qx 'disable --now besfort.service' asked || { cat asked; stop "the service still runs without its program"; }
grep -q 'stay here' out || { cat out; stop "no word about what stays"; }
purge > /dev/null 2>&1
[ ! -e /usr/bin/besfort ] && [ ! -e /usr/lib/systemd/system/besfort.service ] && [ ! -e /usr/share/doc/besfort-relay ] || stop "files are left"
[ "$sum" = "$(sha256sum /etc/besfort/relay/config.json)" ] && [ "$(cat /var/lib/besfort/audit.jsonl)" = record ] ||
  stop "the config or the record is gone"

# Somebody else has the name already, and an earlier setup by hand is there.
userdel besfort
useradd --comment "A person" besfort
before=$(getent passwd besfort)
mkdir -p /usr/local/bin
echo old > /usr/local/bin/besfort
mkdir -p /etc/systemd/system
cp /usr/bin/systemctl /etc/systemd/system/besfort.service # only a file with this name
put v0.0.1 > out 2>&1 || { cat out; stop "install beside another user"; }
[ "$before" = "$(getent passwd besfort)" ] || stop "it changed somebody's user"
grep -q 'user or group "besfort" already' out || { cat out; stop "no word about the other user"; }
grep -q '/usr/local/bin/besfort is from an earlier setup' out || { cat out; stop "no word about the earlier setup"; }
: > asked
drop > /dev/null 2>&1
! grep -q 'disable\|stop' asked || stop "it stopped a service that somebody set up by hand"
[ "$(cat /usr/local/bin/besfort)" = old ] || stop "it changed the program from the earlier setup"

# A copy of the package's own file, as "systemctl edit --full" makes it, starts a program that is about to go.
put v0.0.1 > /dev/null 2>&1 || stop "install again"
cp /usr/lib/systemd/system/besfort.service /etc/systemd/system/besfort.service
: > asked
drop > /dev/null 2>&1
grep -q 'disable --now besfort.service' asked || stop "it left a service on that starts its program"
TRY

failed=0
for image in "${images[@]}"; do
  if docker run --rm --network none -v "$work:/from:ro" "$image" sh -c \
    'mkdir /files && cp /from/*.deb /from/*.rpm /files/ && sh /from/try.sh' > "$work/said" 2>&1; then
    echo "$image: fine"
  else
    echo "$image: NOT fine"
    sed 's/^/    /' "$work/said"
    failed=1
  fi
done
exit "$failed"
