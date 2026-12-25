#!/usr/bin/env bash
# Builds the image of docs/container.md and goes through the guide with a simulated FortiGate and a
# small server, all in throwaway containers. It needs Docker and the internet, and uploads nothing. Podman does
# too, when a program called docker starts it.
set -euo pipefail
cd "$(dirname "$0")/.."

name=besfort-try-$$ tools=debian:13
work=$(mktemp -d)
asroot() { docker run --rm --network none -v "$work/srv:/srv" "$tools" sh -c "$1"; }
clean() {
  # The server is last: the others use its network, and Podman keeps a container that another one uses.
  docker rm -f "$name-relay" "$name-fortigate" >/dev/null 2>&1 || true
  docker rm -f "$name-server" >/dev/null 2>&1 || true
  docker rmi "$name" >/dev/null 2>&1 || true
  asroot 'rm -rf /srv/besfort' || true
  rm -rf "$work"
}
trap clean EXIT
stop() { echo "FAILED: $1" >&2; docker logs "$name-relay" 2>&1 | tail -n 20 >&2 || true; exit 1; }

mkdir "$work/image" "$work/tools" "$work/srv"
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.number=v0.0.1" -o "$work/image/besfort" ./cmd/besfort
CGO_ENABLED=0 go build -o "$work/tools/server" ./scripts/try-container
CGO_ENABLED=0 go build -o "$work/tools/fortigate" ./cmd/mock-fortios
cp LICENSE NOTICE THIRD_PARTY_NOTICES "$work/image/"
docker build -q -t "$name" -f container/Dockerfile "$work/image" >/dev/null

docker run -d --name "$name-server" -v "$work/tools:/tools:ro" "$tools" /tools/server >/dev/null
docker run -d --name "$name-fortigate" --network "container:$name-server" -e MOCK_FORTIOS_TOKEN=made-up-token \
  -v "$work/tools:/tools:ro" "$tools" /tools/fortigate >/dev/null
for _ in $(seq 50); do
  pin=$(docker logs "$name-fortigate" 2>&1 | sed -n 's/.*pin_sha256: //p')
  [[ -z "$pin" ]] || break
  sleep 0.2
done
[[ -n "$pin" ]] || stop "the simulated FortiGate didn't start"

# The folders, the config and the key of the FortiGate, as in the guide.
asroot 'install -d -o 65532 -g 65532 -m 700 /srv/besfort /srv/besfort/config /srv/besfort/keys /srv/besfort/record
printf made-up-token > /srv/besfort/keys/fortigate-fw1
cat > /srv/besfort/config/config.json <<CONFIG
{
  "audit_file": "/var/lib/besfort/audit.jsonl",
  "fortigate": [{"name": "fw1", "url": "https://127.0.0.1:8443", "vdom": "root", "credential": "file:fortigate-fw1", "pin_sha256": "'"$pin"'"}]
}
CONFIG
chown 65532:65532 /srv/besfort/*/*
chmod 600 /srv/besfort/*/*'

# relay runs one command with the rights that the guide gives it. $1 says which folders are writable.
# A relay that should refuse to start and starts would run for ever, so there is an end.
relay() {
  local config=ro keys=ro
  [[ "$1" == read ]] || config=rw keys=rw
  shift
  timeout 60 docker run --rm --network "container:$name-server" --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$work/srv/besfort/config:/etc/besfort/relay:$config" -v "$work/srv/besfort/keys:/run/secrets:$keys" \
    -v "$work/srv/besfort/record:/var/lib/besfort" "$@"
}
said=$(relay read "$name" --version) && [[ "$said" == "besfort v0.0.1 ("* ]] || stop "version: $said"
said=$(relay read "$name" check 2>&1) && [[ "$said" == *"fw1: ok"* ]] || stop "check: $said"

connect=(connect --name office --key-in-file http://localhost:8090 good-code)
said=$(relay read "$name" "${connect[@]}" 2>&1) && stop "it connected without a place to write"
[[ "$said" == *"the code was not used"* ]] || stop "connect without a place to write: $said"
asroot 'chmod 755 /srv/besfort/keys'
said=$(relay write "$name" "${connect[@]}" 2>&1) && stop "it wrote its key into a folder that is open"
[[ "$said" == *"others on this computer can open the folder"* ]] || stop "connect with an open folder: $said"
asroot 'chmod 700 /srv/besfort/keys'
said=$(relay write "$name" "${connect[@]}" 2>&1) || stop "connect: $said"
[[ "$said" == *"nothing encrypts it"* ]] || stop "no warning about the key: $said"
[[ $(asroot 'stat -c "%a %u" /srv/besfort/keys/besfort-relay') == "600 65532" ]] || stop "the rights of the key"

answers() { docker logs "$name-server" 2>&1 | grep -c '^ANSWER <nil> false ' || true; }
wait_for() { for _ in $(seq 100); do [[ $(answers) -lt $1 ]] || return 0; sleep 0.3; done; stop "no answer number $1 through the server"; }
relay read -d --name "$name-relay" "$name" >/dev/null
wait_for 1
for _ in $(seq 50); do said=$(docker exec "$name-relay" besfort --config /etc/besfort/relay/config.json status 2>&1) && break; sleep 0.2; done
[[ "$said" == *"Connected since"* ]] || stop "status: $said"
said=$(docker exec "$name-relay" sh -c true 2>&1) && stop "there is a shell in the image"
key=$(asroot 'cat /srv/besfort/keys/besfort-relay')
[[ ${#key} -gt 40 ]] || stop "the key has ${#key} signs"
{ docker logs "$name-relay"; docker inspect "$name-relay"; docker history --no-trunc "$name"; } 2>&1 | grep -qF -e "$key" -e made-up-token &&
  stop "a key is in the log or in what Docker shows"
[[ $(docker inspect -f '{{.Config.User}}' "$name") == 65532:65532 ]] || stop "the image runs as somebody else"

begin=$SECONDS
docker stop "$name-relay" >/dev/null # --rm takes it away
[[ $((SECONDS - begin)) -lt 9 ]] || stop "it didn't stop when it was asked"
relay read -d --name "$name-relay" "$name" >/dev/null
wait_for 2
docker stop "$name-relay" >/dev/null
said=$(relay read "$name" audit verify 2>&1) && [[ "$said" == *"2 events, chain intact"* ]] || stop "audit: $said"

asroot 'chmod 644 /srv/besfort/keys/besfort-relay'
said=$(relay read "$name" 2>&1) && stop "it started with a key that everybody can read"
[[ "$said" == *"everybody on this computer can open the file"* ]] || stop "a key that everybody can read: $said"
said=$(relay write "$name" disconnect 2>&1) || stop "disconnect: $said"
asroot '! ls /srv/besfort/keys/besfort-relay 2>/dev/null' || stop "the key is still there"
echo "The container: fine ($(docker image inspect -f '{{.Size}}' "$name") bytes)"
