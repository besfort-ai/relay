#!/usr/bin/env bash
# Tries the whole start with the files of a release and a made-up FortiGate on this computer:
# unpack, install, set up, store the key, check, review, remove.
# For macOS and Linux. For Windows there is scripts/try-start.ps1.
#
#   go build -o /tmp/mock-fortios ./cmd/mock-fortios
#   scripts/try-start.sh besfort-v0.1.0-linux-amd64.tar.gz /tmp/mock-fortios
#
# Run it as a normal user who may use sudo. It does not start if the relay is already on this
# computer, and it removes only what it made.
set -euo pipefail

stop() { echo "STOPPED: $*" >&2; exit 1; }

[ $# = 2 ] || stop "usage: scripts/try-start.sh ARCHIVE MOCK"
[ "$(id -u)" != 0 ] || stop "run this as a normal user, not as root"
archive=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
mock=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
address=127.0.0.1:8443
program=/usr/local/bin/besfort
case $(uname -s) in
  Darwin) config="$HOME/Library/Application Support/besfort/relay/config.json" ;;
  Linux) config="${XDG_CONFIG_HOME:-$HOME/.config}/besfort/relay/config.json" ;;
  *) stop "this script is for macOS and Linux" ;;
esac
folder=$(dirname "$config")
stored() { [ "$(uname -s)" = Darwin ] && security find-generic-password -s besfort -a fortigate-fw1 >/dev/null 2>&1; }

[ ! -e "$program" ] || stop "$program is already there"
[ ! -e "$folder" ] || stop "$folder is already there"
! stored || stop "the keychain already has a key of the relay"

work=$(mktemp -d)
mock_id=
clean_up() {
  status=$?
  if [ -n "$mock_id" ]; then
    kill "$mock_id" 2>/dev/null || true
    wait "$mock_id" 2>/dev/null || true
  fi
  # Everything below was not there when the script began.
  [ ! -e "$program" ] || sudo rm -f "$program"
  rm -rf "$folder" "$work"
  ! stored || security delete-generic-password -s besfort -a fortigate-fw1 >/dev/null 2>&1 || true
  exit "$status"
}
trap clean_up EXIT

# The key is made up here. It may be in no output and in no file of the relay.
key=$(od -An -N20 -tx1 /dev/urandom | tr -d ' \n')
(umask 077 && printf '%s' "$key" > "$work/key")

# step runs a command, looks for the key in what it says, and only then shows it.
step() {
  echo
  echo "== $1"
  shift
  code=0
  "$@" > "$work/said" 2>&1 || code=$?
  ! grep -qF -f "$work/key" "$work/said" || stop "the key is in the output"
  cat "$work/said"
  [ "$code" = 0 ] || stop "it ended with code $code"
}

cd "$work"
step "Unpack" tar -xzf "$archive"
step "Make the folder for programs" sudo mkdir -p "$(dirname "$program")"
step "Install" sudo install -m 755 besfort-*/besfort "$program"
step "Start it by its name" besfort --version

(umask 077 && MOCK_FORTIOS_TOKEN=$key exec "$mock" -listen "$address" > "$work/mock" 2>&1) &
mock_id=$!
for _ in $(seq 50); do
  ! (exec 3<> "/dev/tcp/${address%:*}/${address#*:}") 2>/dev/null || break
  sleep 0.2
done
kill -0 "$mock_id" 2>/dev/null || stop "the made-up FortiGate did not start"

step "besfort init" besfort init
grep -qF "Wrote $config." "$work/said" || stop "init did not name $config"

step "besfort fingerprint" besfort fingerprint "https://$address"
pin=$(sed -n 's/^SHA-256:  *//p' "$work/said")
[ -n "$pin" ] && [ "$pin" = "$(sed -n 's/^ *pin_sha256: //p' "$work/mock")" ] || stop "the fingerprint is not the one of the made-up FortiGate"

# What a person changes in an editor: the address, the fingerprint, and on Linux where the key is.
change=(-e "s|\"url\": \".*\"|\"url\": \"https://$address\"|" -e "s|\"pin_sha256\": \".*\"|\"pin_sha256\": \"$pin\"|")
[ "$(uname -s)" = Darwin ] || change+=(-e 's|"credential": ".*"|"credential": "env:FGT_KEY"|')
sed "${change[@]}" "$config" > "$work/config"
cat "$work/config" > "$config"

if [ "$(uname -s)" = Darwin ]; then
  # The keychain asks twice, and only in a terminal. expect is that terminal.
  cat > "$work/answer" <<'END'
set timeout 30
set file [open [lindex $argv 0]]
set key [read $file]
close $file
spawn besfort secret set keychain:fortigate-fw1
expect -re "password.*: " { send -- "$key\r" } timeout { exit 3 }
expect -re "retype.*: " { send -- "$key\r" } timeout { exit 4 }
expect eof
exit [lindex [wait] 3]
END
  step "besfort secret set" /usr/bin/expect "$work/answer" "$work/key"
else
  FGT_KEY=$key
  export FGT_KEY
fi

step "besfort check" besfort check
grep -q '^  fw1: ok, ' "$work/said" || stop "check does not say ok"

step "besfort review" besfort review
grep -qE '^## \[(HIGH|MEDIUM|LOW)\] ' "$work/said" || stop "review lists no findings"

grep -rqF -f "$work/key" "$work/key" || stop "the search does not find the key where it is"
! grep -rqF -f "$work/key" "$folder" || stop "the key is in a file next to the config"

echo
echo "== Remove it"
sudo rm "$program"
rm -r "$folder"
[ "$(uname -s)" != Darwin ] || security delete-generic-password -s besfort -a fortigate-fw1 >/dev/null 2>&1
if [ -e "$program" ] || [ -e "$folder" ] || stored; then stop "something is left"; fi
echo "Nothing is left."
echo
echo "Everything worked, and the key was in no output."
