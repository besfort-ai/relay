# The user of the service. It can read the relay's config and nothing else of the relay.
name=besfort mark="Besfort relay"
if ! getent passwd "$name" >/dev/null && ! getent group "$name" >/dev/null; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin --comment "$mark" "$name"
elif [ "$(getent passwd "$name" | cut -d: -f5 | cut -d, -f1)" != "$mark" ] && [ "$first" = yes ]; then
  echo "besfort-relay: this computer has a user or group \"$name\" already, and it stays as it is."
  echo "Did you make it for the relay? Then all is well. If not, give the service another user: $guide"
fi

# What somebody copied here by hand comes before the files of this package.
for old in /usr/local/bin/besfort /etc/systemd/system/besfort.service; do
  if [ -e "$old" ]; then
    echo "besfort-relay: $old is from an earlier setup and is used in place of this package."
    echo "How to take it out: $guide"
  fi
done

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  # Only a relay that runs starts again. Nothing starts by itself after the first install.
  systemctl try-restart besfort.service || true
fi
