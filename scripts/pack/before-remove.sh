# A service that somebody set up by hand stays as it is, unless it starts the program of this package.
own=/etc/systemd/system/besfort.service
if [ -d /run/systemd/system ] && { [ ! -e "$own" ] || grep -q '^ExecStart=/usr/bin/besfort ' "$own"; }; then
  systemctl disable --now besfort.service || true
fi
echo "besfort-relay: the config, the stored keys and the record of all calls stay here."
echo "How to remove them: $guide"
