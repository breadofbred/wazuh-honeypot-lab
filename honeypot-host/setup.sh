#!/usr/bin/env bash
# Lets the Wazuh lab read Cowrie's logs, and nothing else.
# Run on the honeypot:  sudo bash setup.sh 'ssh-ed25519 AAAA... wazuh-lab'
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo."; exit 1; }
KEY="${1:-}"
[[ "$KEY" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [A-Za-z0-9._@-]+)?$ ]] || { echo "Put the key from setup.ps1 in quotes after the script name."; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
getent group cowrie >/dev/null || { echo "No cowrie group here. Is this the honeypot?"; exit 1; }

sed 's/\r$//' "$HERE/cowrie-export" > /usr/local/bin/cowrie-export
chown root:root /usr/local/bin/cowrie-export
chmod 755 /usr/local/bin/cowrie-export

id logpull >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/logpull --shell /bin/sh logpull
usermod -aG cowrie logpull   # read access to Cowrie's logs
# The key files belong to root, so logpull can't change its own limits.
install -d -o root -g logpull -m 750 /var/lib/logpull /var/lib/logpull/.ssh
echo "restrict,command=\"/usr/local/bin/cowrie-export\",from=\"192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\" $KEY" > /var/lib/logpull/.ssh/authorized_keys
chown root:logpull /var/lib/logpull/.ssh/authorized_keys
chmod 640 /var/lib/logpull/.ssh/authorized_keys

echo "Logs the lab can read:"
runuser -u logpull -- env SSH_ORIGINAL_COMMAND=list /usr/local/bin/cowrie-export
echo "ALL GOOD"
