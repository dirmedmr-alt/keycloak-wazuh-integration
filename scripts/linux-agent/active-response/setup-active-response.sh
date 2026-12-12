#!/bin/bash
# Installs the custom active-response scripts on an Ubuntu/Debian Wazuh agent (run as root).
#   wazuh-quarantine.sh    malware file -> /var/lib/wazuh-quarantine (rules 100710, 100720, 100730)
#   wazuh-kill-process.sh  kills reverse shells (rules 100752-100754)
# IP blocking uses Wazuh's built-in firewall-drop (needs iptables, checked below).
# The managers decide WHEN these run (<active-response> blocks in their ossec.conf).
set -eu
SRC=$(cd "$(dirname "$0")" && pwd)
BIN=/var/ossec/active-response/bin
for s in wazuh-quarantine.sh wazuh-kill-process.sh; do
  install -o root -g wazuh -m 0750 "$SRC/$s" "$BIN/$s"
  echo "installed $BIN/$s"
done
install -d -o root -g root -m 0700 /var/lib/wazuh-quarantine
command -v python3 >/dev/null || echo "WARNING: python3 missing (the scripts read the alert with it)"
command -v iptables >/dev/null || echo "WARNING: iptables missing: firewall-drop cannot block IPs (apt-get install iptables)"
test -x "$BIN/firewall-drop" || echo "WARNING: $BIN/firewall-drop missing"
echo "done"
