#!/bin/bash
# Installs the Wazuh audit rules on an Ubuntu agent (run as root, after `apt-get install auditd`).
# The agent reads /var/log/audit/audit.log through the group configuration (agent.conf, log_format audit).
# Usage: setup-auditd.sh <folder holding wazuh.rules>
set -eu
SRC=${1:?usage: setup-auditd.sh <folder with wazuh.rules>}
install -o root -g root -m 0640 "$SRC/wazuh.rules" /etc/audit/rules.d/wazuh.rules
augenrules --load >/dev/null
systemctl enable --now auditd >/dev/null 2>&1
echo "auditd: $(systemctl is-active auditd)"
echo "loaded rules with Wazuh keys: $(auditctl -l | grep -c 'audit-wazuh')"
auditctl -s | grep -E '^(enabled|lost|backlog_limit)'
