#!/bin/bash
# Wazuh active response (agent side): scans the file of a file-integrity alert with YARA.
# Install: /var/ossec/active-response/bin/wazuh-yara-scan.sh  (root:wazuh, 0750)
# Called by the agent with the alert as JSON on stdin (active response protocol, Wazuh 4.x).
# It only READS the file: it never deletes, moves or changes anything.
# Matches go to /var/ossec/logs/active-responses.log (read by the agent by default):
#   wazuh-yara: match rule=<YARA rule> file=<path>
# Decoded by 0710-malware_decoders.xml, alerted by rule 100730.
set -u
LOG=/var/ossec/logs/active-responses.log
RULES=/var/ossec/etc/yara/rules.yarc            # compiled with yarac (setup-yara.sh)
YARA=/usr/bin/yara
SCAN_RE='^(/tmp/|/var/tmp/|/dev/shm/)'          # only the folders where malware usually lands

read -r INPUT || exit 0
cmd=$(printf '%s' "$INPUT" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("command",""))' 2>/dev/null)
[ "$cmd" = "add" ] || exit 0
file=$(printf '%s' "$INPUT" | python3 -c 'import json,sys
d=json.load(sys.stdin); print(d["parameters"]["alert"].get("syscheck",{}).get("path",""))' 2>/dev/null)
[ -n "$file" ] && [ -f "$file" ] || exit 0
printf '%s' "$file" | grep -qE "$SCAN_RE" || exit 0
[ -r "$RULES" ] || { echo "wazuh-yara: error rules=$RULES not readable" >> "$LOG"; exit 0; }

# -C compiled rules, -w no warnings, -a 30 s timeout per file
"$YARA" -C -w -a 30 "$RULES" "$file" 2>/dev/null | while read -r rule path; do
  [ -n "$rule" ] && echo "wazuh-yara: match rule=$rule file=$path" >> "$LOG"
done
exit 0
