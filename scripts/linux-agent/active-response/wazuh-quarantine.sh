#!/bin/bash
# Wazuh active response (agent side): moves a file flagged as malware into a quarantine folder.
# Install: /var/ossec/active-response/bin/wazuh-quarantine.sh  (root:wazuh, 0750)
# Triggered by: 100710 (hash on a threat-intel list), 100720 (ClamAV), 100730 (YARA).
# The file is MOVED, never deleted: /var/lib/wazuh-quarantine/<time>-<name>, mode 000, with a
# .info file next to it (original path, owner, mode, sha256) to put it back:
#   install -o <owner> -g <group> -m <mode> <quarantined file> <original path>
# Only files under QUARANTINE_RE are touched. Every action is logged to
# /var/ossec/logs/active-responses.log (read by the agent by default), as
#   wazuh-quarantine: <moved|error> rule=<rule id> detail=<destination|reason> sha256=<hash|-> file=<path>
# Decoded by 0870-active_response_decoders.xml, alerted by rules 100800/100801.
set -u
LOG=/var/ossec/logs/active-responses.log
QDIR=/var/lib/wazuh-quarantine
QUARANTINE_RE='^(/tmp/|/var/tmp/|/dev/shm/|/home/|/root/)'

read -r INPUT || exit 0
eval "$(printf '%s' "$INPUT" | python3 -c '
import json, shlex, sys
d = json.load(sys.stdin)
a = d.get("parameters", {}).get("alert", {})
data = a.get("data", {})
f = (a.get("syscheck", {}).get("path") or data.get("url")
     or data.get("yara", {}).get("file") or "")
print("cmd=%s rule=%s file=%s" % (shlex.quote(d.get("command", "")),
      shlex.quote(str(a.get("rule", {}).get("id", ""))), shlex.quote(f)))
' 2>/dev/null)" || exit 0
[ "${cmd:-}" = "add" ] || exit 0
sha=-
log() { echo "wazuh-quarantine: $1 rule=$rule detail=$2 sha256=$sha file=$file" >> "$LOG"; }

[ -n "$file" ] || exit 0
[ -e "$file" ] || exit 0                         # already moved by an earlier alert for the same file
printf '%s' "$file" | grep -qE "$QUARANTINE_RE" || { log error outside_quarantine_folders; exit 0; }
[ -f "$file" ] && [ ! -L "$file" ] || { log error not_a_regular_file; exit 0; }

install -d -o root -g root -m 0700 "$QDIR"
dest="$QDIR/$(date +%Y%m%d-%H%M%S)-$$-$(basename "$file")"
sha=$(sha256sum "$file" | cut -d' ' -f1)
info=$(stat -c 'owner=%U group=%G mode=%a' "$file"; echo "sha256=$sha")
if mv -f "$file" "$dest" 2>/dev/null; then
  chown root:root "$dest"; chmod 000 "$dest"
  printf 'path=%s\nrule=%s\n%s\nquarantined=%s\n' "$file" "$rule" "$info" "$(date -Is)" > "$dest.info"
  chmod 600 "$dest.info"
  log moved "$dest"
else
  log error move_failed
fi
exit 0
