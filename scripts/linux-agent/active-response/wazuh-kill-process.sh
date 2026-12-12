#!/bin/bash
# Wazuh active response (agent side): kills a reverse shell found by command monitoring (auditd).
# Install: /var/ossec/active-response/bin/wazuh-kill-process.sh  (root:wazuh, 0750)
# Triggered by: 100752 (/dev/tcp), 100753 (nc -e / socat exec), 100754 (python/perl/php socket).
# Kills the process from the alert (audit.pid) and its child processes, ONLY if that pid still
# runs the same program as in the alert (a pid can be reused). Never kills pid 1, Wazuh itself,
# sshd or systemd. Every action is logged to /var/ossec/logs/active-responses.log as
#   wazuh-killproc: <killed|gone|error> rule=<rule id> pid=<pid> children=<n> exe=<program>
# Decoded by 0870-active_response_decoders.xml, alerted by rules 100805-100807.
set -u
LOG=/var/ossec/logs/active-responses.log

read -r INPUT || exit 0
eval "$(printf '%s' "$INPUT" | python3 -c '
import json, shlex, sys
d = json.load(sys.stdin)
a = d.get("parameters", {}).get("alert", {})
au = a.get("data", {}).get("audit", {})
print("cmd=%s rule=%s pid=%s exe=%s" % (shlex.quote(d.get("command", "")),
      shlex.quote(str(a.get("rule", {}).get("id", ""))),
      shlex.quote(str(au.get("pid", ""))), shlex.quote(str(au.get("exe", "")).strip("\""))))
' 2>/dev/null)" || exit 0
[ "${cmd:-}" = "add" ] || exit 0
log() { echo "wazuh-killproc: $1 rule=$rule pid=$pid children=${2:-0} exe=$exe" >> "$LOG"; }

case "$pid" in ''|*[!0-9]*) exit 0 ;; esac
[ "$pid" -gt 1 ] || { log error; exit 0; }
case "$exe" in /var/ossec/*|*/sshd|*/systemd|*/init|"") log error; exit 0 ;; esac

now=$(readlink "/proc/$pid/exe" 2>/dev/null) || { log gone; exit 0; }
[ "$now" = "$exe" ] || { log gone; exit 0; }       # the pid now runs something else

kids=$(pgrep -P "$pid" | tr '\n' ' ')
kill -STOP "$pid" 2>/dev/null                       # freeze first: no new children
for k in $kids; do kill -KILL "$k" 2>/dev/null; done
kill -KILL "$pid" 2>/dev/null && log killed "$(echo $kids | wc -w)" || log error
exit 0
