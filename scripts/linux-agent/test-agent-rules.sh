#!/usr/bin/env bash
# Runs scripts/linux-agent/generate-events.sh inside the Ubuntu VM (through VMware Tools, so it
# works even when macOS blocks SSH into the VM), then checks on the Wazuh workers that every
# expected rule produced an alert for that agent. Lab only.
#
# Usage: VM_PASSWORD=<password of the VM user> scripts/linux-agent/test-agent-rules.sh
# Env: VM_USER (default wazuh), VMX (path of the .vmx), AGENT (agent name, default wazuh-agent), WNS
set -u
cd "$(dirname "$0")"
VM_USER=${VM_USER:-wazuh}; : "${VM_PASSWORD:?set VM_PASSWORD}"
VMX=${VMX:-"$HOME/Virtual Machines.localized/Ubuntu Wazuh Agent.vmwarevm/Ubuntu Wazuh Agent.vmx"}
AGENT=${AGENT:-wazuh-agent}; WNS=${WNS:-wazuh}
VMRUN="/Applications/VMware Fusion.app/Contents/Public/vmrun"
G() { "$VMRUN" -T fusion -gu "$VM_USER" -gp "$VM_PASSWORD" "$@"; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
START=$(date -u +%Y-%m-%dT%H:%M:%S)

echo "== running the event generator in the VM (about 3 minutes)"
G CopyFileFromHostToGuest "$VMX" generate-events.sh /tmp/generate-events.sh
G runScriptInGuest "$VMX" /bin/bash "bash /tmp/generate-events.sh '$VM_PASSWORD' > /tmp/generate-events.log 2>&1"
G CopyFileFromGuestToHost "$VMX" /tmp/generate-events.log "$TMP/gen.log"; grep '^==' "$TMP/gen.log" | sed 's/^/   /'

echo "== waiting 70 s for the port list to be read once more (port 8099 closed)"
sleep 70
for p in $(kubectl -n "$WNS" get pod -l node-type=worker -o jsonpath='{.items[*].metadata.name}'); do
  kubectl -n "$WNS" exec "$p" -- cat /var/ossec/logs/alerts/alerts.json
done > "$TMP/alerts.json"

python3 -I - "$START" "$AGENT" "$TMP/alerts.json" <<'EOF'
import json, sys, collections
start, agent, path = sys.argv[1:4]
want = [
 # (rule, custom?, what)
 ("5715",   0, "SSH login success"),
 ("5760",   0, "SSH wrong password"),
 ("5710",   0, "SSH unknown user"),
 ("5763",   0, "SSH brute force"),
 ("40112",  0, "SSH success after failures"),
 ("100601", 1, "SSH password attempt as root"),
 ("100603", 1, "SSH key added to authorized_keys"),
 ("5402",   0, "sudo to root"),
 ("5401",   0, "sudo wrong password"),
 ("100611", 1, "3 wrong sudo passwords"),
 ("5405",   0, "sudo by a user not in sudoers"),
 ("100610", 1, "sudo to a root shell"),
 ("100612", 1, "user added to sudo group"),
 ("100613", 1, "sudoers changed"),
 ("100614", 1, "password changed with sudo"),
 ("5901",   0, "group added"),
 ("5902",   0, "user added"),
 ("5903",   0, "user/group deleted"),
 ("100620", 1, "user with UID 0"),
 ("100621", 1, "passwd/shadow/group changed"),
 ("100622", 1, "cron job added"),
 ("100623", 1, "systemd service added"),
 ("100624", 1, "sshd config changed"),
 ("2902",   0, "package installed"),
 ("2903",   0, "package removed"),
 ("100630", 1, "hacking tool installed"),
 ("100640", 1, "listening ports changed"),
 ("100641", 1, "ufw changed with sudo"),
 ("100642", 1, "ufw rules file changed"),
]
got = collections.Counter(); sample = {}
for line in open(path):
    try: a = json.loads(line)
    except ValueError: continue
    if a.get("timestamp", "")[:19] < start or a.get("agent", {}).get("name") != agent: continue
    rid = a["rule"]["id"]; got[rid] += 1
    sample.setdefault(rid, a.get("syscheck", {}).get("path") or a["rule"]["description"])
fail = 0
print(f"\n{'rule':7} {'kind':8} {'what':34}{'alerts':>7}  result")
for rid, custom, what in want:
    n = got.get(rid, 0); fail += n == 0
    print(f"{rid:7} {'custom' if custom else 'built-in':8} {what:34}{n:>7}  {'PASS' if n else 'FAIL'}")
print(f"\n{len(want)-fail}/{len(want)} expected rules produced an alert for agent {agent}.")
print("Not tested live: 100602 (SSH login as root succeeded) - root has no SSH key on the VM; covered by wazuh-logtest.")
sys.exit(1 if fail else 0)
EOF
