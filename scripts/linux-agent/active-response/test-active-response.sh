#!/bin/bash
# Live test of the automatic actions. Run ON a test agent as a user who can sudo:
#   ./test-active-response.sh <that user's password> [threat-intel listed IP of this machine]
# 1. kill:       a fake reverse shell (bash holding a /dev/tcp connection to the local sshd)
# 2. quarantine: the EICAR test file in /tmp
# 3. block:      a wrong SSH password from an address on the threat-intel list (optional: needs
#                one of this machine's own IPs on the list; it is blocked on this machine 10 min)
# Needs sshpass and SSH password login. Prints what happened on the machine; the alerts are
# 100805 (killed), 100800 (quarantined), 651 (IP blocked) and later 652 (unblocked).
PW=$1; TI_IP=${2:-}
U=$(id -un)
O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o LogLevel=ERROR -o ConnectTimeout=5"
SUDO() { echo "$PW" | sudo -S -p '' "$@"; }

echo "== 1. reverse shell"
sshpass -p "$PW" ssh $O "$U@127.0.0.1" \
  "nohup bash -c 'exec 3<>/dev/tcp/127.0.0.1/22; sleep 300; true' </dev/null >/dev/null 2>&1 & echo \$! > /tmp/rb-revshell.pid" 2>/dev/null
P=$(cat /tmp/rb-revshell.pid); rm -f /tmp/rb-revshell.pid
sleep 15
if kill -0 "$P" 2>/dev/null; then echo "FAIL: pid $P still running"; kill "$P"; else echo "PASS: pid $P was killed"; fi
pkill -u "$U" -f '^sleep 300$' 2>/dev/null

echo "== 2. malware file"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/rb-eicar.com
sleep 20
if [ -e /tmp/rb-eicar.com ]; then echo "FAIL: /tmp/rb-eicar.com still there"; rm -f /tmp/rb-eicar.com
else echo "PASS: moved to: $(SUDO sh -c 'ls -t /var/lib/wazuh-quarantine | grep -v "\.info$" | head -1')"; fi

if [ -n "$TI_IP" ]; then
  echo "== 3. IP block ($TI_IP)"
  # the connection is cut by the block itself: limit how long it may hang
  timeout 20 sshpass -p wrong-password ssh $O "rb-test@$TI_IP" true 2>/dev/null
  sleep 15
  if SUDO iptables -S | grep -q -- "-s $TI_IP/32 -j DROP"; then echo "PASS: $TI_IP blocked (released after 10 min)"
  else echo "FAIL: no firewall rule for $TI_IP"; fi
fi
