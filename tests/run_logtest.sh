#!/usr/bin/env bash
# Runs every sample line through wazuh-logtest on the Wazuh worker pod and checks the rule hit.
# Usage: tests/run_logtest.sh [namespace] [pod]
set -u
NS=${1:-wazuh}; POD=${2:-wazuh-manager-worker-0}
cd "$(dirname "$0")/.."
LT="kubectl exec -i -n $NS $POD -- /var/ossec/bin/wazuh-logtest"
fail=0; n=0
while IFS= read -r line && IFS= read -r want <&3; do
  n=$((n+1))
  got=$(printf '%s\n' "$line" | $LT 2>&1 | grep -oE "id: '[0-9]+'" | tail -1 | tr -dc 0-9)
  if [ "$got" = "$want" ]; then echo "ok   line $n -> $got"; else echo "FAIL line $n: want $want got ${got:-none}"; fail=1; fi
done < samples/keycloak-events.log 3< tests/expected_rules.txt

# Correlation: 8 failures from one IP -> 100520, then a success from the same IP -> 100522
fail_line=$(sed -n 2p samples/keycloak-events.log)
ok_line=$(sed -n 1p samples/keycloak-events.log | sed 's/203.0.113.10/198.51.100.23/')
ids=$( { for i in 1 2 3 4 5 6 7 8; do echo "$fail_line"; done; echo "$ok_line"; } | $LT 2>&1 | grep -oE "id: '[0-9]+'" | tr -dc '0-9\n' | tr '\n' ' ')
case "$ids" in *100520*100522*) echo "ok   brute force -> 100520, then 100522";; *) echo "FAIL brute force: got $ids"; fail=1;; esac

# Correlation: 8 failures for one user from 8 different addresses -> 100521
ids=$( for i in 1 2 3 4 5 6 7 8; do echo "$fail_line" | sed "s/198.51.100.23/198.51.100.$i/"; done | $LT 2>&1 | grep -oE "id: '[0-9]+'" | tr -dc '0-9\n' | tr '\n' ' ')
case "$ids" in *100521*) echo "ok   one user, 8 addresses -> 100521";; *) echo "FAIL one user, 8 addresses: got $ids"; fail=1;; esac

[ $fail = 0 ] && echo "ALL PASSED" || { echo "SOME FAILED"; exit 1; }
