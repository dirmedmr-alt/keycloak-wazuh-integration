#!/usr/bin/env bash
# Turns on event logging in Keycloak (realms: master + demo) so every login and
# every admin change is sent to Wazuh. Safe to run more than once.
# Usage: scripts/setup-keycloak.sh [namespace] [pod]
set -eu
NS=${1:-keycloak}; POD=${2:-keycloak-keycloakx-0}
K="kubectl exec -n $NS $POD -- /opt/keycloak/bin/kcadm.sh"
until $K config credentials --server http://localhost:8080 --realm master --user admin --password admin >/dev/null 2>&1; do
  echo "waiting for Keycloak..."; sleep 5; done

$K get realms/demo >/dev/null 2>&1 || $K create realms -s realm=demo -s enabled=true
# Lock an account after 5 wrong passwords (Keycloak brute-force protection)
$K update realms/demo -s bruteForceProtected=true -s failureFactor=5

for r in master demo; do
  # user events + admin events -> jboss-logging listener -> syslog -> Wazuh
  $K update events/config -r $r -s eventsEnabled=true -s adminEventsEnabled=true \
     -s adminEventsDetailsEnabled=false -s 'eventsListeners=["jboss-logging"]'
  echo "events on for realm $r"
done

# Test client that allows password logins from scripts (used by simulate-events.sh)
$K get clients -r demo -q clientId=portal --fields id | grep -q '"id"' || \
  $K create clients -r demo -s clientId=portal -s publicClient=true -s directAccessGrantsEnabled=true -s enabled=true
echo "Keycloak ready."
