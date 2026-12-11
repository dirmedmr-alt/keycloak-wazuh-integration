#!/usr/bin/env bash
# Creates real Keycloak events of every kind we alert on (runs inside the Keycloak pod).
# Usage: scripts/simulate-events.sh [namespace] [pod]
set -u
NS=${1:-keycloak}; POD=${2:-keycloak-keycloakx-0}
X="kubectl exec -n $NS $POD --"
K="$X /opt/keycloak/bin/kcadm.sh"
login() { # realm client user password  -> uses kcadm's own HTTP login (a real login event)
  $X /opt/keycloak/bin/kcadm.sh config credentials --config /tmp/sim.cfg --server http://localhost:8080 \
     --realm "$1" --client "$2" --user "$3" --password "$4" >/dev/null 2>&1 && echo "  login $3: ok" || echo "  login $3: failed"; }

$K config credentials --server http://localhost:8080 --realm master --user admin --password admin >/dev/null

echo "== admin: create user alice, set password, create role + grant it"
$K create users -r demo -s username=alice -s enabled=true -s email=alice@example.com -s firstName=Alice -s lastName=Test -s emailVerified=true >/dev/null 2>&1 || true
$K set-password -r demo --username alice --new-password 'Alice-Pass-1'
$K get roles/auditor -r demo >/dev/null 2>&1 || $K create roles -r demo -s name=auditor
$K add-roles -r demo --uusername alice --rolename auditor

echo "== logins"
login demo portal alice 'Alice-Pass-1'
login demo portal nobody 'x'
echo "== 6 wrong passwords for alice (=> brute force + account locked)"
for i in 1 2 3 4 5 6; do login demo portal alice "wrong$i"; done

echo "== admin: create + delete user bob"
$K create users -r demo -s username=bob -s enabled=true >/dev/null 2>&1 || true
id=$($K get users -r demo -q username=bob --fields id | grep -o '"id" : "[^"]*' | cut -d'"' -f4)
[ -n "$id" ] && $K delete users/$id -r demo
echo "== admin: realm setting change"
$K update realms/demo -s accessTokenLifespan=600
echo "== failed admin login on master"
login master admin-cli admin 'bad-password'
echo done
