#!/usr/bin/env bash
# Generates REAL Keycloak events for every Wazuh rule (100501-100533), then checks that each
# rule produced an alert on the Wazuh workers. Lab only: creates (and re-creates) the realm
# "rb7-events" with test users and clients. Leaves the realm in place afterwards for inspection.
#
# Usage: scripts/generate-all-events.sh
# Env (defaults = the local lab): KNS KPOD KSVC (Keycloak), WNS (Wazuh), KC_ADMIN_USER, KC_ADMIN_PASSWORD
#
# Correlation rules need failures from different source addresses. Three sources are used:
#   A = this machine, through a kubectl port-forward      -> Keycloak sees 127.0.0.1
#   B = curl inside a Wazuh worker pod                     -> the worker pod's address
#   C = kcadm inside the Keycloak pod, to the pod address  -> the Keycloak pod's address
set -u
KNS=${KNS:-keycloak}; KPOD=${KPOD:-keycloak-keycloakx-0}; KSVC=${KSVC:-keycloak-keycloakx-http}
WNS=${WNS:-wazuh}; WPOD=$(kubectl -n "$WNS" get pod -l node-type=worker -o jsonpath='{.items[0].metadata.name}')
ADMIN=${KC_ADMIN_USER:-admin}; ADMINPW=${KC_ADMIN_PASSWORD:-admin}
R=rb7-events; PW='Rb7-Pass-1'; PORT=18080; A=http://localhost:$PORT
B="http://$KSVC.$KNS.svc"; KIP=$(kubectl -n "$KNS" get pod "$KPOD" -o jsonpath='{.status.podIP}')
TMP=$(mktemp -d)
START=$(date -u +%Y-%m-%dT%H:%M:%S)

kubectl -n "$KNS" port-forward "svc/$KSVC" $PORT:80 >/dev/null 2>&1 & PF=$!
trap 'kill $PF 2>/dev/null; rm -rf "$TMP"' EXIT
step() { printf '\n== %s\n' "$*"; }

# ---- helpers -------------------------------------------------------------------------------
kadm() { kubectl -n "$KNS" exec -i "$KPOD" -- /opt/keycloak/bin/kcadm.sh "$@" --config /tmp/rb7-test.cfg; }
uid()  { kadm get users -r $R -q "username=$1" -q exact=true --fields id | grep -o '"id" : "[^"]*' | cut -d'"' -f4; }
tokA() { curl -s -d client_id=rb7-app -d grant_type=password -d "username=$1" -d "password=$2" "$A/realms/$R/protocol/openid-connect/token"; }
tokB() { kubectl -n "$WNS" exec "$WPOD" -- curl -s -d client_id=rb7-app -d grant_type=password \
           -d "username=$1" -d "password=$2" "$B/realms/$R/protocol/openid-connect/token" >/dev/null; }
loginC() { kubectl -n "$KNS" exec "$KPOD" -- /opt/keycloak/bin/kcadm.sh config credentials --config /tmp/rb7-c.cfg \
           --server "http://$KIP:8080" --realm $R --client rb7-app --user "$1" --password "$2" >/dev/null 2>&1; }
json() { python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get(sys.argv[1],""))' "$1"; }
formact() { grep -o 'action="[^"]*"' | head -1 | cut -d'"' -f2 | sed 's/&amp;/\&/g'; }   # first form's URL
# Current TOTP code for u-otp. Keycloak keeps the OTP secret as plain text (not base32).
totp() { python3 -I -c 'import hmac,hashlib,struct,time
h=hmac.new(b"JBSWY3DPEHPK3PXP",struct.pack(">Q",int(time.time())//30),hashlib.sha1).digest(); o=h[-1]&15
print("%06d"%((struct.unpack(">I",h[o:o+4])[0]&0x7fffffff)%1000000))'; }

for i in $(seq 1 20); do curl -s -o /dev/null "$A/realms/master" && break; sleep 1; done

# ---- setup -----------------------------------------------------------------------------------
step "setup: realm $R (re-created), clients, users"
kadm config credentials --server http://localhost:8080 --realm master --user "$ADMIN" --password "$ADMINPW" >/dev/null 2>&1
kadm delete realms/$R >/dev/null 2>&1
kadm create realms -s realm=$R -s enabled=true -s bruteForceProtected=false >/dev/null
kadm update events/config -r $R -s eventsEnabled=true -s adminEventsEnabled=true \
  -s adminEventsDetailsEnabled=false -s 'eventsListeners=["jboss-logging"]'
kadm create clients -r $R -s clientId=rb7-app -s publicClient=true -s directAccessGrantsEnabled=true \
  -s standardFlowEnabled=true -s 'redirectUris=["http://localhost/*"]' >/dev/null
kadm create clients -r $R -s clientId=rb7-svc -s publicClient=false -s serviceAccountsEnabled=true \
  -s secret=right-secret >/dev/null
users="u-ok u-fail victim u-locked u-imp u-pw $(seq -f 'bf-%g' 1 8)"
for u in $users; do
  kadm create users -r $R -s username=$u -s enabled=true -s email=$u@example.com -s firstName=Rb7 \
    -s lastName=$u -s emailVerified=true >/dev/null
  kadm set-password -r $R --username $u --new-password "$PW"
done
# u-otp is created with an OTP (TOTP) credential, so it has something it can remove.
# (Keycloak's admin API adds credentials only when the user is created.)
kadm create users -r $R -f - >/dev/null <<'EOF'
{"username":"u-otp","enabled":true,"email":"u-otp@example.com","firstName":"Rb7","lastName":"u-otp",
 "emailVerified":true,"credentials":[{"type":"password","value":"Rb7-Pass-1","temporary":false},
 {"type":"otp","userLabel":"rb7 phone","secretData":"{\"value\":\"JBSWY3DPEHPK3PXP\"}",
  "credentialData":"{\"subType\":\"totp\",\"digits\":6,\"counter\":0,\"period\":30,\"algorithm\":\"HmacSHA1\"}"}]}
EOF
kadm update users/$(uid u-pw) -r $R -s 'requiredActions=["UPDATE_PASSWORD"]'

# ---- user events, source A -------------------------------------------------------------------
step "100501 + 100505: login, then logout (A)"
rt=$(tokA u-ok "$PW" | json refresh_token)
curl -s -o /dev/null -d client_id=rb7-app -d "refresh_token=$rt" "$A/realms/$R/protocol/openid-connect/logout"
step "100502: wrong password (A)";            tokA u-fail wrong >/dev/null
step "100503: unknown user (A)";              tokA nobody-$RANDOM x >/dev/null
step "100506: service account, wrong secret (A)"
curl -s -o /dev/null -d grant_type=client_credentials -d client_id=rb7-svc -d client_secret=wrong \
  "$A/realms/$R/protocol/openid-connect/token"
step "100507: other error: invalid authorization code (A)"
curl -s -o /dev/null -d grant_type=authorization_code -d client_id=rb7-app -d code=not-a-code \
  -d redirect_uri=http://localhost/cb "$A/realms/$R/protocol/openid-connect/token"
step "100508: admin impersonates u-imp"
kadm create users/$(uid u-imp)/impersonation -r $R >/dev/null 2>&1
step "100509: u-otp removes its OTP, as from the account console (browser flow, A)"
# Keycloak 24+: the account console removes a credential with kc_action=delete_credential:<id>;
# the user signs in (password + OTP code) and confirms.
cid=$(kadm get users/$(uid u-otp)/credentials -r $R | python3 -I -c 'import json,sys
print([c["id"] for c in json.load(sys.stdin) if c["type"]=="otp"][0])')
J=$TMP/cookies-otp
act=$(curl -s -c $J -b $J "$A/realms/$R/protocol/openid-connect/auth?client_id=rb7-app&response_type=code&scope=openid&redirect_uri=http://localhost/cb&kc_action=delete_credential:$cid" | formact)
act=$(curl -s -L -c $J -b $J --data-urlencode username=u-otp --data-urlencode "password=$PW" "$act" | formact)
act=$(curl -s -L -c $J -b $J --data-urlencode "otp=$(totp)" "$act" | formact)
curl -s -o /dev/null -c $J -b $J --data-urlencode accept=Delete "$act"
step "100510: u-pw must change its password at sign-in (browser flow, A)"
J=$TMP/cookies
page=$(curl -s -c $J -b $J "$A/realms/$R/protocol/openid-connect/auth?client_id=rb7-app&response_type=code&scope=openid&redirect_uri=http://localhost/cb")
act=$(printf '%s' "$page" | grep -o 'action="[^"]*"' | head -1 | cut -d'"' -f2 | sed 's/&amp;/\&/g')
page=$(curl -s -L -c $J -b $J --data-urlencode username=u-pw --data-urlencode "password=$PW" "$act")
act=$(printf '%s' "$page" | grep -o 'action="[^"]*"' | head -1 | cut -d'"' -f2 | sed 's/&amp;/\&/g')
curl -s -o /dev/null -c $J -b $J --data-urlencode password-new='Rb7-Pass-2' --data-urlencode password-confirm='Rb7-Pass-2' "$act"

# ---- brute force from one address, source B ------------------------------------------------------
step "100520 + 100522: 8 wrong passwords from one address, then a success from it (B)"
for i in $(seq 1 8); do tokB bf-$i wrong; done
sleep 2; tokB u-ok "$PW"

# ---- one user attacked from two addresses, sources A + C -------------------------------------------
step "100521: 8 wrong passwords for one user, 4 from A and 4 from C"
for i in 1 2 3 4; do tokA victim wrong >/dev/null; loginC victim wrong; done

# ---- Keycloak's own lockout, source C ------------------------------------------------------------
step "100504 + 100511: Keycloak brute-force protection locks u-locked (C)"
kadm update realms/$R -s bruteForceProtected=true -s failureFactor=3
for i in 1 2 3 4 5; do loginC u-locked wrong; done

# ---- admin events ----------------------------------------------------------------------------
step "100530: other admin change (clear the lockout)"
kadm delete attack-detection/brute-force/users -r $R
step "100531: users and groups"
kadm create users -r $R -s username=adm-new -s enabled=true >/dev/null
kadm update users/$(uid adm-new) -r $R -s firstName=Changed
kadm set-password -r $R --username adm-new --new-password "$PW"
gid=$(kadm create groups -r $R -s name=rb7-group -i)
kadm update users/$(uid adm-new)/groups/$gid -r $R -s realm=$R -s userId=$(uid adm-new) -s groupId=$gid -n
step "100532: roles"
kadm create roles -r $R -s name=rb7-role >/dev/null
kadm add-roles -r $R --uusername adm-new --rolename rb7-role
kadm remove-roles -r $R --uusername adm-new --rolename rb7-role
kadm delete roles/rb7-role -r $R
step "100533: realm, client, client scope, sign-in flow, identity provider"
kadm update realms/$R -s accessTokenLifespan=600
cl=$(kadm create clients -r $R -s clientId=rb7-tmp -i); kadm update clients/$cl -r $R -s description=changed; kadm delete clients/$cl -r $R
cs=$(kadm create client-scopes -r $R -s name=rb7-scope -s protocol=openid-connect -i); kadm delete client-scopes/$cs -r $R
kadm create authentication/flows/browser/copy -r $R -s newName=rb7-flow >/dev/null
fl=$(kadm get authentication/flows -r $R | python3 -I -c 'import json,sys;print([f["id"] for f in json.load(sys.stdin) if f["alias"]=="rb7-flow"][0])')
kadm delete authentication/flows/$fl -r $R
kadm create identity-provider/instances -r $R -s alias=rb7-idp -s providerId=oidc -s enabled=false \
  -s 'config.clientId=x' -s 'config.clientSecret=x' -s 'config.authorizationUrl=https://idp.example/auth' \
  -s 'config.tokenUrl=https://idp.example/token' >/dev/null
kadm delete identity-provider/instances/rb7-idp -r $R

# ---- check -----------------------------------------------------------------------------------
step "waiting 15 s for Wazuh, then reading alerts since $START UTC"
sleep 15
for p in $(kubectl -n "$WNS" get pod -l node-type=worker -o jsonpath='{.items[*].metadata.name}'); do
  kubectl -n "$WNS" exec "$p" -- cat /var/ossec/logs/alerts/alerts.json
done > $TMP/alerts.json
python3 -I - "$START" $TMP/alerts.json <<'EOF'
import json, sys, collections
start, path = sys.argv[1], sys.argv[2]
want = [("100501",3,"login succeeded"),("100502",5,"login failed"),("100503",5,"unknown user"),
        ("100504",8,"account locked"),("100505",3,"logout"),("100506",5,"service account login failed"),
        ("100507",4,"other *_ERROR event"),("100508",10,"impersonation"),("100509",7,"MFA/credential removed"),
        ("100510",5,"password/MFA changed"),("100511",8,"account locked (lockout event)"),
        ("100520",10,"brute force, one address"),
        ("100521",10,"brute force, one user"),("100522",12,"success after brute force"),
        ("100530",3,"other admin change"),("100531",5,"admin: users/groups"),("100532",8,"admin: roles"),
        ("100533",8,"admin: realm/client/flow/IdP")]
got = collections.Counter(); kinds = collections.defaultdict(set)
for line in open(path):
    try: a = json.loads(line)
    except ValueError: continue
    r = a.get("rule", {})
    if "keycloak" not in r.get("groups", []) or a.get("timestamp", "")[:19] < start: continue
    # No realm filter: admin events carry the ADMIN's realm (master), not the realm changed.
    got[r["id"]] += 1
    k = a.get("data", {}).get("keycloak", {})
    kinds[r["id"]].add(k.get("resource_type") or k.get("type") or "")
fail = 0
print(f"\n{'rule':7}{'lvl':>4}  {'what':32}{'alerts':>7}  result")
for rid, lvl, what in want:
    n = got.get(rid, 0); fail += n == 0
    extra = ", ".join(sorted(x for x in kinds[rid] if x))
    print(f"{rid:7}{lvl:>4}  {what:32}{n:>7}  {'PASS' if n else 'FAIL'}  {extra}")
print(f"\n{len(want)-fail}/{len(want)} rules produced an alert.")
sys.exit(1 if fail else 0)
EOF
