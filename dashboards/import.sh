#!/usr/bin/env bash
# Imports the Security Pack dashboards into the Wazuh dashboard (overwrites earlier versions of them).
#   DASHBOARD_URL=https://localhost:8443 DASHBOARD_USER=admin DASHBOARD_PASSWORD=... dashboards/import.sh
# (with a port-forward: kubectl -n wazuh port-forward svc/dashboard 8443:443)
# Same as: Dashboards management -> Saved objects -> Import -> wazuh-security-pack.ndjson (overwrite).
set -eu
URL=${DASHBOARD_URL:-https://localhost:8443}
USER=${DASHBOARD_USER:-admin}
: "${DASHBOARD_PASSWORD:?set DASHBOARD_PASSWORD}"
FILE=$(dirname "$0")/wazuh-security-pack.ndjson
# -k: the dashboard usually has a self-signed certificate
curl -sk -u "$USER:$DASHBOARD_PASSWORD" -H 'osd-xsrf: true' \
  -X POST "$URL/api/saved_objects/_import?overwrite=true" --form file=@"$FILE" |
  python3 -c 'import json,sys; r=json.load(sys.stdin)
print("imported:", r.get("successCount"), "objects" if r.get("success") else "")
for e in r.get("errors", []): print("ERROR", e.get("id"), e.get("error"))
sys.exit(0 if r.get("success") else 1)'
