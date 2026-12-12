#!/bin/sh
# Builds Wazuh CDB lists from threat-intelligence feeds and uploads them through the Wazuh API
# (the master stores them; the cluster copies them to the workers):
#   ti-malicious-ip     known-bad IPv4 addresses   value = the feeds that list it
#   ti-malware-sha256   known malware file hashes  value = the malware family
# The managers only reload lists when they restart: if a list changed, the script checks the
# whole configuration of every node and restarts the cluster only if every node says OK.
#
# Runs in the CronJob of k8s/ (alpine + curl), or by hand anywhere with sh, curl, awk, sort, unzip.
# Env:
#   WAZUH_API_URL      default https://wazuh.wazuh.svc:55000
#   WAZUH_API_USER / WAZUH_API_PASSWORD   (the wazuh-api-cred secret)
#   LOCAL_IP_FILE      optional: your own IPs to flag, one per line (# comments allowed)
#   LOCAL_HASH_FILE    optional: your own SHA-256 hashes, "hash" or "hash:name" per line
#   ABUSECH_AUTH_KEY   optional: free abuse.ch Auth-Key (https://auth.abuse.ch/). Adds ThreatFox
#                      IPs (last 90 days, confidence >= 50) and the malware hashes of ThreatFox and
#                      MalwareBazaar. The key is part of the download URL: never printed.
#   RESTART            "yes" (default) or "no": restart the cluster when a list changed
#   DRY_RUN            "yes": build the lists, print a summary, upload nothing
set -eu
API=${WAZUH_API_URL:-https://wazuh.wazuh.svc:55000}
RESTART=${RESTART:-yes}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
log() { echo "$(date -u +%H:%M:%S) $*"; }
IP_RE='^[0-9]{1,3}(\.[0-9]{1,3}){3}$'

# ---- 1. download -----------------------------------------------------------------------------
fetch() {  # name url : plain-text feed, keeps only lines that are a bare IPv4 address
  if curl -fsSL --max-time 120 "$2" -o "$W/$1.raw"; then
    tr -d '\r' < "$W/$1.raw" | grep -E -o "$IP_RE" | sort -u > "$W/$1.ips" || true
    log "feed $1: $(wc -l < "$W/$1.ips") IPs"
  else
    log "feed $1: download FAILED, skipped"; : > "$W/$1.ips"
  fi
}
fetch blocklist.de-ssh   https://lists.blocklist.de/lists/ssh.txt
fetch et-compromised     https://rules.emergingthreats.net/blockrules/compromised-ips.txt
fetch cins-army          https://cinsscore.com/list/ci-badguys.txt
fetch feodo-c2           https://feodotracker.abuse.ch/downloads/ipblocklist.txt

: > "$W/hashes"   # "sha256 family" lines, all sources
if [ -n "${ABUSECH_AUTH_KEY:-}" ]; then
  # ThreatFox, all IOCs (zip): columns "first_seen","ioc_id","ioc_value","ioc_type",...,"malware_printable"(8),...,"confidence_level"(10)
  if curl -fsS --max-time 300 -o "$W/tf.zip" "https://threatfox-api.abuse.ch/v2/files/exports/$ABUSECH_AUTH_KEY/full.csv.zip" 2>/dev/null \
     && unzip -p "$W/tf.zip" > "$W/tf.csv" 2>/dev/null; then
    now=$(date -u +%s); cut=$((now - 90*86400))
    since=$(date -u -d "@$cut" +%Y-%m-%d 2>/dev/null || date -u -r "$cut" +%Y-%m-%d)
    tr -d '\r' < "$W/tf.csv" | grep -v '^#' | awk -F'", "' -v since="$since" '
      { gsub(/^"|"$/, "", $1); gsub(/"$/, "", $15); fam=$8; gsub(/[ :,]/, "_", fam) }
      $4=="ip:port" && substr($1,1,10)>=since && $10+0>=50 { split($3, a, ":"); print a[1] > "'"$W"'/threatfox.ips" }
      $4=="sha256_hash" { print tolower($3)" "fam > "'"$W"'/tf.hashes" }'
    sort -u -o "$W/threatfox.ips" "$W/threatfox.ips" 2>/dev/null || : > "$W/threatfox.ips"
    grep -E "^[0-9a-f]{64} " "$W/tf.hashes" >> "$W/hashes" 2>/dev/null || true
    log "feed threatfox: $(wc -l < "$W/threatfox.ips") IPs (since $since, confidence >= 50), $(wc -l < "$W/tf.hashes" 2>/dev/null || echo 0) hashes"
  else log "feed threatfox: download FAILED, skipped"; fi
  # MalwareBazaar, last days: columns "first_seen","sha256_hash"(2),...,"signature"(9)
  if curl -fsS --max-time 300 -o "$W/mb.csv" "https://mb-api.abuse.ch/v2/files/exports/$ABUSECH_AUTH_KEY/recent.csv" 2>/dev/null; then
    tr -d '\r' < "$W/mb.csv" | grep -v '^#' | awk -F'", "' '{ fam=$9; gsub(/[ :,]/, "_", fam); if (fam=="n/a"||fam=="") fam="malware"; print tolower($2)" "fam }' \
      | grep -E "^[0-9a-f]{64} " > "$W/mb.hashes" || true
    cat "$W/mb.hashes" >> "$W/hashes"
    log "feed malwarebazaar: $(wc -l < "$W/mb.hashes") hashes"
  else log "feed malwarebazaar: download FAILED, skipped"; fi
fi
if [ -n "${LOCAL_IP_FILE:-}" ] && [ -f "$LOCAL_IP_FILE" ]; then
  sed 's/#.*//' "$LOCAL_IP_FILE" | tr -d ' \r' | grep -E -o "$IP_RE" | sort -u > "$W/local.ips" || true
  log "local IP list: $(wc -l < "$W/local.ips") IPs"
fi
if [ -n "${LOCAL_HASH_FILE:-}" ] && [ -f "$LOCAL_HASH_FILE" ]; then
  sed 's/#.*//' "$LOCAL_HASH_FILE" | tr -d ' \r' | awk -F: 'tolower($1) ~ /^[0-9a-f]{64}$/ { print tolower($1)" "($2==""?"local":$2) }' > "$W/local.hashes"
  cat "$W/local.hashes" >> "$W/hashes"
  log "local hash list: $(wc -l < "$W/local.hashes") hashes"
fi

# ---- 2. build the CDB lists ("key:value") -------------------------------------------------------------
merge() { sort -k1,1 | awk '{ if ($1==k) { if (index(","v",", ","$2",")==0) v=v","$2 } else { if (k!="") print k":"v; k=$1; v=$2 } } END { if (k!="") print k":"v }'; }
for f in "$W"/*.ips; do src=$(basename "$f" .ips); awk -v s="$src" '{print $1" "s}' "$f"; done | merge > "$W/ti-malicious-ip"
merge < "$W/hashes" > "$W/ti-malware-sha256"
nip=$(wc -l < "$W/ti-malicious-ip"); nh=$(wc -l < "$W/ti-malware-sha256")
log "ti-malicious-ip: $nip unique IPs; ti-malware-sha256: $nh unique hashes"
# never upload a list that is empty or suspiciously small (feeds down): keep the previous one
lists="ti-malicious-ip"
if [ "$nip" -lt 100 ] && [ "${ALLOW_SMALL:-no}" != "yes" ]; then log "fewer than 100 IPs: NOT uploading"; exit 1; fi
if [ "$nh" -ge 100 ] || [ "${ALLOW_SMALL:-no}" = "yes" ]; then lists="$lists ti-malware-sha256"
else log "fewer than 100 hashes (no Auth-Key or feed down): ti-malware-sha256 not uploaded"; fi
if [ "${DRY_RUN:-no}" = "yes" ]; then for l in $lists; do head -2 "$W/$l"; done; log "dry run: nothing uploaded"; exit 0; fi

# ---- 3. upload through the Wazuh API ------------------------------------------------------------
: "${WAZUH_API_USER:?set WAZUH_API_USER}" "${WAZUH_API_PASSWORD:?set WAZUH_API_PASSWORD}"
TOKEN=$(curl -fsSk -u "$WAZUH_API_USER:$WAZUH_API_PASSWORD" -X POST "$API/security/user/authenticate?raw=true")
A() { curl -fsSk -H "Authorization: Bearer $TOKEN" "$@"; }
changed=0
for l in $lists; do
  old=$(A "$API/lists/files/$l?raw=true" 2>/dev/null | sort | md5sum | cut -d' ' -f1 || true)
  new=$(sort "$W/$l" | md5sum | cut -d' ' -f1)
  if [ "$old" = "$new" ]; then log "$l unchanged"; continue; fi
  A -X PUT -H 'Content-Type: application/octet-stream' --data-binary @"$W/$l" "$API/lists/files/$l?overwrite=true" > /dev/null
  log "uploaded $l"; changed=1
done
[ $changed = 1 ] || { log "no list changed: no restart"; exit 0; }

# ---- 4. check every node, then restart so the managers load the new lists -------------------------
[ "$RESTART" = "yes" ] || { log "RESTART=no: the new lists load at the next restart"; exit 0; }
# Right after an upload the API can answer 500 for a while (the master is still handling the
# new file): try the check up to 6 times, 20 s apart.
i=1
while [ $i -le 6 ]; do
  sleep 20
  val=$(A "$API/cluster/configuration/validation" 2>/dev/null || true)
  if echo "$val" | grep -q '"total_failed_items": *0'; then
    A -X PUT "$API/cluster/restart" > /dev/null
    log "configuration OK on every node: cluster restart requested"; exit 0
  fi
  if echo "$val" | grep -q '"failed_items": *\[ *{'; then
    log "configuration check FAILED, NOT restarting: $val"; exit 1   # a real error: don't retry
  fi
  log "configuration check not available yet (attempt $i/6)"; i=$((i+1))
done
log "configuration check never answered: NOT restarting. The new lists load at the next restart."
exit 1
