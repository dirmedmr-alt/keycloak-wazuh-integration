#!/bin/bash
# Sets up YARA scanning on an Ubuntu Wazuh agent (run as root, after `apt-get install yara`):
#  - rules: YARA Forge "core" (curated public YARA rules, https://yarahq.github.io/) + local rules
#  - compiled once with yarac into /var/ossec/etc/yara/rules.yarc (fast loading per scan)
#  - the active-response script that scans files reported by file-integrity monitoring
# Usage: setup-yara.sh <folder holding wazuh-yara-scan.sh and local.yar>
# Re-run it to refresh the YARA Forge rules (e.g. weekly from cron).
set -eu
SRC=${1:?usage: setup-yara.sh <folder with wazuh-yara-scan.sh and local.yar>}
D=/var/ossec/etc/yara
install -d -o root -g wazuh -m 0750 "$D"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

curl -fsSL --max-time 120 -o "$T/core.zip" \
  https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip
python3 -c 'import sys,zipfile; z=zipfile.ZipFile(sys.argv[1]); n=[x for x in z.namelist() if x.endswith(".yar")][0]; open(sys.argv[2],"wb").write(z.read(n))' \
  "$T/core.zip" "$T/yara-forge-core.yar"
cp "$SRC/local.yar" "$T/local.yar"

# compile both into one file; keep the previous rules if compiling fails
if yarac -w "$T/yara-forge-core.yar" "$T/local.yar" "$T/rules.yarc"; then
  install -o root -g wazuh -m 0640 "$T/rules.yarc" "$D/rules.yarc"
  install -o root -g wazuh -m 0640 "$T/yara-forge-core.yar" "$D/yara-forge-core.yar"
  install -o root -g wazuh -m 0640 "$T/local.yar" "$D/local.yar"
else
  echo "yarac failed: previous rules kept" >&2; exit 1
fi
install -o root -g wazuh -m 0750 "$SRC/wazuh-yara-scan.sh" /var/ossec/active-response/bin/wazuh-yara-scan.sh
n() { grep -c -E '^\s*((private|global) )*rule ' "$1" || true; }
echo "YARA rules: $(n "$D/yara-forge-core.yar") from YARA Forge core + $(n "$D/local.yar") local"
echo "compiled: $(stat -c %s "$D/rules.yarc") bytes"
