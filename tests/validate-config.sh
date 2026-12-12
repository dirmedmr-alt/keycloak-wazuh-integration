#!/usr/bin/env bash
# Checks a whole manager configuration BEFORE it reaches the managers: the ossec.conf (master.conf
# or worker.conf) together with all custom rules and decoders, with Wazuh's own checks
# (wazuh-analysisd, -execd, -maild, -integratord -t), in a throwaway pod from your manager image.
# Nothing on the running managers is touched. CDB lists named in ossec.conf get an empty stand-in.
#
# Usage: ./validate-config.sh <ossec.conf> <rules dir> <decoders dir> [namespace] [image]
#   e.g. ./validate-config.sh wazuh/wazuh_managers/wazuh_conf/worker.conf rules/ decoders/ siem
set -u
CONF=${1:?usage: validate-config.sh <ossec.conf> <rules dir> <decoders dir> [namespace] [image]}
RULES=${2:?rules dir}; DECODERS=${3:?decoders dir}
NS=${4:-wazuh}
IMAGE=${5:-$(kubectl -n "$NS" get sts wazuh-manager-master -o jsonpath='{.spec.template.spec.containers[0].image}')}
echo "checking $CONF + $RULES + $DECODERS with $IMAGE"
T=$(mktemp -d); mkdir "$T/rules" "$T/decoders"
cp "$RULES"/*.xml "$T/rules/" 2>/dev/null; cp "$DECODERS"/*.xml "$T/decoders/" 2>/dev/null; cp "$CONF" "$T/ossec.conf"
out=$(COPYFILE_DISABLE=1 tar -C "$T" -cf - rules decoders ossec.conf 2>/dev/null |
  kubectl -n "$NS" run "conftest-$RANDOM" --rm -i --quiet --restart=Never --image="$IMAGE" \
  --image-pull-policy=IfNotPresent --command -- sh -c '
    cd /var/ossec/etc; tar -xf - --no-same-owner 2>/dev/null
    cp ../data_tmp/exclusion/var/ossec/etc/internal_options.conf .
    for l in $(sed -n "s|.*<list>etc/lists/\(.*\)</list>.*|\1|p" ossec.conf); do
      [ -e "lists/$l" ] || echo "198.51.100.1:stand-in" > "lists/$l"; done
    chown -R root:wazuh . ; chmod -R g+rX .
    for d in analysisd execd maild integratord; do
      /var/ossec/bin/wazuh-$d -t > /tmp/$d.log 2>&1; echo "$d exit=$?"; done
    grep -hE "ERROR|CRITICAL|\(7617\).* rule .1[0-9]{5}." /tmp/*.log | head -10' 2>&1)
rm -rf "$T"
echo "$out"
if echo "$out" | grep -qE 'exit=[1-9]' || echo "$out" | grep -q '(7617)'; then
  echo "FAILED: do not deploy this configuration"; exit 1; fi
echo "OK: the configuration loads"
