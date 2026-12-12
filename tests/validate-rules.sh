#!/usr/bin/env bash
# Checks a Wazuh rules file BEFORE it reaches the managers.
# Starts a throwaway pod from the same Wazuh manager image, loads the file next to the
# built-in ruleset and runs Wazuh's own check (wazuh-analysisd -t). Nothing on the running
# managers is touched. A rules file that fails this check stops the rule engine
# (wazuh-analysisd) on every manager at its next restart: never deploy one.
#
# Usage: ./validate-rules.sh <rules file> [namespace] [image]
#        DECODERS=<decoders file> ./validate-rules.sh <rules file>   (rules that need their own decoder)
#   image: the image of your manager pods, e.g. wazuh/wazuh-manager:4.14.11
#          kubectl -n wazuh get sts wazuh-manager-master -o jsonpath='{..image}'
set -u
FILE=${1:?usage: validate-rules.sh <rules file> [namespace] [image]}
NS=${2:-wazuh}
IMAGE=${3:-$(kubectl -n "$NS" get sts wazuh-manager-master -o jsonpath='{.spec.template.spec.containers[0].image}')}
NAME=$(basename "$FILE")   # keep the real name: Wazuh loads rule files in name order
DEC=${DECODERS:-}
echo "checking $FILE with $IMAGE"
# rules file (and decoders file) sent as one tar stream
payload() { d=$(mktemp -d); mkdir "$d/rules" "$d/decoders"; cp "$FILE" "$d/rules/$NAME"
  [ -n "$DEC" ] && cp "$DEC" "$d/decoders/$(basename "$DEC")"; COPYFILE_DISABLE=1 tar --no-xattrs -C "$d" -cf - rules decoders 2>/dev/null || tar -C "$d" -cf - rules decoders; rm -rf "$d"; }
out=$(kubectl -n "$NS" run "ruletest-$RANDOM" --rm -i --quiet --restart=Never --image="$IMAGE" \
  --image-pull-policy=IfNotPresent --env="NAME=$NAME" --command -- sh -c '
    cd /var/ossec/etc
    cp ../data_tmp/exclusion/var/ossec/etc/internal_options.conf .
    tar -xf - --no-same-owner 2>/dev/null
    chown root:wazuh internal_options.conf rules/* decoders/*
    chmod 640 internal_options.conf rules/* decoders/*
    /var/ossec/bin/wazuh-analysisd -t > /tmp/t.log 2>&1; rc=$?
    grep -E "ERROR|CRITICAL" /tmp/t.log
    # a parent rule (if_sid) that does not exist when a custom rule loads: the link is dropped
    grep -E "\(7617\).* of rule .1[0-9]{5}." /tmp/t.log
    echo "exit=$rc"' < <(payload) 2>&1)
echo "$out" | grep -v -E 'Rule tree threshold|^exit='
if echo "$out" | grep -q "^exit=0$" && ! echo "$out" | grep -q "(7617)"; then echo "OK: the rules load"; else echo "FAILED: do not deploy this file"; exit 1; fi
