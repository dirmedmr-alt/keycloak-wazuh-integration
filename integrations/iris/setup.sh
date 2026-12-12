#!/usr/bin/env bash
# Gives the Wazuh managers the IRIS API key: copies it from the IRIS secret (namespace iris,
# created by k8s/iris/create-secrets.sh) into the secret wazuh/wazuh-iris, mounted on the managers
# at /run/secrets/iris/api-key. With an IRIS installed elsewhere: IRIS_API_KEY=<key> setup.sh
# Namespace of the managers: NAMESPACE=siem setup.sh (default wazuh).
# Then restart the managers (kubectl -n <namespace> rollout restart sts/wazuh-manager-master sts/wazuh-manager-worker).
set -eu
NS=${NAMESPACE:-wazuh}             # namespace of the Wazuh managers
KEY=${IRIS_API_KEY:-$(kubectl -n iris get secret iris-secrets -o jsonpath='{.data.IRIS_ADM_API_KEY}' | base64 -d)}
[ -n "$KEY" ] || { echo "no API key found"; exit 1; }
kubectl -n "$NS" create secret generic wazuh-iris --from-literal=api-key="$KEY" \
  --dry-run=client -o yaml | kubectl apply -f - >/dev/null
echo "secret $NS/wazuh-iris set"
