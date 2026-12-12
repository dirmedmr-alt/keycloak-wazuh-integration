#!/usr/bin/env bash
# Stores the VirusTotal API key for the playbooks in the secret <namespace>/wazuh-virustotal.
# The key is typed (or pasted) without being shown, and is never written to a file or the history.
#   bash integrations/iris/set-virustotal-key.sh
set -eu
NS=${NAMESPACE:-wazuh}             # namespace of the Wazuh managers (NAMESPACE=siem ...)
echo "Kubernetes cluster: $(kubectl config current-context)"
read -rs -p "VirusTotal API key (not shown): " VTKEY; echo
VTKEY=$(printf '%s' "$VTKEY" | tr -d '[:space:]')
if [ ${#VTKEY} -ne 64 ]; then
  echo "That is ${#VTKEY} characters; a VirusTotal API key has 64. Nothing changed."; exit 1
fi
kubectl -n "$NS" create secret generic wazuh-virustotal --from-literal=api-key="$VTKEY" \
  --dry-run=client -o yaml | kubectl apply -f -
unset VTKEY
echo "Done: the managers see the new key within about a minute."
