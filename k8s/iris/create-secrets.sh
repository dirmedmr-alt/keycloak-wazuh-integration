#!/usr/bin/env bash
# Creates the DFIR-IRIS secrets in namespace iris (random values; nothing is written to disk):
#   iris-secrets   database passwords, IRIS secret key + salt, administrator password + API key
#   iris-web-cert  self-signed certificate for nginx (replace with your own for production:
#                  kubectl -n iris create secret tls iris-web-cert --cert=... --key=... )
# Prints the administrator password once. The API key is read later by integrations/iris/setup.sh.
# Run once, before `kubectl apply -k k8s/iris` (re-running it changes the passwords of a new install
# only: the database keeps the first ones).
set -eu
NS=iris
HOST=${1:-iris.local}
kubectl get ns $NS >/dev/null 2>&1 || kubectl create ns $NS
if kubectl -n $NS get secret iris-secrets >/dev/null 2>&1; then
  echo "iris-secrets already exists: not changed"
else
  rnd() { openssl rand -hex "$1"; }
  ADM_PW="$(openssl rand -base64 18 | tr -d '/+=')Aa1!"
  kubectl -n $NS create secret generic iris-secrets \
    --from-literal=POSTGRES_PASSWORD="$(rnd 24)" \
    --from-literal=POSTGRES_ADMIN_PASSWORD="$(rnd 24)" \
    --from-literal=IRIS_SECRET_KEY="$(rnd 32)" \
    --from-literal=IRIS_SECURITY_PASSWORD_SALT="$(rnd 16)" \
    --from-literal=IRIS_ADM_PASSWORD="$ADM_PW" \
    --from-literal=IRIS_ADM_API_KEY="$(rnd 32)" >/dev/null
  echo "IRIS administrator: user 'administrator', password: $ADM_PW"
  echo "(stored in secret iris/iris-secrets, key IRIS_ADM_PASSWORD)"
fi
if kubectl -n $NS get secret iris-web-cert >/dev/null 2>&1; then
  echo "iris-web-cert already exists: not changed"
else
  d=$(mktemp -d)
  openssl req -x509 -nodes -newkey rsa:2048 -days 825 -subj "/CN=$HOST" \
    -addext "subjectAltName=DNS:$HOST,DNS:localhost" -keyout "$d/tls.key" -out "$d/tls.crt" 2>/dev/null
  kubectl -n $NS create secret tls iris-web-cert --cert="$d/tls.crt" --key="$d/tls.key" >/dev/null
  rm -rf "$d"
  echo "iris-web-cert created (self-signed, CN=$HOST)"
fi
