# Keycloak → Wazuh integration (Kubernetes)

Every Keycloak login (success and failure) and every Keycloak admin change
(user created/deleted, role granted, realm / client / login-flow changed …)
becomes a Wazuh alert.

```
Keycloak pod ──syslog UDP 514──▶ Service wazuh-syslog ──▶ Wazuh worker(s) ──▶ decoders + rules ──▶ indexer / dashboard
 (jboss-logging event listener)        (namespace wazuh)
```

## Layout
| Path | What |
|------|------|
| `ruleset/` | Keycloak decoders + rules; Linux server rules (`rules/0600-…`) and agent config (`agent/agent.conf`); kustomization makes them ConfigMaps |
| `k8s/wazuh-kubernetes/` | Official Wazuh Kubernetes manifests v4.14.11 (unchanged) |
| `k8s/wazuh-overlay/` | Our additions on top of Wazuh: syslog listener on the workers, `wazuh-syslog` Service, ruleset mounted on master + workers |
| `k8s/keycloak/values-local.yaml` | Keycloak Helm values (codecentric/keycloakx 7.4.0). The "Wazuh: event logging" env block is what production needs |
| `scripts/setup-keycloak.sh` | Turns on user + admin events in the realms |
| `scripts/simulate-events.sh` | Creates real events (logins, lockout, user/role/realm changes) |
| `scripts/generate-all-events.sh` | Creates real events for EVERY rule in a test realm `rb7-events`, then checks each rule alerted (18/18) |
| `tests/run_logtest.sh` | Runs `samples/` through `wazuh-logtest` and checks each rule |
| `tests/run_logtest_linux.sh` | Same for the log-based Linux server rules |
| `scripts/linux-agent/test-agent-rules.sh` | Runs `generate-events.sh` in the Ubuntu VM and checks every Linux rule alerted (29/29) |

## What has to be set in production
1. **Keycloak (Helm values → `extraEnv`)**: the "Wazuh: event logging" block in `k8s/keycloak/values-local.yaml`
   (`KC_LOG=console,syslog`, endpoint `wazuh-syslog.wazuh.svc.cluster.local:514`, UDP, success level INFO).
   UDP, not TCP: with TCP, Keycloak keeps writing into a dead connection after a Wazuh worker restart.
2. **Keycloak realms** (every realm, including `master`): Realm settings → Events →
   event listener `jboss-logging`; User events ON; **Admin events ON** (without it, admin changes are not logged).
   `scripts/setup-keycloak.sh` does this with kcadm.
3. **Wazuh**: apply the overlay changes to your Wazuh deployment: syslog `<remote>` in the worker `ossec.conf`,
   the `wazuh-syslog` Service, and the ruleset ConfigMap mounted on master + workers.
   Narrow `<allowed-ips>` to your cluster's pod CIDR.
4. If a NetworkPolicy is in place: allow keycloak namespace → wazuh namespace UDP 514.

## Alerts
| ID | Level | What |
|----|-------|------|
| 100501 | 3 | Login succeeded |
| 100502 | 5 | Login failed |
| 100503 | 5 | Login with unknown user |
| 100504 | 8 | Account locked / disabled (brute-force protection) |
| 100505 | 3 | Logout |
| 100506 | 5 | Client (service account) login failed |
| 100507 | 4 | Other *_ERROR events (token, refresh …) |
| 100508 | 10 | Impersonation |
| 100509 | 7 | MFA / credential removed |
| 100510 | 5 | Password / MFA changed or reset |
| 100511 | 8 | Account locked by brute-force protection (lockout event) |
| 100520 | 10 | Brute force: 8+ failures from one IP in 2 min |
| 100521 | 10 | 8+ failures for one user in 5 min |
| 100522 | 12 | Success from an IP right after a brute force from it |
| 100530 | 3 | Any admin change |
| 100531 | 5 | Admin: user / group created, changed, deleted |
| 100532 | 8 | Admin: role created / granted / removed |
| 100533 | 8 | Admin: realm, auth flow, client, IdP change |

## Linux server rules (Ubuntu agents)
Rules `0600-linux_server_rules.xml` (IDs 100600-100699) on top of Wazuh's built-in Linux rules, plus a
centralized `agent.conf` (agent group `default`, mounted on the master) that turns on real-time file
monitoring of `/etc`, users' crontabs and `authorized_keys`, and a listening-ports check (`ss`, every 60 s).
Agents must allow commands from the manager: `logcollector.remote_commands=1` in
`/var/ossec/etc/local_internal_options.conf`.

| ID | Level | What | Built on |
|----|-------|------|----------|
| 100601 | 10 | SSH password login attempt as root | 5760 / 5716 |
| 100602 | 12 | SSH login as root succeeded | 5715 |
| 100603 | 10 | SSH key added/changed in `authorized_keys` | FIM 550 / 554 |
| 100610 | 8 | Root shell with sudo (`su`, `bash`, `sh` …) | 5402 |
| 100611 | 10 | 3 wrong sudo passwords in 2 min | 5401 |
| 100612 | 10 | User added to the sudo group | 2947 (level 5) |
| 100613 | 10 | `/etc/sudoers*` changed | FIM |
| 100614 | 8 | Password changed with sudo (`chpasswd`, `passwd`) | 5402 |
| 100620 | 12 | User with UID 0 created | 5902 |
| 100621 | 8 | `/etc/passwd`, `shadow`, `group`, `gshadow` changed | FIM 550 |
| 100622 | 10 | Cron job added/changed | FIM |
| 100623 | 10 | systemd service added/changed | FIM |
| 100624 | 10 | sshd configuration changed | FIM |
| 100630 | 10 | Network/password-cracking tool installed (nmap, hydra …) | 2902 |
| 100640 | 8 | Listening ports changed | command output |
| 100641 | 8 | ufw changed with sudo | 5402 |
| 100642 | 8 | ufw rules files changed | FIM |

Built-in rules still in use: SSH 5715/5760/5710/5763/40112, sudo 5402/5401/5405, accounts 5901/5902/5903,
packages 2902/2903.

## Local lab (Docker Desktop Kubernetes)
```bash
bash k8s/wazuh-kubernetes/wazuh/certs/indexer_cluster/generate_certs.sh
bash k8s/wazuh-kubernetes/wazuh/certs/dashboard_http/generate_certs.sh
kubectl apply -k k8s/wazuh-overlay
helm repo add codecentric https://codecentric.github.io/helm-charts
helm upgrade --install keycloak codecentric/keycloakx --version 7.4.0 -n keycloak --create-namespace -f k8s/keycloak/values-local.yaml
scripts/setup-keycloak.sh
scripts/simulate-events.sh
tests/run_logtest.sh
# access
kubectl port-forward -n keycloak svc/keycloak-keycloakx-http 8080:80   # http://localhost:8080  admin / admin
kubectl port-forward -n wazuh svc/dashboard 8443:443                  # https://localhost:8443 admin / SecretPassword
```
Remove: `helm uninstall keycloak -n keycloak; kubectl delete -k k8s/wazuh-overlay; kubectl delete ns keycloak`

## License
MIT (see `LICENSE`), except `k8s/wazuh-kubernetes/`: an unmodified copy of Wazuh's official
Kubernetes manifests (v4.14.11), distributed under their own license, GPL-2.0 (`k8s/wazuh-kubernetes/LICENSE`).
