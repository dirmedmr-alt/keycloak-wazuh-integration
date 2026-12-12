# Wazuh Kubernetes Security Pack

A ready-to-use security pack for [Wazuh](https://wazuh.com) running on Kubernetes: tested detection
rules, threat intelligence, malware detection, command monitoring and automatic responses for
Linux servers and Keycloak, deployed with Kustomize on top of the official Wazuh manifests.

Wazuh is the SIEM (collection, rules engine, indexer, dashboard). This pack adds what a security
team needs on day one, and every rule in it was tested with real events.

| Pack | What it detects / does | Rules |
|------|------------------------|-------|
| **Keycloak** | Logins, brute force, admin changes (users, roles, realms, clients, flows) | 100501-100533 |
| **Linux servers** | Root SSH, sudo abuse, new UID 0, cron/systemd/sshd changes, SSH keys, hacking tools, new listening ports | 100601-100642 |
| **Threat intelligence** | Logins from known-bad IPs, files with known-malware hashes (free feeds, refreshed daily) | 100701-100710 |
| **Malware** | ClamAV on-access scanning, YARA (YARA Forge) scans of new files | 100720-100732 |
| **Command monitoring** (auditd) | Reverse shells, curl-pipe-shell, programs run from /tmp, log wiping, auditing disabled, web shells, miners, shadow reads, kernel modules | 100750-100780 |
| **Active response** | Blocks attacking IPs (10 min), quarantines malware files, kills reverse shells | 100800-100807 |

For the security team: **6 dashboards** (one import file), **email alerts** (level 10+), a **daily
summary email** with the high alerts attached as CSV, and **scheduled reports** in the dashboard.

**Incident cases**: alerts of level 10+ go to [DFIR-IRIS](https://dfir-iris.org) (open-source incident
response platform) where the team triages them, groups them into cases and writes the incident report.

**Automated playbooks**: VirusTotal reputation of file hashes and public IPs added to the IRIS alerts;
malware, reverse shells and logins from threat-intel IPs open an IRIS case with an analyst checklist.

## Layout
| Path | What |
|------|------|
| `ruleset/` | Decoders, rules and the centralized agent configuration (`agent/agent.conf`); the kustomization makes them ConfigMaps |
| `k8s/wazuh-kubernetes/` | Official Wazuh Kubernetes manifests v4.14.11 (unchanged) |
| `k8s/wazuh-overlay/` | The pack on top of Wazuh: rule mounts on master + workers, syslog listener, manager config (lists, active responses) |
| `k8s/keycloak/values-local.yaml` | Keycloak Helm values (codecentric/keycloakx); the "Wazuh: event logging" block is what production needs |
| `threat-intel/` | Daily CronJob that downloads the feeds and uploads the CDB lists through the Wazuh API |
| `scripts/linux-agent/` | Agent-side setup: ClamAV, YARA, auditd, active-response scripts, and live tests |
| `dashboards/` | The dashboards (`wazuh-security-pack.ndjson`, built by `build_dashboards.py`), import and report scripts |
| `k8s/mail/` | SMTP relay for email (Postfix); `lab/` a mail catcher (Mailpit) for tests |
| `k8s/iris/` | DFIR-IRIS v2.4.29 on Kubernetes (namespace `iris`) and its secrets script |
| `integrations/iris/` | Wazuh integration that creates IRIS alerts, and the automated playbooks (`playbooks.py`) |
| `daily-summary/` | Daily summary email (CronJob): counts, top detections, latest critical alerts, CSV of high alerts |
| `scripts/` | Keycloak setup and event generators |
| `tests/`, `samples/` | `wazuh-logtest` checks with sample events; `validate-rules.sh` / `validate-config.sh` check rules and manager configurations before deploying |

## Configuration: what to set and where

The repository works as-is in the local lab. For your own environment, set these values before
installing. `master.conf` and `worker.conf` are in `k8s/wazuh-overlay/`: change **both** the same way.

| Setting | Where | Default / example |
|---|---|---|
| Namespace of Wazuh | `namespace:` in each `kustomization.yml`; addresses `*.wazuh.svc` in `threat-intel/k8s/cronjob.yaml`, `daily-summary/k8s/cronjob.yaml`, `master.conf` / `worker.conf`; `NAMESPACE=` for `integrations/iris/*.sh` | `wazuh` |
| **Never-block list** (automatic IP blocking skips these: admins, VPN, monitoring, jump hosts) | `<white_list>` lines in `<global>` of `master.conf` / `worker.conf` | lab value `192.168.200.1`: replace |
| Where Keycloak syslog may come from | `<allowed-ips>` in the `<remote>` block of `worker.conf` | private ranges; narrow to your pod CIDR |
| Your own malicious IPs / hashes | `threat-intel/lists/local-ip.txt`, `local-sha256.txt` | lab test entries: replace |
| abuse.ch key (optional, more threat feeds) | secret `wazuh-ti-feeds`, key `abusech-auth-key` (section 2) | none |
| Mail server, account, password | secret `wazuh-mail-relay` (section 6) | — |
| Alert e-mail sender / recipients | `<email_from>`, `<email_to>` in `<global>` of `master.conf` / `worker.conf` | `example.com` |
| Alert level that sends e-mail | `<email_alert_level>` in `<alerts>` | 10 |
| Daily summary sender, recipients, dashboard link | `MAIL_FROM`, `MAIL_TO`, `DASHBOARD_URL` in `daily-summary/k8s/cronjob.yaml` | `example.com` |
| Web server account watched for web shells | the `euid=33` lines of `scripts/linux-agent/audit/wazuh.rules` | `www-data` (33) |
| IRIS host name | `SERVER_NAME` in `k8s/iris/iris.yaml`; argument of `k8s/iris/create-secrets.sh` | `iris.local` |
| IRIS certificate | secret `iris-web-cert` in namespace `iris` (self-signed by `create-secrets.sh`) | self-signed |
| IRIS storage | `storageClassName` on the two volumes of `k8s/iris/iris.yaml` (none = cluster default) | cluster default |
| Alert level sent to IRIS | `<level>` of the `<integration>` block in `master.conf` / `worker.conf` | 10 |
| VirusTotal key (optional, playbooks) | secret `wazuh-virustotal`: `bash integrations/iris/set-virustotal-key.sh` | none |
| Passwords of the lab | `k8s/wazuh-kubernetes/` secrets (dashboard `admin` / `SecretPassword` …), `k8s/keycloak/values-local.yaml` | change all of them |

Keys and passwords go only into Kubernetes secrets (the commands above), never into these files.

## Install

### 1. Wazuh (managers)
```bash
kubectl apply -k k8s/wazuh-overlay
```
Before deploying a changed rules file, check it the way the managers will load it: a rules file that
fails stops the rule engine on every manager. Both checks run Wazuh's own `-t` tests in a throwaway pod
from your manager image; nothing on the running managers is touched:
```bash
tests/validate-rules.sh ruleset/rules/0860-command_rules.xml wazuh            # one rules file
DECODERS=ruleset/decoders/0710-malware_decoders.xml tests/validate-rules.sh ruleset/rules/0710-malware_rules.xml
tests/validate-config.sh k8s/wazuh-overlay/worker.conf ruleset/rules ruleset/decoders wazuh   # whole config
``` Note: Wazuh loads built-in and custom rule files
**together in name order**; a rule whose parent (`if_sid`) is in a file loaded later is silently
unlinked (only a warning 7617). The pack's file names (0590 … 0870) are chosen for that.

### 2. Threat intelligence
```bash
kubectl -n wazuh create secret generic wazuh-ti-feeds --from-literal=abusech-auth-key=<key>   # optional, free at auth.abuse.ch
kubectl apply -k threat-intel        # ConfigMap + CronJob wazuh-ti-update
```
The job uses the Wazuh API with the secret `wazuh-api-cred` (keys `username`, `password`) that the
official Wazuh manifests create.
Feeds: blocklist.de, Emerging Threats, CINS, Feodo Tracker, and with the abuse.ch key ThreatFox and
MalwareBazaar. Your own entries: `threat-intel/lists/local-*.txt`. The job uploads the lists, validates
the cluster configuration and restarts the managers (daily, 03:30).

### 3. Linux agents (Ubuntu / Debian)
Install the Wazuh agent, put the servers in the agent group that gets `ruleset/agent/agent.conf`, allow
remote commands (`logcollector.remote_commands=1` in `local_internal_options.conf`), then as root:
```bash
apt-get install -y clamav clamav-daemon yara auditd iptables
scripts/linux-agent/setup-clamav.sh                     # on-access scanning of /tmp, /var/tmp, /dev/shm (detect only)
scripts/linux-agent/yara/setup-yara.sh                  # YARA Forge core rules + active-response scanner
scripts/linux-agent/audit/setup-auditd.sh               # command monitoring rules
scripts/linux-agent/active-response/setup-active-response.sh
```
Live tests (on a test machine): `audit/test-command-rules.sh`, `active-response/test-active-response.sh`.

**Set the active-response white list first**: `<white_list>` in the managers' `ossec.conf` (your
admins, VPN, monitoring, jump hosts). Addresses on it are never blocked.

### 4. Keycloak
Keycloak **25 or later** (remote syslog logging appeared in 25.0.0):
1. Helm values → `extraEnv`: the "Wazuh: event logging" block in `k8s/keycloak/values-local.yaml`
   (`KC_LOG=console,syslog`, endpoint `wazuh-syslog.<namespace>.svc.cluster.local:514`, **UDP**,
   success level INFO). Not TCP: Keycloak keeps writing into a dead connection after a worker restart.
2. Every realm: Realm settings → Events → event listener `jboss-logging`, user events and **admin
   events** ON (`scripts/setup-keycloak.sh` does it with kcadm).
3. A NetworkPolicy, if any, must allow Keycloak → Wazuh workers UDP 514.

### 5. Dashboards
```bash
kubectl -n wazuh port-forward svc/dashboard 8443:443 &
DASHBOARD_PASSWORD=<admin password> dashboards/import.sh        # or: Dashboards management -> Saved objects -> Import
```
Menu -> Dashboards -> "Security Pack - ...":

| Dashboard | For |
|-----------|-----|
| Overview | Severity counts, automatic actions, detections over time by pack, servers, top detections, high-alert list. Start here |
| Keycloak | Logins vs failures, failed users and IPs, failure reasons, realms, admin changes |
| Linux servers | SSH logins and failures by source, who logged in from where, server detections |
| Command monitoring | Suspicious commands by type, by server and login uid, full list, the commands people typed |
| Malware and threat intel | ClamAV / YARA / hash detections with the file, listed IPs seen and their targets |
| Active response | Blocked / released IPs, quarantined files, killed processes, failed actions |

Every list is a saved search: click a row for the whole alert. To change a dashboard, edit
`build_dashboards.py`, run it, and import again (same ids: it overwrites).

### 6. Email alerts and daily summary
Wazuh sends email only over plain SMTP (port 25, no login, no TLS); the relay in `k8s/mail` takes it
and logs in to your mail server.
```bash
kubectl -n wazuh create secret generic wazuh-mail-relay \
  --from-literal=relayhost='[smtp.example.com]:587' \
  --from-literal=username=<mail account> --from-literal=password=<password> \
  --from-literal=allowed-sender-domains=example.com
kubectl apply -k k8s/mail
kubectl apply -k daily-summary
```
- **Alerts**: managers' `ossec.conf` `<global>`: `email_notification yes`, `smtp_server`
  `wazuh-mail-relay.wazuh.svc.cluster.local`, `email_from`, `email_to`; `<alerts>`
  `email_alert_level 10`. Above `email_maxperhour` (30) alerts are grouped into one email.
- **Daily summary** (CronJob `wazuh-daily-summary`, 06:00): set `MAIL_FROM`, `MAIL_TO`, `DASHBOARD_URL`
  in `daily-summary/k8s/cronjob.yaml`. Run it now:
  `kubectl -n wazuh create job --from=cronjob/wazuh-daily-summary summary-now`.
  (It replaces Wazuh's `<reports>`, whose report daemon finds no alerts in 4.14.)
- Test without a mail server: `kubectl apply -f k8s/mail/lab/mailpit.yaml`, point the relay at
  `[mailpit.wazuh.svc.cluster.local]:1025`, read the mail at http://localhost:8025
  (`kubectl -n wazuh port-forward svc/mailpit 8025:8025`).

### 7. Scheduled reports
```bash
DASHBOARD_PASSWORD=<admin password> dashboards/create-reports.sh
```
Every day at 06:00 UTC: a PDF of the Overview dashboard and a CSV of the high alerts, kept in menu ->
Explore -> Reporting (this plugin version does not email them; the daily summary email does).

### 8. Incident cases (DFIR-IRIS)
```bash
k8s/iris/create-secrets.sh iris.example.com     # random passwords + API key; prints the admin password once
kubectl apply -k k8s/iris                       # PostgreSQL, RabbitMQ, IRIS app + worker, nginx (HTTPS)
integrations/iris/setup.sh                      # gives the managers the IRIS API key (secret wazuh-iris)
kubectl apply -k k8s/wazuh-overlay              # integration script + <integration> in ossec.conf
kubectl -n iris port-forward svc/iris-web 9443:443   # https://localhost:9443, user administrator
```
Each Wazuh alert of level 10+ becomes an IRIS **alert**: title = detection, severity from the level
(10-11 Medium, 12-13 High, 14+ Critical), the server as asset, the source IP / file hash as IOCs,
MITRE technique and pack as tags, and the whole Wazuh alert attached. In IRIS: Alerts -> select ->
**Escalate** into a new case, or merge into an open case; then tasks, timeline, evidence, notes and
the case report. One attack often gives several identical Wazuh alerts at the same moment: the
integration sends one IRIS alert per server + rule + file/IP within 2 minutes. Errors of the
integration: `/var/ossec/logs/integrations.log` on the managers.

Resources: about 1 GB of memory in total. For production use your own certificate
(`kubectl -n iris create secret tls iris-web-cert ...`) or an Ingress, and IRIS can log users in
through OIDC (e.g. Keycloak): see the IRIS documentation.

### 9. Automated playbooks
They run right after an alert reaches IRIS (`integrations/iris/playbooks.py`):

| Playbook | When | Does |
|----------|------|------|
| Hash reputation | Malware alerts | SHA-256 of the file (from the alert: the quarantine alert always has it; or the manager's file-integrity database) -> VirusTotal verdict in the IRIS alert note and tags |
| IP reputation | Alerts with a public source IP | VirusTotal verdict, country, network owner |
| Malware case | Known-malware hash (100710), or 5+ VirusTotal engines | IRIS case: contain, find how it arrived, hunt on other servers, persistence, close |
| Reverse-shell case | Every reverse shell | IRIS case: check the kill, how it started, the user's sessions, persistence, contain |
| Suspicious-login case | Login succeeded from a threat-intel IP (100701, 100704) | IRIS case: confirm with the owner, review the session, contain |

One case per server + type + file / IP within 10 minutes. Store the VirusTotal key with
`bash integrations/iris/set-virustotal-key.sh` (asks for it without showing it), or by hand. VirusTotal (optional, free key; only
hashes and public IPs are sent, never files; answers cached 24 h for the free quota of 4/min):
```bash
printf 'VirusTotal API key: '; read -rs VTKEY; echo        # works in bash and zsh; nothing shown
kubectl -n wazuh create secret generic wazuh-virustotal --from-literal=api-key="$VTKEY" \
  --dry-run=client -o yaml | kubectl apply -f -; unset VTKEY
```
Playbook messages: `/var/ossec/logs/integrations.log` on the managers.


## Alerts

### Keycloak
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

### Linux servers
| ID | Level | What | Built on |
|----|-------|------|----------|
| 100601 | 10 | SSH password login attempt as root | 5760 / 5716 |
| 100602 | 12 | SSH login as root succeeded | 5715 |
| 100603 | 10 | SSH key added/changed in `authorized_keys` | FIM 550 / 554 |
| 100610 | 8 | Root shell with sudo (`su`, `bash`, `sh` …) | 5402 |
| 100611 | 10 | 3 wrong sudo passwords in 2 min | 5401 |
| 100612 | 10 | User added to the sudo group | 2947 |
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

### Threat intelligence and malware
| ID | Level | What |
|----|-------|------|
| 100701 | 12 | SSH login **succeeded** from a listed IP |
| 100702 / 100703 | 8 | SSH wrong password / unknown user from a listed IP |
| 100704 / 100705 | 12 / 8 | Keycloak login succeeded / failed from a listed IP |
| 100710 | 14 | New or changed file whose SHA-256 is a known malware hash |
| 100720 | 12 | ClamAV found malware |
| 100730 | 12 | YARA rule matched a new file in /tmp, /var/tmp, /dev/shm |
| 100732 | 5 | YARA scanning not possible on the agent |

Also in the malware pack: 100722 (level 2, no alert) keeps on-access scan warnings about files that
were already gone (short-lived temporary files) out of the alerts.

### Command monitoring (auditd)
Ordinary commands are stored at level 2 (no alert); commands typed in a terminal at level 3.
auditd hex-encodes arguments with spaces; the rules also match the hex form (`proctitle`).

| ID | Level | What |
|----|-------|------|
| 100751 | 3 | Command typed in a terminal (the person's trail) |
| 100752 | 12 | Reverse shell: `/dev/tcp`, `/dev/udp` |
| 100753 | 12 | Reverse shell: `nc -e`, `ncat -c`, `socat exec:` |
| 100754 | 12 | Reverse shell: python / perl / php / ruby code opening a socket |
| 100755 | 10 | `curl … \| sh`, `wget … \| bash` |
| 100756 / 100757 / 100759 | 10 | Program or script run from /tmp, /var/tmp, /dev/shm |
| 100758 | 8 | File made executable there |
| 100760 | 10 | Log files deleted or emptied in /var/log |
| 100761 | 8 | Shell history deleted or redirected |
| 100762 | 12 | Auditing disabled (`auditctl -e 0`, `-D`) |
| 100763 | 12 | auditd / wazuh-agent / ClamAV / rsyslog stopped or disabled |
| 100765 | 10 | Command run by the web server account (web shell) |
| 100766 | 12 | Cryptocurrency miner |
| 100771 | 10 | `/etc/shadow` read by an ordinary program (cat, cp, python …) |
| 100775 | 8 | Kernel module loaded or removed |
| 100780 | 8 | Audit configuration changed |

### Active response
| Action | Triggered by | Result alerts |
|--------|--------------|---------------|
| Block the source IP 10 min (`firewall-drop`) | 5712, 5720, 5763 (SSH brute force), 100701-100703 | 651 blocked, 652 released |
| Move the file to `/var/lib/wazuh-quarantine` (never deleted; `.info` to restore) | 100710, 100720, 100730 | 100800 moved, 100801 failed |
| Kill the process and its children (only if the pid still runs the same program) | 100752-100754 | 100805 killed, 100806 already ended, 100807 failed |

## Local lab (Docker Desktop Kubernetes)
```bash
bash k8s/wazuh-kubernetes/wazuh/certs/indexer_cluster/generate_certs.sh
bash k8s/wazuh-kubernetes/wazuh/certs/dashboard_http/generate_certs.sh
kubectl apply -k k8s/wazuh-overlay
helm repo add codecentric https://codecentric.github.io/helm-charts
helm upgrade --install keycloak codecentric/keycloakx --version 7.4.0 -n keycloak --create-namespace -f k8s/keycloak/values-local.yaml
scripts/setup-keycloak.sh
tests/run_logtest.sh
kubectl port-forward -n keycloak svc/keycloak-keycloakx-http 8080:80   # http://localhost:8080  admin / admin
kubectl port-forward -n wazuh svc/dashboard 8443:443                  # https://localhost:8443 admin / SecretPassword
```
The lab overlay turns vulnerability detection off (its CVE feed needs 10+ GB of disk per manager) and
uses the default lab passwords: change both for production.

## License
MIT (see `LICENSE`), except `k8s/wazuh-kubernetes/`: an unmodified copy of Wazuh's official
Kubernetes manifests (v4.14.11), distributed under their own license, GPL-2.0 (`k8s/wazuh-kubernetes/LICENSE`).
Downloaded threat feeds and YARA Forge rules keep their own licenses and are not stored in this repo.
