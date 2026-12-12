#!/usr/bin/env python3
"""Wazuh integration: sends each alert of the configured level to DFIR-IRIS as an IRIS alert.

Installed as /var/ossec/integrations/custom-iris.py (+ the wrapper custom-iris) on the managers;
configured in ossec.conf:
    <integration>
      <name>custom-iris</name>
      <hook_url>http://iris-app.iris.svc.cluster.local:8000</hook_url>
      <level>10</level>
      <alert_format>json</alert_format>
    </integration>
The IRIS API key is read from /run/secrets/iris/api-key (Kubernetes secret wazuh-iris), so it never
appears in ossec.conf; an <api_key> in ossec.conf is used instead if present.

In IRIS the alert has: title = rule description, severity from the rule level (10-11 Medium, 12-13 High, 14+ Critical), the server as asset,
the source IP / user / file as IOCs, tags (pack, MITRE technique, server), and the whole Wazuh alert.
Then the automated playbooks (playbooks.py) enrich it (VirusTotal) and open a case with an analyst
checklist for malware, reverse shells and logins from threat-intel IPs; other alerts wait for an
analyst (Alerts -> escalate / merge).
Duplicates: one attack often produces several identical alerts at the same moment (a reverse shell
is seen as nohup, bash -c and bash; a file is scanned several times). Alerts with the same server,
rule and file/IP within DEDUP_SECONDS (default 120) create one IRIS alert; the others are skipped.
Errors go to /var/ossec/logs/integrations.log.
"""
import fcntl
import json
import os
import sys
import time

import requests
import urllib3

LOG = "/var/ossec/logs/integrations.log"
KEY_FILE = "/run/secrets/iris/api-key"
STATE = "/var/ossec/logs/custom-iris.state"      # recently sent alert keys (dedup)
DEDUP_SECONDS = int(os.environ.get("IRIS_DEDUP_SECONDS", "120"))
VERIFY = os.environ.get("IRIS_CA", False)        # http inside the cluster: nothing to verify
urllib3.disable_warnings()

# Wazuh level -> IRIS severity name (the ids are looked up: they are not in order in IRIS)
def severity(level):
    return ("critical" if level >= 14 else "high" if level >= 12 else "medium" if level >= 10
            else "low" if level >= 7 else "informational")


def log(msg):
    with open(LOG, "a") as f:
        f.write(time.strftime("%Y/%m/%d %H:%M:%S") + f" custom-iris: {msg}\n")


class Iris:
    def __init__(self, url, key):
        self.url, self.s = url.rstrip("/"), requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {key}", "Content-Type": "application/json"})

    def get(self, path):
        r = self.s.get(self.url + path, verify=VERIFY, timeout=20)
        r.raise_for_status()
        return r.json().get("data", [])

    def type_id(self, path, name_key, wanted, fallback=None):
        """Id of a named IRIS item (asset/IOC type, severity, status), looked up by name."""
        for t in self.get(path):
            if t.get(name_key, "").lower() in wanted:
                return t.get("asset_id") or t.get("type_id") or t.get("severity_id") or t.get("status_id")
        return fallback

    def post(self, path, body):
        r = self.s.post(self.url + path, json=body, verify=VERIFY, timeout=30)
        if r.status_code != 200:
            raise RuntimeError(f"{path}: HTTP {r.status_code}: {r.text[:300]}")
        return r.json().get("data") or {}

    def add_alert(self, alert):
        return self.post("/alerts/add", alert)["alert_id"]

    def alert(self, alert_id):
        return self.get(f"/alerts/{alert_id}")

    def update_alert(self, alert_id, notes, tags):
        """Adds lines to the alert note and tags (used by the playbooks)."""
        cur = self.alert(alert_id)
        note = "\n".join(x for x in [cur.get("alert_note") or ""] + notes if x)
        alltags = ",".join(x for x in [cur.get("alert_tags") or ""] + tags if x)
        self.post(f"/alerts/update/{alert_id}", {"alert_note": note, "alert_tags": alltags})

    def escalate(self, alert_id, title, note, tags):
        """Turns the alert into a new case with all its IOCs and assets; returns the case id."""
        cur = self.alert(alert_id)
        case = self.post(f"/alerts/escalate/{alert_id}", {
            "iocs_import_list": [str(i["ioc_uuid"]) for i in cur.get("iocs", [])],
            "assets_import_list": [str(x["asset_uuid"]) for x in cur.get("assets", [])],
            "note": note, "import_as_event": True, "case_title": title, "case_tags": tags})
        return case["case_id"]

    def add_task(self, case_id, title, description):
        self.post(f"/case/tasks/add?cid={case_id}", {
            "task_title": title, "task_description": description, "task_status_id": 1,
            "task_assignees_id": [], "task_tags": "playbook"})


def build(a, iris):
    rule, agent, data = a.get("rule", {}), a.get("agent", {}), a.get("data", {})
    level = int(rule.get("level", 0))
    groups = [g for g in rule.get("groups", []) if not g.startswith(("pci_", "gdpr_", "hipaa_", "nist_",
                                                                       "tsc_", "gpg13_"))]
    mitre = rule.get("mitre", {}).get("id", [])
    srcip, user = data.get("srcip"), data.get("dstuser") or data.get("srcuser")
    path = (a.get("syscheck", {}).get("path") or data.get("url") or data.get("yara", {}).get("file")
            or data.get("ar", {}).get("file"))
    sha256 = a.get("syscheck", {}).get("sha256_after")

    lines = [f"Wazuh rule {rule.get('id')} (level {level}): {rule.get('description')}",
             f"Server: {agent.get('name')} ({agent.get('ip', 'no IP')}), agent id {agent.get('id')}",
             f"Log source: {a.get('location', '')}"]
    for label, value in (("Source IP", srcip), ("User", user), ("File", path), ("SHA-256", sha256),
                         ("Program", data.get("audit", {}).get("exe")),
                         ("Login uid", data.get("audit", {}).get("auid")),
                         ("MITRE ATT&CK", ", ".join(mitre))):
        if value:
            lines.append(f"{label}: {value}")
    if a.get("full_log"):
        lines += ["", "Log:", a["full_log"][:4000]]

    iocs = []
    def ioc(value, types, desc):
        tid = iris.type_id("/manage/ioc-types/list", "type_name", types)
        if value and tid:
            iocs.append({"ioc_value": value, "ioc_type_id": tid, "ioc_tlp_id": 2,
                         "ioc_description": desc, "ioc_tags": "wazuh"})
    if srcip and not srcip.startswith(("127.", "::1")):
        ioc(srcip, {"ip-src"}, "Source IP of the Wazuh alert")
    if sha256:
        ioc(sha256, {"sha256"}, f"SHA-256 of {path}")
    if path and level >= 12:
        ioc(path, {"filename"}, "File of the Wazuh alert")

    assets = []
    if agent.get("name"):
        assets.append({"asset_name": agent["name"], "asset_ip": agent.get("ip", ""),
                       "asset_description": f"Wazuh agent {agent.get('id')}",
                       "asset_type_id": iris.type_id("/manage/asset-type/list", "asset_name",
                                                     {"linux - server", "linux server"}, 1),
                       "asset_tags": "wazuh"})

    tags = ["wazuh", f"rule:{rule.get('id')}", f"server:{agent.get('name')}"] + groups[:6] + mitre
    return {
        "alert_title": rule.get("description", "Wazuh alert")[:200],
        "alert_description": "\n".join(lines),
        "alert_source": "Wazuh",
        "alert_source_ref": a.get("id", ""),
        "alert_source_event_time": a.get("timestamp", ""),
        "alert_severity_id": iris.type_id("/manage/severities/list", "severity_name", {severity(level)}, 2),
        "alert_status_id": iris.type_id("/manage/alert-status/list", "status_name", {"new"}, 2),
        "alert_customer_id": 1,                     # IRIS default customer
        "alert_tags": ",".join(t for t in tags if t),
        "alert_iocs": iocs,
        "alert_assets": assets,
        "alert_note": "",
        "alert_source_content": a,
    }


def first_time(a):
    """True if no alert with the same server + rule + file/IP was sent in the last DEDUP_SECONDS.
    Several copies of this script can run at once: the state file is locked while it is used."""
    d = a.get("data", {})
    key = "|".join(str(x) for x in (
        a.get("agent", {}).get("name"), a.get("rule", {}).get("id"),
        a.get("syscheck", {}).get("path") or d.get("url") or d.get("yara", {}).get("file")
        or d.get("ar", {}).get("file") or d.get("srcip") or ""))
    now = time.time()
    with open(STATE, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        try:
            seen = json.loads(f.read() or "{}")
        except ValueError:
            seen = {}
        seen = {k: t for k, t in seen.items() if now - t < DEDUP_SECONDS}
        new = key not in seen
        if new:
            seen[key] = now
        f.seek(0)
        f.truncate()
        f.write(json.dumps(seen))
    return new


def main():
    alert_file, key, url = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else ""), sys.argv[3]
    if key in ("", "None", "null") and os.path.exists(KEY_FILE):
        key = open(KEY_FILE).read().strip()
    if not key:
        log("no API key (secret wazuh-iris / <api_key>)")
        sys.exit(1)
    with open(alert_file) as f:
        a = json.load(f)
    if not first_time(a):
        return
    iris = Iris(url, key)
    try:
        alert_id = iris.add_alert(build(a, iris))
    except Exception as e:                           # noqa: BLE001 - one bad alert must not stop others
        log(f"rule {a.get('rule', {}).get('id')} alert {a.get('id')}: {e}")
        sys.exit(1)
    if os.environ.get("IRIS_DEBUG"):
        log(f"sent alert {a.get('id')} as IRIS alert {alert_id}")
    # automated playbooks (playbooks.py next to this script): enrichment, cases, tasks
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        import playbooks
        playbooks.run(a, iris, alert_id)
    except Exception as e:                           # noqa: BLE001
        log(f"playbooks failed for IRIS alert {alert_id}: {e}")


if __name__ == "__main__":
    main()
