"""Automated playbooks, run by custom-iris.py right after a Wazuh alert became an IRIS alert.

  hash reputation   malware alerts: SHA-256 of the file (from the alert - the quarantine alert 100800
                    always has it -, or from the manager's file-integrity database) -> VirusTotal
                    verdict in the IRIS alert note and tags
  IP reputation     alerts with a public source IP -> VirusTotal verdict, country, network owner
  malware case      known-malware hash (100710), or VirusTotal >= VT_CASE_THRESHOLD engines
                    -> IRIS case with the analyst checklist below
  reverse-shell case  every reverse-shell alert -> IRIS case with checklist
  suspicious login    successful login from a threat-intel IP (100701, 100704) -> IRIS case

VirusTotal gets only hashes and public IPs (never files). Key: /run/secrets/virustotal/api-key
(secret wazuh-virustotal); without it the cases are still opened, without enrichment. Results are
cached 24 h (/var/ossec/logs/custom-iris-vt.cache) to stay within the free quota (4/min, 500/day).
Every step is best-effort: a failure is logged and never stops the alert from reaching IRIS.
"""
import fcntl
import ipaddress
import json
import os
import time

import requests

VT_KEY_FILE = "/run/secrets/virustotal/api-key"
VT_CACHE = "/var/ossec/logs/custom-iris-vt.cache"
VT_CACHE_SECONDS = 24 * 3600
VT_CASE_THRESHOLD = int(os.environ.get("VT_CASE_THRESHOLD", "5"))
CASES_STATE = "/var/ossec/logs/custom-iris-cases.state"   # one case per server + type + file / 10 min
CASE_DEDUP_SECONDS = 600

TASKS = {
    "malware": [
        ("Confirm the file is contained",
         "Check the quarantine alert (rule 100800) or remove the file by hand; check it is not running "
         "(ps, lsof)."),
        ("Find how the file arrived",
         "Look at the alerts of this server around that time: downloads (curl/wget), logins, web server "
         "commands, packages installed (dashboard: Security Pack - Command monitoring / Linux servers)."),
        ("Hunt for the same file on other servers",
         "Threat Hunting: syscheck.sha256_after:<hash> or data.url:<file name> over 30 days."),
        ("Check for persistence",
         "Cron, systemd services, authorized_keys changes on this server (rules 100603, 100622, 100623)."),
        ("Close: restore or delete, document",
         "If false positive: restore it from /var/lib/wazuh-quarantine (.info file). Write the conclusion."),
    ],
    "reverse_shell": [
        ("Check the process was killed",
         "Rule 100805 (killed) or 100806 (already ended). If 100807 (failed): kill it by hand now."),
        ("Find how the shell started",
         "Parent process and the commands before it (dashboard: commands typed in a terminal, web server "
         "account commands 100765). Was it a web application?"),
        ("Check the user's sessions",
         "Login uid in the alert (data.audit.auid): its SSH logins, source IPs, sudo use today."),
        ("Look for persistence and other changes",
         "Cron, systemd, authorized_keys, new users, files in /tmp and /dev/shm on this server."),
        ("Contain",
         "Reset the user's password and SSH keys; block the destination IP; decide whether to isolate or "
         "rebuild the server."),
    ],
    "login": [
        ("Confirm with the account owner",
         "Was this login expected? From where do they normally connect?"),
        ("Review what the session did",
         "Commands typed (rule 100751), sudo use, file changes after the login time."),
        ("Contain if not expected",
         "Disable the account / reset password and keys; the source IP is blocked 10 min automatically: "
         "block it permanently on the firewall."),
    ],
}


def log(msg):
    with open("/var/ossec/logs/integrations.log", "a") as f:
        f.write(time.strftime("%Y/%m/%d %H:%M:%S") + f" custom-iris playbooks: {msg}\n")


# ---------------------------------------------------------------- VirusTotal
def _vt_key():
    return open(VT_KEY_FILE).read().strip() if os.path.exists(VT_KEY_FILE) else ""


def _cached(key, fetch):
    """Cached VirusTotal answer (locked file: several alerts can be processed at once)."""
    now = time.time()
    with open(VT_CACHE, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        try:
            cache = json.loads(f.read() or "{}")
        except ValueError:
            cache = {}
        cache = {k: v for k, v in cache.items() if now - v["t"] < VT_CACHE_SECONDS}
        if key in cache:
            return cache[key]["r"]
        result = fetch()
        if result is not None:
            cache[key] = {"t": now, "r": result}
        f.seek(0)
        f.truncate()
        f.write(json.dumps(cache))
    return result


def vt(kind, value):
    """VirusTotal verdict for a file hash or an IP: dict, {"unknown": True}, or None (no key / error)."""
    key = _vt_key()
    if not key:
        return None

    def fetch():
        path = {"hash": "files", "ip": "ip_addresses"}[kind]
        r = requests.get(f"https://www.virustotal.com/api/v3/{path}/{value}",
                         headers={"x-apikey": key}, timeout=15)
        if r.status_code == 404:
            return {"unknown": True}
        if r.status_code == 429:
            log("VirusTotal quota reached")
            return None
        r.raise_for_status()
        a = r.json()["data"]["attributes"]
        s = a.get("last_analysis_stats", {})
        return {"malicious": s.get("malicious", 0), "suspicious": s.get("suspicious", 0),
                "engines": sum(s.values()), "name": a.get("meaningful_name", ""),
                "label": a.get("popular_threat_classification", {}).get("suggested_threat_label", ""),
                "country": a.get("country", ""), "owner": a.get("as_owner", ""),
                "link": f"https://www.virustotal.com/gui/{'file' if kind == 'hash' else 'ip-address'}/{value}"}
    try:
        return _cached(f"{kind}:{value}", fetch)
    except Exception as e:  # noqa: BLE001
        log(f"VirusTotal {kind} lookup failed: {e}")
        return None


def vt_text(kind, value, r):
    if r is None:
        return f"VirusTotal ({kind} {value}): not checked (no API key, quota or error)."
    if r.get("unknown"):
        return f"VirusTotal ({kind} {value}): unknown to VirusTotal."
    extra = (f", threat: {r['label']}" if r.get("label") else "") + \
            (f", country {r['country']}, network {r['owner']}" if kind == "ip" else "")
    return (f"VirusTotal ({kind} {value}): {r['malicious']} of {r['engines']} engines say malicious, "
            f"{r['suspicious']} suspicious{extra}. {r['link']}")


# ---------------------------------------------------------------- helpers
def file_sha256(a):
    """SHA-256 from the alert, else from the manager's file-integrity database (wazuh-db)."""
    d = a.get("data", {})
    sha = a.get("syscheck", {}).get("sha256_after") or d.get("ar", {}).get("sha256")
    if sha and sha != "-":
        return sha
    path = d.get("url") or d.get("yara", {}).get("file") or d.get("ar", {}).get("file")
    agent = a.get("agent", {}).get("id")
    if not (path and agent) or "'" in path:
        return None
    try:
        from wazuh.core.wdb import WazuhDBConnection
        rows = WazuhDBConnection().execute(
            f"agent {agent} sql select sha256 from fim_entry where full_path='{path}'")
        return rows[0]["sha256"] if rows and rows[0].get("sha256") else None
    except Exception as e:  # noqa: BLE001
        log(f"file hash lookup for {path} failed: {e}")
        return None


def public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def which_case(a, vt_hash):
    groups, rid = a.get("rule", {}).get("groups", []), str(a.get("rule", {}).get("id"))
    if "reverse_shell" in groups:
        return "reverse_shell", "Reverse shell"
    if rid in ("100701", "100704"):
        return "login", "Login from a threat-intel IP"
    if "malware" in groups and (
            rid == "100710" or (vt_hash and vt_hash.get("malicious", 0) >= VT_CASE_THRESHOLD)):
        return "malware", "Malware"
    return None, None


def new_case(key):
    """True the first time a case key is seen within CASE_DEDUP_SECONDS (e.g. the hash alert and the
    ClamAV alert of the same file open one malware case, not two)."""
    now = time.time()
    with open(CASES_STATE, "a+") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        f.seek(0)
        try:
            seen = json.loads(f.read() or "{}")
        except ValueError:
            seen = {}
        seen = {k: t for k, t in seen.items() if now - t < CASE_DEDUP_SECONDS}
        new = key not in seen
        seen[key] = seen.get(key, now)
        f.seek(0)
        f.truncate()
        f.write(json.dumps(seen))
    return new


# ---------------------------------------------------------------- main entry
def run(a, iris, alert_id):
    rule, d = a.get("rule", {}), a.get("data", {})
    notes, tags = [], []

    vt_hash = None
    if "malware" in rule.get("groups", []):
        sha = file_sha256(a)
        if sha:
            vt_hash = vt("hash", sha)
            notes.append(vt_text("hash", sha, vt_hash))
            if vt_hash and not vt_hash.get("unknown"):
                tags.append(f"vt-file:{vt_hash['malicious']}/{vt_hash['engines']}")
    srcip = d.get("srcip")
    if srcip and public_ip(srcip):
        r = vt("ip", srcip)
        notes.append(vt_text("ip", srcip, r))
        if r and not r.get("unknown"):
            tags.append(f"vt-ip:{r['malicious']}/{r['engines']}")

    if notes:
        try:
            iris.update_alert(alert_id, notes, tags)
        except Exception as e:  # noqa: BLE001
            log(f"IRIS alert {alert_id}: enrichment not saved: {e}")

    kind, label = which_case(a, vt_hash)
    if not kind:
        return
    agent = a.get("agent", {}).get("name", "")
    d_path = (a.get("syscheck", {}).get("path") or d.get("url") or d.get("yara", {}).get("file") or "")
    if not new_case(f"{agent}|{kind}|{d_path if kind == 'malware' else d.get('srcip', '')}"):
        return                                     # same incident: its case is already open
    what = d_path if kind == "malware" and d_path else rule.get("description", "")
    title = f"{label} on {agent}: {what}"[:200]
    note = (f"Opened automatically by the Wazuh playbook '{label}' "
            f"(Wazuh rule {rule.get('id')}, level {rule.get('level')}).\n\n" + "\n".join(notes))
    try:
        case_id = iris.escalate(alert_id, title, note, f"wazuh,playbook,{kind}")
        for t, desc in TASKS[kind]:
            iris.add_task(case_id, t, desc)
        log(f"IRIS alert {alert_id} -> case {case_id} ({label})")
    except Exception as e:  # noqa: BLE001
        log(f"IRIS alert {alert_id}: case not opened: {e}")
