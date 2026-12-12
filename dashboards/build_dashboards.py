#!/usr/bin/env python3
"""Builds the Security Pack dashboards as one Wazuh-dashboard import file (saved objects, ndjson).

    python3 dashboards/build_dashboards.py          -> dashboards/wazuh-security-pack.ndjson

Import: Dashboard menu -> Dashboards management -> Saved objects -> Import (or dashboards/import.sh).
Everything uses the index pattern "wazuh-alerts-*" that the Wazuh dashboard creates, and the rule
groups of this pack: keycloak, linux_server, threat_intel, malware, audit_command_monitoring,
active_response.
"""
import json
import os

IP = "wazuh-alerts-*"           # index pattern id (= title) created by the Wazuh dashboard
TS = "timestamp"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wazuh-security-pack.ndjson")
objects = []

# Investigation columns
COLS_ALERT = ["agent.name", "rule.level", "rule.description"]


def ref_index():
    return [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": IP}]


def source(query):
    return json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [],
                       "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})


def count():
    return {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def terms(i, field, schema, size=10, label=None):
    p = {"field": field, "size": size, "order": "desc", "orderBy": "1", "otherBucket": False,
         "missingBucket": False}
    if label:
        p["customLabel"] = label
    return {"id": str(i), "enabled": True, "type": "terms", "schema": schema, "params": p}


def filters(i, schema, named):
    return {"id": str(i), "enabled": True, "type": "filters", "schema": schema,
            "params": {"filters": [{"input": {"query": q, "language": "kuery"}, "label": l}
                                   for l, q in named]}}


def date_hist(i=2):
    return {"id": str(i), "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": TS, "useNormalizedOpenSearchInterval": True, "interval": "auto",
                       "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}


def xy_params(kind, mode="stacked", horizontal=False):
    cat_pos, val_pos = ("left", "bottom") if horizontal else ("bottom", "left")
    return {
        "type": kind, "addTooltip": True, "addLegend": True, "legendPosition": "right",
        "times": [], "addTimeMarker": False, "grid": {"categoryLines": False},
        "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1, "style": "full", "color": "#E7664C"},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": cat_pos, "show": True,
                          "style": {}, "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": not horizontal, "truncate": 200}, "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": val_pos,
                       "show": True, "style": {}, "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                       "title": {"text": "Alerts"}}],
        "seriesParams": [{"show": True, "type": "line" if kind == "line" else "histogram", "mode": mode,
                          "data": {"label": "Alerts", "id": "1"}, "valueAxis": "ValueAxis-1",
                          "drawLinesBetweenPoints": True, "lineWidth": 2, "showCircles": True,
                          "interpolate": "linear"}],
    }


def vis(vid, title, vtype, params, aggs, query):
    objects.append({
        "id": vid, "type": "visualization",
        "attributes": {
            "title": title, "description": "", "version": 1, "uiStateJSON": "{}",
            "visState": json.dumps({"title": title, "type": vtype, "params": params, "aggs": aggs}),
            "kibanaSavedObjectMeta": {"searchSourceJSON": source(query)},
        },
        "references": ref_index(),
    })
    return ("visualization", vid)


def over_time(vid, title, query, series):
    """Stacked bars over time, one colour per named query."""
    return vis(vid, title, "histogram", xy_params("histogram"),
               [count(), date_hist(), filters(3, "group", series)], query)


def lines_by(vid, title, query, series):
    return vis(vid, title, "line", xy_params("line", mode="normal"),
               [count(), date_hist(), filters(3, "group", series)], query)


def bar_by(vid, title, query, field, size=10, label=None):
    return vis(vid, title, "horizontal_bar", xy_params("histogram", horizontal=True),
               [count(), terms(2, field, "segment", size, label)], query)


def pie(vid, title, query, field, size=10):
    return vis(vid, title, "pie",
               {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right",
                "isDonut": True, "labels": {"show": False, "values": True, "last_level": True, "truncate": 100}},
               [count(), terms(2, field, "segment", size)], query)


def table(vid, title, query, fields, size=10):
    """fields: [(field, column label)] -> nested terms buckets, one row per combination."""
    aggs = [count()] + [terms(i + 2, f, "bucket", size, l) for i, (f, l) in enumerate(fields)]
    return vis(vid, title, "table",
               {"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
                "sort": {"columnIndex": None, "direction": None}, "showTotal": False,
                "totalFunc": "sum", "percentageCol": ""}, aggs, query)


def metrics(vid, title, query, named):
    """One big number per named query (e.g. alerts per severity)."""
    return vis(vid, title, "metric",
               {"addTooltip": True, "addLegend": False, "type": "metric",
                "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red",
                           "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 10000}],
                           "labels": {"show": True}, "invertColors": False,
                           "style": {"bgFill": "#000", "bgColor": False, "labelColor": False,
                                     "subText": "", "fontSize": 32}}},
               [count(), filters(2, "group", named)], query)


def search(sid, title, query, columns):
    """Saved search: the alert list investigators open (click a row for the whole alert)."""
    objects.append({
        "id": sid, "type": "search",
        "attributes": {"title": title, "description": "", "columns": columns,
                       "sort": [[TS, "desc"]], "version": 1,
                       "kibanaSavedObjectMeta": {"searchSourceJSON": source(query)}},
        "references": ref_index(),
    })
    return ("search", sid)


def dashboard(did, title, description, rows):
    """rows: list of rows, each a list of (panel, width) with widths summing to 48."""
    panels, refs, y = [], [], 0
    for row in rows:
        x, height = 0, max(h for _, _, h in row)
        for (ptype, pid), w, h in row:
            n = len(panels)
            panels.append({"version": "2.19.0", "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n + 1)},
                           "panelIndex": str(n + 1), "embeddableConfig": {}, "panelRefName": f"panel_{n}"})
            refs.append({"name": f"panel_{n}", "type": ptype, "id": pid})
            x += w
        y += height
    objects.append({
        "id": did, "type": "dashboard",
        "attributes": {"title": title, "description": description, "version": 1,
                       "hits": 0, "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
                       "refreshInterval": {"pause": False, "value": 60000},
                       "optionsJSON": json.dumps({"hideTitle": False, "useMargins": True}),
                       "panelsJSON": json.dumps(panels),
                       "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                           {"query": {"query": "", "language": "kuery"}, "filter": []})}},
        "references": refs,
    })


# ---------------------------------------------------------------- queries
PACK = ("rule.groups:(keycloak or linux_server or threat_intel or malware or audit_command_monitoring "
        "or active_response) or rule.id:(651 or 652)")
PACKS = [("Keycloak", "rule.groups:keycloak"), ("Linux servers", "rule.groups:linux_server"),
         ("Threat intel", "rule.groups:threat_intel"), ("Malware", "rule.groups:malware"),
         ("Commands", "rule.groups:audit_command_monitoring"),
         ("Active response", "rule.groups:active_response or rule.id:(651 or 652)")]
SEVERITY = [("Critical (12+)", "rule.level >= 12"), ("High (10-11)", "rule.level >= 10 and rule.level < 12"),
            ("Medium (7-9)", "rule.level >= 7 and rule.level < 10")]

KC = "rule.groups:keycloak"
KC_FAIL = "rule.groups:keycloak and rule.groups:authentication_failed"
KC_ADMIN = "rule.id:(100530 or 100531 or 100532 or 100533)"
SSH = "rule.groups:sshd"
SSH_FAIL = "rule.groups:sshd and rule.groups:(authentication_failed or invalid_login)"
LINUX = "rule.groups:linux_server"
CMD = "rule.groups:audit_command_monitoring and rule.level >= 8"
TRAIL = "rule.id:100751"
MAL = "rule.groups:malware and rule.level >= 5"
TI = "rule.groups:threat_intel"
AR = "rule.groups:active_response or rule.id:(651 or 652)"

# ---------------------------------------------------------------- 1. overview
dashboard("wsp-overview", "Security Pack - Overview",
          "All pack detections: severity, trend, where and what. Start here, then open the pack dashboards.", [
    [(metrics("wsp-ov-sev", "Alerts by severity", PACK, SEVERITY), 24, 8),
     (metrics("wsp-ov-actions", "Automatic actions",
              AR, [("IPs blocked", "rule.id:651"), ("Files quarantined", "rule.id:100800"),
                   ("Processes killed", "rule.id:100805"),
                   ("Actions FAILED", "rule.id:(100801 or 100807)")]), 24, 8)],
    [(over_time("wsp-ov-time", "Detections over time, by pack", PACK + " and rule.level >= 5", PACKS), 48, 13)],
    [(bar_by("wsp-ov-agents", "Servers with the most high alerts (10+)", PACK + " and rule.level >= 10",
             "agent.name", 10, "Server"), 16, 14),
     (table("wsp-ov-rules", "Top detections (7+)", PACK + " and rule.level >= 7",
            [("rule.description", "Detection")], 15), 32, 14)],
    [(search("wsp-s-high", "Security Pack - high alerts (10+)", "(" + PACK + ") and rule.level >= 10",
             COLS_ALERT + ["data.srcip", "data.dstuser", "rule.id"]), 48, 16)],
])

# ---------------------------------------------------------------- 2. keycloak
dashboard("wsp-keycloak", "Security Pack - Keycloak",
          "Logins, failures, brute force and admin changes in Keycloak.", [
    [(metrics("wsp-kc-m", "Keycloak", KC,
              [("Logins", "rule.id:100501"), ("Failed logins", KC_FAIL),
               ("Brute force", "rule.id:(100520 or 100521 or 100522)"), ("Admin changes", KC_ADMIN)]), 48, 7)],
    [(lines_by("wsp-kc-time", "Logins over time", KC,
               [("Succeeded", "rule.id:100501"), ("Failed", KC_FAIL)]), 48, 12)],
    [(table("wsp-kc-users", "Failed logins: user and source", KC_FAIL,
            [("data.dstuser", "User"), ("data.srcip", "Source IP")]), 20, 14),
     (pie("wsp-kc-errors", "Failure reasons", KC_FAIL, "data.keycloak.error"), 14, 14),
     (bar_by("wsp-kc-realms", "Failures by realm", KC_FAIL, "data.keycloak.realm", 10, "Realm"), 14, 14)],
    [(table("wsp-kc-admin", "Admin changes", KC_ADMIN,
            [("data.keycloak.realm", "Realm"), ("data.keycloak.resource_type", "What"),
             ("data.keycloak.operation", "Operation")], 20), 20, 15),
     (search("wsp-s-kc", "Security Pack - Keycloak alerts (5+)", KC + " and rule.level >= 5",
             ["rule.description", "data.dstuser", "data.srcip", "data.keycloak.realm",
              "data.keycloak.client", "data.keycloak.error"]), 28, 15)],
])

# ---------------------------------------------------------------- 3. linux servers
dashboard("wsp-linux", "Security Pack - Linux servers",
          "SSH, sudo, accounts and system changes on the Linux servers.", [
    [(lines_by("wsp-lx-ssh-time", "SSH logins over time", SSH,
               [("Succeeded", "rule.groups:sshd and rule.groups:authentication_success"),
                ("Failed", SSH_FAIL)]), 48, 12)],
    [(table("wsp-lx-ssh-src", "SSH failures by source", SSH_FAIL,
            [("data.srcip", "Source IP"), ("agent.name", "Server")]), 16, 14),
     (table("wsp-lx-ssh-ok", "SSH logins: who, from where", "rule.groups:sshd and rule.groups:authentication_success",
            [("data.dstuser", "User"), ("data.srcip", "Source IP"), ("agent.name", "Server")]), 16, 14),
     (bar_by("wsp-lx-types", "Server detections by type", LINUX, "rule.description", 10, "Detection"), 16, 14)],
    [(search("wsp-s-linux", "Security Pack - Linux server alerts", LINUX,
             COLS_ALERT + ["data.srcip", "data.dstuser", "syscheck.path", "data.command"]), 48, 15)],
])

# ---------------------------------------------------------------- 4. commands
dashboard("wsp-commands", "Security Pack - Command monitoring",
          "Suspicious commands seen by auditd (reverse shells, /tmp execution, log wiping ...) and the "
          "commands people typed. data.audit.auid is the person's login uid (4294967295 = no login).", [
    [(over_time("wsp-cmd-time", "Suspicious commands over time", CMD,
                [("Reverse shell", "rule.groups:reverse_shell"),
                 ("Download & run", "rule.groups:download_execute"),
                 ("Run from /tmp", "rule.groups:tmp_execution"),
                 ("Covering tracks", "rule.groups:(log_tampering or defense_evasion)"),
                 ("Web shell", "rule.groups:web_shell"), ("Miner", "rule.groups:cryptominer"),
                 ("Credentials", "rule.groups:credential_access"),
                 ("Kernel module", "rule.groups:audit_kernel_module")]), 48, 12)],
    [(bar_by("wsp-cmd-types", "Suspicious commands by type", CMD, "rule.description", 12, "Detection"), 24, 14),
     (table("wsp-cmd-who", "Who and where", CMD,
            [("agent.name", "Server"), ("data.audit.auid", "Login uid"), ("data.audit.exe", "Program")]), 24, 14)],
    [(search("wsp-s-cmd", "Security Pack - suspicious commands", CMD,
             COLS_ALERT + ["data.audit.auid", "data.audit.exe", "data.audit.execve.a1",
                           "data.audit.execve.a2", "data.audit.file.name"]), 48, 15)],
    [(search("wsp-s-trail", "Security Pack - commands typed in a terminal", TRAIL,
             ["agent.name", "data.audit.auid", "data.audit.exe", "data.audit.execve.a0",
              "data.audit.execve.a1", "data.audit.execve.a2", "data.audit.execve.a3"]), 48, 15)],
])

# ---------------------------------------------------------------- 5. malware + threat intel
dashboard("wsp-malware", "Security Pack - Malware and threat intel",
          "ClamAV, YARA and known-malware hashes; logins from addresses on threat-intelligence lists.", [
    [(metrics("wsp-mal-m", "Detections", MAL + " or " + TI,
              [("ClamAV", "rule.id:100720"), ("YARA", "rule.id:100730"), ("Known-malware hash", "rule.id:100710"),
               ("Logins from listed IPs", "rule.id:(100701 or 100702 or 100703 or 100704 or 100705)")]), 48, 7)],
    [(search("wsp-s-mal", "Security Pack - malware detections", MAL + " or rule.id:100710",
             COLS_ALERT + ["data.url", "data.extra_data", "data.yara.file", "data.yara.rule",
                           "syscheck.path", "syscheck.sha256_after"]), 48, 15)],
    [(table("wsp-ti-ips", "Listed IPs seen", TI + " and not rule.id:100710",
            [("data.srcip", "Source IP"), ("rule.description", "What")], 20), 28, 14),
     (bar_by("wsp-ti-targets", "Targets of listed IPs", TI + " and not rule.id:100710",
             "agent.name", 10, "Server / source"), 20, 14)],
])

# ---------------------------------------------------------------- 6. active response
dashboard("wsp-response", "Security Pack - Active response",
          "What the automatic actions did: blocked IPs (10 min), quarantined files, killed processes.", [
    [(metrics("wsp-ar-m", "Actions", AR,
              [("IPs blocked", "rule.id:651"), ("IPs released", "rule.id:652"),
               ("Files quarantined", "rule.id:100800"), ("Processes killed", "rule.id:100805"),
               ("FAILED: handle by hand", "rule.id:(100801 or 100807)")]), 48, 7)],
    [(table("wsp-ar-ips", "Blocked IPs", "rule.id:651",
            [("data.srcip", "IP"), ("agent.name", "Blocked on")], 20), 24, 14),
     (over_time("wsp-ar-time", "Actions over time", AR,
                [("Blocked", "rule.id:651"), ("Quarantined", "rule.id:100800"),
                 ("Killed", "rule.id:100805"), ("Failed", "rule.id:(100801 or 100807)")]), 24, 14)],
    [(search("wsp-s-ar", "Security Pack - automatic actions", AR + " and not rule.id:100806",
             COLS_ALERT + ["data.srcip", "data.ar.file", "data.ar.detail", "data.ar.exe", "data.ar.pid",
                           "data.ar.rule"]), 48, 15)],
])

with open(OUT, "w") as f:
    for o in objects:
        f.write(json.dumps(o, separators=(",", ":")) + "\n")
print(f"{OUT}: {len(objects)} objects "
      f"({sum(o['type'] == 'dashboard' for o in objects)} dashboards)")
