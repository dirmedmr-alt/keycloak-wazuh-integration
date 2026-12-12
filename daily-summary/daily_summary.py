#!/usr/bin/env python3
"""Daily security summary by email, from the Wazuh indexer (standard library only).

Counts the alerts of the last HOURS hours at MIN_LEVEL and above: by severity, by pack, top
detections, servers, source IPs, automatic actions, and lists the latest critical alerts.
Sends one HTML email (with a plain-text part) through the SMTP relay (k8s/mail), with the alerts of
CSV_LEVEL and above attached as a CSV file (opens in Excel / LibreOffice) to work through.

Environment:
  INDEXER_URL       https://indexer.wazuh.svc:9200
  INDEXER_USER / INDEXER_PASSWORD   an indexer user that can read wazuh-alerts-*
  INDEXER_CA        CA file to verify the indexer certificate (empty: not verified)
  SMTP_HOST         wazuh-mail-relay.wazuh.svc.cluster.local     SMTP_PORT  25
  MAIL_FROM         wazuh@example.com     MAIL_TO  a@example.com,b@example.com
  DASHBOARD_URL     optional link in the email (e.g. https://wazuh.example.com)
  MIN_LEVEL         7     HOURS  24     CSV_LEVEL  10 (alerts in the attached CSV, at most 5000)
  DRY_RUN=1         print the text version instead of sending
"""
import base64
import csv
import html
import io
import json
import os
import smtplib
import ssl
import sys
import urllib.request
from datetime import datetime, timezone
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

E = os.environ.get
MIN_LEVEL = int(E("MIN_LEVEL", "7"))
HOURS = int(E("HOURS", "24"))
DASH = E("DASHBOARD_URL", "").rstrip("/")
CSV_LEVEL = int(E("CSV_LEVEL", "10"))

PACKS = {
    "Keycloak": "rule.groups:keycloak",
    "Linux servers": "rule.groups:linux_server",
    "Threat intel": "rule.groups:threat_intel",
    "Malware": "rule.groups:malware",
    "Commands (auditd)": "rule.groups:audit_command_monitoring",
    "Active response": "rule.groups:active_response",
    "Other Wazuh rules": ("NOT rule.groups:(keycloak OR linux_server OR threat_intel OR malware OR "
                          "audit_command_monitoring OR active_response)"),
}
ACTIONS = {"IPs blocked": "rule.id:651", "Files quarantined": "rule.id:100800",
           "Processes killed": "rule.id:100805", "Actions FAILED (handle by hand)": "rule.id:(100801 OR 100807)"}


def qs(q):
    return {"query_string": {"query": q}}


def search():
    body = {
        "size": 0, "track_total_hits": True,
        "query": {"bool": {"filter": [
            {"range": {"timestamp": {"gte": f"now-{HOURS}h"}}},
            {"range": {"rule.level": {"gte": MIN_LEVEL}}}]}},
        "aggs": {
            "severity": {"filters": {"filters": {
                "Critical (12+)": {"range": {"rule.level": {"gte": 12}}},
                "High (10-11)": {"range": {"rule.level": {"gte": 10, "lt": 12}}},
                "Medium (7-9)": {"range": {"rule.level": {"gte": 7, "lt": 10}}}}}},
            "packs": {"filters": {"filters": {k: qs(v) for k, v in PACKS.items()}}},
            "rules": {"terms": {"field": "rule.id", "size": 15},
                      "aggs": {"desc": {"terms": {"field": "rule.description", "size": 1}},
                               "level": {"max": {"field": "rule.level"}},
                               "agents": {"cardinality": {"field": "agent.name"}}}},
            "agents": {"terms": {"field": "agent.name", "size": 10},
                       "aggs": {"level": {"max": {"field": "rule.level"}}}},
            "srcips": {"terms": {"field": "data.srcip", "size": 10}},
            "critical": {"filter": {"range": {"rule.level": {"gte": 12}}},
                         "aggs": {"latest": {"top_hits": {
                             "size": 10, "sort": [{"timestamp": "desc"}],
                             "_source": ["timestamp", "agent.name", "rule.id", "rule.level",
                                         "rule.description", "data.srcip"]}}}},
        },
    }
    # actions are level 3-12: counted over all levels
    actions = {"size": 0, "query": {"range": {"timestamp": {"gte": f"now-{HOURS}h"}}},
               "aggs": {"a": {"filters": {"filters": {k: qs(v) for k, v in ACTIONS.items()}}}}}
    return post(body), post(actions)


def alerts_csv():
    """The alerts of CSV_LEVEL+ themselves, newest first, as CSV text."""
    res = post({"size": 5000, "sort": [{"timestamp": "desc"}],
                "query": {"bool": {"filter": [{"range": {"timestamp": {"gte": f"now-{HOURS}h"}}},
                                              {"range": {"rule.level": {"gte": CSV_LEVEL}}}]}},
                "_source": ["timestamp", "agent.name", "rule.level", "rule.id", "rule.description",
                            "data", "syscheck.path"]})
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time_utc", "server", "level", "rule_id", "detection", "source_ip", "user",
                "file", "program", "login_uid"])
    for h in res["hits"]["hits"]:
        s = h["_source"]
        d, r = s.get("data", {}), s["rule"]
        au = d.get("audit", {})
        w.writerow([s["timestamp"][:19].replace("T", " "), s.get("agent", {}).get("name", ""),
                    r["level"], r["id"], r["description"], d.get("srcip", ""),
                    d.get("dstuser") or d.get("srcuser", ""),
                    s.get("syscheck", {}).get("path") or d.get("url") or d.get("yara", {}).get("file")
                    or d.get("ar", {}).get("file", ""),
                    au.get("exe", ""), au.get("auid", "")])
    return out.getvalue(), len(res["hits"]["hits"])


def post(body):
    req = urllib.request.Request(E("INDEXER_URL", "https://indexer.wazuh.svc:9200") + "/wazuh-alerts-*/_search",
                                 data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    cred = f"{E('INDEXER_USER', '')}:{E('INDEXER_PASSWORD', '')}".encode()
    req.add_header("Authorization", "Basic " + base64.b64encode(cred).decode())
    ctx = ssl.create_default_context(cafile=E("INDEXER_CA") or None)
    if not E("INDEXER_CA"):
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
        return json.load(r)


def build(res, act):
    a = res["aggregations"]
    total = res["hits"]["total"]["value"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    sev = {k: v["doc_count"] for k, v in a["severity"]["buckets"].items()}
    sections = [
        ("Alerts by severity", ["Severity", "Alerts"], [[k, sev.get(k, 0)] for k in
                                                         ("Critical (12+)", "High (10-11)", "Medium (7-9)")]),
        ("Automatic actions", ["Action", "Count"],
         [[k, v["doc_count"]] for k, v in act["aggregations"]["a"]["buckets"].items()]),
        ("By pack", ["Pack", "Alerts"],
         [[k, v["doc_count"]] for k, v in a["packs"]["buckets"].items() if v["doc_count"]]),
        ("Top detections", ["Level", "Rule", "Detection", "Alerts", "Servers"],
         [[int(b["level"]["value"]), b["key"],
           (b["desc"]["buckets"] or [{"key": ""}])[0]["key"], b["doc_count"], b["agents"]["value"]]
          for b in sorted(a["rules"]["buckets"], key=lambda b: (-b["level"]["value"], -b["doc_count"]))]),
        ("Servers", ["Server", "Alerts", "Highest level"],
         [[b["key"], b["doc_count"], int(b["level"]["value"])] for b in a["agents"]["buckets"]]),
        ("Source IPs", ["IP", "Alerts"], [[b["key"], b["doc_count"]] for b in a["srcips"]["buckets"]]),
        ("Latest critical alerts", ["Time (UTC)", "Server", "Level", "Detection", "Source IP"],
         [[h["_source"]["timestamp"][:19].replace("T", " "), h["_source"].get("agent", {}).get("name", ""),
           h["_source"]["rule"]["level"], h["_source"]["rule"]["description"],
           h["_source"].get("data", {}).get("srcip", "")]
          for h in a["critical"]["latest"]["hits"]["hits"]]),
    ]
    crit, high = sev.get("Critical (12+)", 0), sev.get("High (10-11)", 0)
    subject = (f"[Wazuh] Daily security summary {now[:10]}: {crit} critical, {high} high, "
               f"{total} alerts (level {MIN_LEVEL}+)")
    intro = f"Alerts of level {MIN_LEVEL} and above in the last {HOURS} hours (until {now})."

    text = [subject, "", intro, ""]
    for title, head, rows in sections:
        text += [title, "-" * len(title)] + (["  ".join(str(c) for c in r) for r in rows] or ["(none)"]) + [""]
    if DASH:
        text.append(f"Dashboards: {DASH}/app/dashboards  (Security Pack - Overview)")

    css = ("font-family:Arial,sans-serif;font-size:13px;border-collapse:collapse;margin-bottom:18px")
    cell = "border:1px solid #ccc;padding:4px 8px;text-align:left"
    out = [f"<div style='font-family:Arial,sans-serif;font-size:13px'><h2>{html.escape(subject)}</h2>"
           f"<p>{html.escape(intro)}</p>"]
    for title, head, rows in sections:
        out.append(f"<h3>{html.escape(title)}</h3>")
        if not rows:
            out.append("<p>(none)</p>")
            continue
        out.append(f"<table style='{css}'><tr>" +
                   "".join(f"<th style='{cell};background:#eee'>{html.escape(h)}</th>" for h in head) + "</tr>")
        for r in rows:
            out.append("<tr>" + "".join(f"<td style='{cell}'>{html.escape(str(c))}</td>" for c in r) + "</tr>")
        out.append("</table>")
    if DASH:
        out.append(f"<p><a href='{html.escape(DASH)}/app/dashboards'>Open the dashboards</a> "
                   "(Security Pack - Overview)</p>")
    out.append("</div>")
    return subject, "\n".join(text), "\n".join(out)


def send(subject, text, body, attachment=None):
    to = [t.strip() for t in E("MAIL_TO", "").split(",") if t.strip()]
    if not to:
        sys.exit("MAIL_TO is empty")
    msg = MIMEMultipart("mixed")
    msg["Subject"], msg["From"], msg["To"] = subject, E("MAIL_FROM", "wazuh@example.com"), ", ".join(to)
    alt = MIMEMultipart("alternative")
    alt.attach(MIMEText(text, "plain", "utf-8"))
    alt.attach(MIMEText(body, "html", "utf-8"))
    msg.attach(alt)
    if attachment:
        name, data = attachment
        part = MIMEBase("text", "csv", charset="utf-8")
        part.set_payload(data.encode("utf-8"))
        encoders.encode_base64(part)
        part.add_header("Content-Disposition", "attachment", filename=name)
        msg.attach(part)
    with smtplib.SMTP(E("SMTP_HOST", "wazuh-mail-relay.wazuh.svc.cluster.local"),
                      int(E("SMTP_PORT", "25")), timeout=60) as s:
        s.send_message(msg)
    print(f"sent: {subject} -> {', '.join(to)}")


if __name__ == "__main__":
    subject, text, body = build(*search())
    data, rows = alerts_csv()
    note = (f"Attached: the {rows} alerts of level {CSV_LEVEL}+ (CSV)."
            if rows else f"No alerts of level {CSV_LEVEL}+.")
    text, body = text + "\n" + note, body.replace("</div>", f"<p>{html.escape(note)}</p></div>", 1)
    if E("DRY_RUN"):
        print(text)
    else:
        day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        send(subject, text, body, (f"wazuh-alerts-level{CSV_LEVEL}-{day}.csv", data) if rows else None)
