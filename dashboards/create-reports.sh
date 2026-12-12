#!/usr/bin/env bash
# Creates the scheduled reports in the Wazuh dashboard (Reporting plugin), every day at 06:00 UTC:
#   - Security_Pack_daily_overview     PDF of the "Security Pack - Overview" dashboard, last 24 h
#   - Security_Pack_daily_high_alerts  CSV of the high alerts (level 10+), last 24 h
# They are kept in: menu -> Explore -> Reporting (download them there). This plugin version does
# not email scheduled reports: the daily email with the high-alerts CSV comes from daily-summary/.
# Import the dashboards first (dashboards/import.sh). Running it twice creates duplicates.
#   DASHBOARD_URL=https://localhost:8443 DASHBOARD_USER=admin DASHBOARD_PASSWORD=... dashboards/create-reports.sh
set -eu
URL=${DASHBOARD_URL:-https://localhost:8443}
USER=${DASHBOARD_USER:-admin}
: "${DASHBOARD_PASSWORD:?set DASHBOARD_PASSWORD}"
NOW=$(($(date +%s) * 1000))
TRIGGER='{"trigger_type":"Schedule","trigger_params":{"schedule_type":"Cron based","schedule":{"cron":{"expression":"0 6 * * *","timezone":"UTC"}},"enabled_time":'$NOW',"enabled":true}}'

create() {  # name, source, description, core_params
  curl -sk -u "$USER:$DASHBOARD_PASSWORD" -H 'osd-xsrf: true' -H 'Content-Type: application/json' \
    -X POST "$URL/api/reporting/reportDefinition" \
    -d '{"report_params":{"report_name":"'"$1"'","report_source":"'"$2"'","description":"'"$3"'","core_params":'"$4"'},"delivery":{"configIds":[],"title":"","textDescription":"","htmlDescription":""},"trigger":'"$TRIGGER"'}'
  echo
}
create Security_Pack_daily_overview Dashboard "Security Pack - Overview, last 24 hours" \
  '{"base_url":"/app/dashboards#/view/wsp-overview","report_format":"pdf","time_duration":"PT24H","header":"","footer":"","origin":"'"$URL"'"}'
create Security_Pack_daily_high_alerts "Saved search" "High alerts (level 10+), last 24 hours" \
  '{"base_url":"/app/discover#/view/wsp-s-high","report_format":"csv","time_duration":"PT24H","saved_search_id":"wsp-s-high","limit":10000,"excel":true,"origin":"'"$URL"'"}'
