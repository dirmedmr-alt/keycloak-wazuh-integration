#!/bin/bash
# Configures ClamAV on an Ubuntu Wazuh agent for detection (run as root, after
# `apt-get install clamav clamav-daemon` and the first signature download by freshclam):
#  - clamd detections reach the journal ("file: Signature FOUND") -> Wazuh rules 52502, 100720
#    (fields extracted by the decoder 0710-malware_decoders.xml)
#  - on-access scanning (clamonacc) of the folders where malware usually lands
#  - detection only: Ubuntu's clamonacc unit moves detected files to /root/quarantine; this
#    drop-in removes that (automatic actions are decided separately, with Wazuh active response)
#  - no second copy of the signatures in memory during updates (ConcurrentDatabaseReload no):
#    clamd needs ~1-1.5 GB of RAM, a reload would briefly double it
set -eu
C=/etc/clamav/clamd.conf
set_opt() {  # key value : replace the line if present, add it otherwise
  if grep -q "^$1 " "$C"; then sed -i "s|^$1 .*|$1 $2|" "$C"; else echo "$1 $2" >> "$C"; fi
}
# Ubuntu runs clamd in the foreground: its output already goes to the journal, which the agent
# reads. LogSyslog would log every detection a second time.
set_opt LogSyslog false
set_opt ConcurrentDatabaseReload false
set_opt OnAccessPrevention false
set_opt OnAccessExcludeUname clamav
set_opt OnAccessMaxFileSize 25M
# clamonacc refuses to watch the folder clamd uses for its temp files (default /tmp):
# give clamd its own one, so /tmp can be watched
install -d -o clamav -g clamav -m 0750 /var/lib/clamav/tmp
set_opt TemporaryDirectory /var/lib/clamav/tmp
sed -i '/^OnAccessIncludePath /d' "$C"
for p in /tmp /var/tmp /dev/shm; do echo "OnAccessIncludePath $p" >> "$C"; done

mkdir -p /etc/systemd/system/clamav-clamonacc.service.d
cat > /etc/systemd/system/clamav-clamonacc.service.d/detect-only.conf <<'EOF'
# Detection only: report, don't move files (the packaged unit uses --move=/root/quarantine)
[Service]
ExecStart=
ExecStart=/usr/sbin/clamonacc -F --log=/var/log/clamav/clamonacc.log
EOF
systemctl daemon-reload
systemctl enable --now clamav-daemon >/dev/null 2>&1
systemctl restart clamav-daemon
for i in $(seq 1 90); do [ -S /run/clamav/clamd.ctl ] && break; sleep 2; done   # loading signatures takes a while
systemctl enable --now clamav-clamonacc >/dev/null 2>&1
systemctl restart clamav-clamonacc
sleep 5
echo "clamd:    $(systemctl is-active clamav-daemon)"
echo "clamonacc: $(systemctl is-active clamav-clamonacc)"
grep -E '^(LogSyslog|ConcurrentDatabaseReload|OnAccess)' "$C"
