#!/usr/bin/env bash
# Checks the log-based Linux server rules (0600-linux_server_rules.xml) with wazuh-logtest,
# using real log lines from the Ubuntu 24.04 lab VM. File-change (FIM) rules and the
# listening-ports rule need a real agent: scripts/linux-agent/test-agent-rules.sh.
# Usage: tests/run_logtest_linux.sh [namespace] [pod]
set -u
NS=${1:-wazuh}; POD=${2:-wazuh-manager-worker-0}
LT="kubectl exec -i -n $NS $POD -- /var/ossec/bin/wazuh-logtest"
fail=0
last_id() { grep -oE "id: '[0-9]+'" | tail -1 | tr -dc 0-9; }
check() {  # want, description, log lines (one logtest session)
  local want=$1 what=$2; shift 2
  got=$(printf '%s\n' "$@" | $LT 2>&1 | last_id)
  if [ "$got" = "$want" ]; then echo "ok   $want  $what"; else echo "FAIL $what: want $want got ${got:-none}"; fail=1; fi
}
H="Dec 10 10:40:00 wazuh-agent"
SUDO1="$H sudo[7000]:    wazuh : PWD=/ ; USER=root ; COMMAND=/usr/bin/id"   # a user's first sudo is 5403

check 100601 "SSH password attempt as root"   "$H sshd[7460]: Failed password for root from 127.0.0.1 port 34620 ssh2"
check 100602 "SSH login as root"              "$H sshd[7460]: Accepted publickey for root from 10.0.0.5 port 34620 ssh2: ED25519 SHA256:abc"
check 5715   "SSH login, normal user"         "$H sshd[7305]: Accepted password for wazuh from 127.0.0.1 port 36130 ssh2"
check 5760   "SSH wrong password, normal user" "$H sshd[7418]: Failed password for wazuh from 127.0.0.1 port 36132 ssh2"
check 100610 "sudo su"                        "$SUDO1" "$H sudo[7629]:    wazuh : PWD=/ ; USER=root ; COMMAND=/usr/bin/su -c true"
check 100610 "sudo -i"                        "$SUDO1" "$H sudo[7648]:    wazuh : PWD=/root ; USER=root ; COMMAND=/bin/bash --login -c true"
check 5402   "sudo, ordinary command"         "$SUDO1" "$H sudo[7900]:    wazuh : PWD=/ ; USER=root ; COMMAND=/usr/bin/apt-get update"
F="$H sudo[7655]:    wazuh : 1 incorrect password attempt ; PWD=/ ; USER=root ; COMMAND=/usr/bin/true"
check 100611 "3 wrong sudo passwords"         "$F" "$F" "$F"
check 100612 "user added to sudo group"       "$H usermod[7693]: add 'rb-user' to group 'sudo'"
check 100614 "password changed with sudo"     "$SUDO1" "$H sudo[7602]:    wazuh : PWD=/ ; USER=root ; COMMAND=/usr/sbin/chpasswd"
check 100620 "user with UID 0"                "$H useradd[7617]: new user: name=rb-root, UID=0, GID=0, home=/home/rb-root, shell=/usr/sbin/nologin, from=none"
check 5902   "user added, normal UID"         "$H useradd[7591]: new user: name=rb-user, UID=1001, GID=1002, home=/home/rb-user, shell=/bin/bash, from=none"
check 100630 "hacking tool installed (nmap)"  "2026-12-10 10:40:20 status installed nmap:arm64 7.94+git20230807.3be01efb1+dfsg-3build2"
check 2902   "ordinary package installed"     "2026-12-10 10:39:37 status installed sshpass:arm64 1.09-1"
check 100641 "ufw rule added with sudo"       "$SUDO1" "$H sudo[7900]:    wazuh : PWD=/ ; USER=root ; COMMAND=/usr/sbin/ufw allow 8099/tcp"
check 5402   "ufw status (read only)"         "$SUDO1" "$H sudo[7900]:    wazuh : PWD=/ ; USER=root ; COMMAND=/usr/sbin/ufw status"

[ $fail = 0 ] && echo "ALL PASSED" || { echo "SOME FAILED"; exit 1; }
