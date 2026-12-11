#!/bin/bash
# Runs INSIDE the Ubuntu VM, as a user with sudo rights (lab user "wazuh").
# Makes real events for every Linux server rule, then cleans up what it created.
# Usage: generate-events.sh <password of the current user>
# Lab only: creates test users (rb-*), installs then removes nmap, opens port 8099 for ~2 minutes.
set -u
PW=$1; ME=$(id -un); T=127.0.0.1
P()  { echo "$PW" | sudo -S -p '' "$@"; }            # sudo as the current user (logged by sudo)
say() { printf '\n== %s\n' "$*"; }
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=5"
ssh_pw() { sshpass -p "$2" ssh $SSHO "$1@$T" true 2>/dev/null; }

say "prerequisite: sshpass (to script SSH password logins)"
command -v sshpass >/dev/null || P env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sshpass >/dev/null

say "network: open port 8099 now (the port list is read every 60 s)"
python3 -m http.server 8099 >/dev/null 2>&1 & WEB=$!

# ---------------- SSH and sign-ins ----------------
say "ssh: success, wrong password, unknown user, root attempt"
ssh_pw "$ME" "$PW"
ssh_pw "$ME" wrong-password
ssh_pw rb-nobody x
ssh_pw root x
say "ssh: 8 wrong passwords from one address, then a success (brute force, then success after it)"
for i in 1 2 3 4 5 6 7 8; do ssh_pw "$ME" "wrong-$i"; done
sleep 2; ssh_pw "$ME" "$PW"
say "ssh: new key added to authorized_keys"
mkdir -p ~/.ssh; echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbHq1uC3ZpHn3r0Tz7cXcY1tTQ8Cq6oVvP9r8e2kq1M rb-test-key" >> ~/.ssh/authorized_keys
sleep 3; sed -i '/rb-test-key/d' ~/.ssh/authorized_keys

# ---------------- accounts ----------------
say "accounts: group, user, password, comment"
P groupadd rb-group
P useradd -m -s /bin/bash rb-user
echo "rb-user:Rb-Pass-1" | P chpasswd
P usermod -c "test account" rb-user
say "accounts: user with UID 0 (a second root)"
P useradd -o -u 0 -g 0 -M -N -s /usr/sbin/nologin rb-root
sleep 2; P sed -i '/^rb-root:/d' /etc/passwd /etc/shadow

# ---------------- privilege escalation ----------------
say "sudo: root shell (sudo su, sudo -i)"
P su -c true
P -i true
say "sudo: 3 wrong passwords"
for i in 1 2 3; do echo "wrong-$i" | sudo -S -k -p '' true 2>/dev/null; done
sudo -k
say "sudo: user not allowed (rb-user is not in sudoers)"
P su - rb-user -c "echo Rb-Pass-1 | sudo -S -k -p '' true" 2>/dev/null
say "sudo: rb-user added to the sudo group"
P usermod -aG sudo rb-user
say "sudoers: new file in /etc/sudoers.d"
P sh -c 'echo "rb-user ALL=(ALL) NOPASSWD: /usr/bin/true" > /etc/sudoers.d/rb-test && chmod 440 /etc/sudoers.d/rb-test'

# ---------------- persistence and config files ----------------
say "persistence: cron job, systemd unit, sshd config"
P sh -c 'echo "*/30 * * * * root /usr/bin/true" > /etc/cron.d/rb-test'
P sh -c 'printf "[Unit]\nDescription=rb test\n[Service]\nExecStart=/usr/bin/true\n" > /etc/systemd/system/rb-test.service'
P sh -c 'echo "# rb test" > /etc/ssh/sshd_config.d/rb-test.conf'

# ---------------- software and firewall ----------------
say "software: install, then remove nmap"
P env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nmap >/dev/null
P env DEBIAN_FRONTEND=noninteractive apt-get purge -y -qq nmap >/dev/null
say "firewall: ufw rule added, then deleted"
P ufw allow 8099/tcp >/dev/null
P ufw delete allow 8099/tcp >/dev/null

# ---------------- clean up ----------------
say "clean up: test files, users and group"
P rm -f /etc/sudoers.d/rb-test /etc/cron.d/rb-test /etc/systemd/system/rb-test.service /etc/ssh/sshd_config.d/rb-test.conf
P userdel -r rb-user 2>/dev/null
P groupdel rb-group

say "network: keep port 8099 open until the port list has been read twice, then close it"
sleep 75; kill $WEB
echo "done"
