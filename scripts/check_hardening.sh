#!/usr/bin/env bash
# check_hardening.sh - check a server against the hardening baseline and report PASS/FAIL per control.
#   sudo ./check_hardening.sh               # full check on a running server
#   sudo ./check_hardening.sh --container   # skip runtime checks (services, firewall, SELinux, live sysctl)
# Exit code: 0 when nothing failed, 1 when any check failed, 3 for a usage error.
set -uo pipefail

container=0
case "${1:-}" in
  --container) container=1 ;;
  "") [ -f /.dockerenv ] && container=1 ;;
  -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
  *) echo "unknown option: $1" >&2; exit 3 ;;
esac

[ "$(id -u)" -eq 0 ] || { echo "run as root (sshd -T and /etc/shadow need it)" >&2; exit 3; }

pass=0 fail=0 skip=0
ok()   { echo "PASS  $1"; pass=$((pass + 1)); }
bad()  { echo "FAIL  $1"; fail=$((fail + 1)); }
na()   { echo "SKIP  $1"; skip=$((skip + 1)); }
check() { local desc="$1"; shift; if "$@" > /dev/null 2>&1; then ok "$desc"; else bad "$desc"; fi; }

os_family=unknown
if command -v rpm > /dev/null && [ -f /etc/redhat-release ]; then os_family=redhat
elif command -v dpkg > /dev/null; then os_family=debian; fi

installed() {
  if [ "$os_family" = redhat ]; then
    rpm -q "$1" > /dev/null 2>&1
  else
    [ "$(dpkg-query -W -f='${Status}' "$1" 2> /dev/null)" = "install ok installed" ]
  fi
}
not_installed() { ! installed "$1"; }

echo "== SSH (effective configuration from sshd -T)"
if command -v sshd > /dev/null && sshd_t=$(sshd -T 2> /dev/null); then
  for want in "permitrootlogin no" "passwordauthentication no" "permitemptypasswords no" \
              "kbdinteractiveauthentication no" "x11forwarding no" "maxauthtries 3" "banner /etc/issue.net"; do
    check "ssh: $want" grep -qx "$want" <<< "$sshd_t"
  done
else
  bad "ssh: sshd is missing or its configuration does not load"
fi

echo "== sudo"
check "sudo: configuration is valid" visudo -c
check "sudo: commands are logged" grep -qs '^Defaults logfile=' /etc/sudoers.d/10-hardening
check "sudo: runs in its own pty" grep -qs '^Defaults use_pty' /etc/sudoers.d/10-hardening

echo "== Kernel and network settings"
for kv in "net.ipv4.ip_forward=0" "net.ipv4.conf.all.accept_redirects=0" "net.ipv4.conf.all.send_redirects=0" \
          "net.ipv4.tcp_syncookies=1" "kernel.randomize_va_space=2" "fs.suid_dumpable=0"; do
  key=${kv%%=*} val=${kv#*=}
  if [ "$container" -eq 1 ]; then
    check "sysctl (configured): $key = $val" grep -qsx "$key = $val" /etc/sysctl.d/90-hardening.conf
  else
    check "sysctl (live): $key = $val" test "$(sysctl -n "$key" 2> /dev/null)" = "$val"
  fi
done

echo "== Auditing"
for k in identity scope sshd time-change modules; do
  check "auditd rule: $k" grep -qs -- "-k $k" /etc/audit/rules.d/50-hardening.rules
done
if [ "$container" -eq 1 ]; then na "auditd: running with rules loaded (container)"
else check "auditd: running with rules loaded" sh -c 'auditctl -l | grep -q "key=identity\|-k identity"'; fi

echo "== Accounts and passwords"
check "login.defs: PASS_MAX_DAYS 90 or less" sh -c 'v=$(awk "/^PASS_MAX_DAYS/ {print \$2}" /etc/login.defs); [ -n "$v" ] && [ "$v" -le 90 ]'
check "pwquality: minimum length 14 or more" sh -c 'v=$(grep -hs "^minlen" /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf | tail -1 | tr -dc 0-9); [ -n "$v" ] && [ "$v" -ge 14 ]'
check "accounts: no empty password fields" sh -c '! awk -F: "(\$2 == \"\") {found=1} END {exit !found}" /etc/shadow'
check "accounts: root is the only UID 0" sh -c '[ "$(awk -F: "\$3 == 0" /etc/passwd | cut -d: -f1)" = root ]'

echo "== Files and modules"
check "/etc/passwd is 644" test "$(stat -c %a /etc/passwd)" = 644
check "/etc/shadow is 640 or tighter" sh -c 'm=$(stat -c %a /etc/shadow); [ "$m" = 0 ] || [ "$m" = 640 ] || [ "$m" = 600 ]'
check "cramfs module is disabled" grep -qs '^install cramfs /bin/false' /etc/modprobe.d/hardening-filesystems.conf
for p in telnet rsh rsh-client; do
  check "legacy package not installed: $p" not_installed "$p"
done

echo "== Firewall and SELinux"
if [ "$container" -eq 1 ]; then
  na "firewall: active (container)"
  [ "$os_family" = redhat ] && na "selinux: enforcing (container)"
elif [ "$os_family" = redhat ]; then
  check "firewall: firewalld is running" firewall-cmd --state
  check "selinux: enforcing" test "$(getenforce)" = Enforcing
else
  check "firewall: ufw is active" sh -c 'ufw status | grep -q "Status: active"'
fi

echo
echo "Summary: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
