# linux-hardening-ansible

[![CI](https://github.com/aktharbarvees09-crypto/linux-hardening-ansible/actions/workflows/ci.yml/badge.svg)](https://github.com/aktharbarvees09-crypto/linux-hardening-ansible/actions/workflows/ci.yml)

An Ansible role that applies a security baseline to RHEL-family (Rocky/Alma/RHEL 9) and Ubuntu 24.04 servers, and a shell checker that reports PASS or FAIL for each control.

Every push is tested on fresh Rocky Linux 9 and Ubuntu 24.04 containers:

1. The checker runs on the untouched image and **must fail**. If it passed, it would not be checking anything.
2. The playbook hardens the container.
3. The playbook runs a second time and **must report `changed=0`**, proving the role is idempotent.
4. The checker runs again and **must pass**.

## What it changes

| Area | Controls |
|---|---|
| SSH | No root login, keys only (no passwords or keyboard-interactive), 3 auth tries, idle timeout, no X11/agent/TCP forwarding, verbose logging, login banner. Modern ciphers on Ubuntu; RHEL keeps its system crypto policy. Config is checked with `sshd -t` before it is used. |
| sudo | Separate pty, every command logged to `/var/log/sudo.log`, 5-minute timeout. Validated with `visudo` before it is written. |
| Kernel and network | No IP forwarding or ICMP redirects, source routing off, reverse-path filtering, SYN cookies, full ASLR, restricted `dmesg` and kernel pointers, no SUID core dumps. |
| Auditing | auditd rules for account files, sudoers, SSH config, logins, clock changes and kernel modules. Optional `-e 2` lock. |
| Accounts | 90-day password expiry, 14-character minimum length (pwquality), umask 027 for new users. |
| Files | Correct owners and modes on `/etc/passwd`, `shadow`, `group`, `gshadow`. Unused filesystem modules (cramfs, udf, ...) blocked. |
| Packages | telnet, rsh, talk and tftp clients removed. |
| Firewall | firewalld (RHEL) or ufw (Ubuntu): deny inbound except the allowed ports (22/tcp by default). |
| SELinux | Enforcing, targeted policy (RHEL family). Warns when a reboot is needed. |

## Use it

```bash
ansible-galaxy collection install -r requirements.yml
cp inventory/hosts.example.ini inventory/hosts.ini   # add your servers

# Dry run on one server first and read the diff
ansible-playbook -i inventory/hosts.ini site.yml --limit web1 --check --diff

# Apply, or apply one area only
ansible-playbook -i inventory/hosts.ini site.yml --limit web1
ansible-playbook -i inventory/hosts.ini site.yml --tags ssh,sudo
```

> **Before you apply:** password logins over SSH are turned off. Make sure every account you need has a working SSH key, and keep a second session open until you have tested a new login.

Everything is a variable in [`roles/hardening/defaults/main.yml`](roles/hardening/defaults/main.yml). Common changes:

```yaml
hardening_ssh_allow_groups: [sshusers]        # only these groups may log in
hardening_firewall_allowed_ports: [22/tcp, 443/tcp]
hardening_sysctl: {...}                       # Docker or Kubernetes hosts need net.ipv4.ip_forward: 1
hardening_audit_immutable: true               # lock audit rules until reboot
```

## Check a server

```bash
sudo ./scripts/check_hardening.sh
```

Real output from the CI test on a fresh Ubuntu 24.04 container (`--container` skips the live service, firewall and SELinux checks):

```
Before hardening:  Summary: 7 passed, 18 failed, 2 skipped
First run:         ubuntu2404 : ok=21  changed=13  failed=0
Second run:        ubuntu2404 : ok=21  changed=0   failed=0
After hardening:   Summary: 31 passed, 0 failed, 2 skipped
```

Rocky Linux 9 gives the same result: 18 failures before, `changed=0` on the second run, 31 passed after.

It exits 1 if any check fails, so it can run from cron or a monitoring agent. SSH is checked with `sshd -T`, which prints the settings sshd will actually use after all config files are merged, not just what one file says.

## Run the tests yourself

Needs Docker and Ansible:

```bash
pip install ansible
ansible-galaxy collection install -r requirements.yml
tests/run.sh rocky9 rockylinux/rockylinux:9
tests/run.sh ubuntu2404 ubuntu:24.04
```

## Limits

- Containers have no init system, firewall or SELinux, so the tests switch off starting services, loading sysctl values, the firewall and SELinux (`hardening_manage_services`, `hardening_sysctl_apply`, `hardening_manage_selinux`). The config files for those areas are still written and checked; the services themselves are only exercised on a real VM.
- This is a practical baseline inspired by CIS benchmark controls, not a complete or certified CIS implementation.

## Repository layout

```
site.yml                     playbook
roles/hardening/             the role (tasks per area, templates, OS-family vars)
scripts/check_hardening.sh   PASS/FAIL compliance checker
tests/run.sh                 container test: fail, harden, idempotence, pass
.github/workflows/ci.yml     yamllint, ansible-lint (production profile), shellcheck, container tests
```

## Licence

MIT
