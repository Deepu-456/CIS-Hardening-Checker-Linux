#!/usr/bin/env python3
"""System Hardening Checker — CIS-inspired Linux security configuration checks."""

import sys
import json
import os
import pwd
import subprocess
import argparse
from pathlib import Path
from datetime import datetime


CHECKS = []

def check(name, severity, category, func):
    CHECKS.append((name, severity, category, func))


# ── File Permissions ──────────────────────────────────────────────

def check_shadow_perms():
    try:
        st = os.stat('/etc/shadow')
        perms = oct(st.st_mode)[-3:]
        owner = st.st_uid
        if perms in ('000', '400', '600') and owner == 0:
            return True, f"Permissions: {perms}"
        return False, f"Weak permissions: {perms} (should be 000 or 600, root owned)"
    except:
        return False, "Could not check"

check('Shadow File Permissions', 'HIGH', 'File Permissions', check_shadow_perms)

def check_passwd_perms():
    try:
        st = os.stat('/etc/passwd')
        perms = oct(st.st_mode)[-3:]
        if perms in ('644', '444'): return True, f"Permissions: {perms}"
        return False, f"Weak permissions: {perms}"
    except:
        return False, "Could not check"

check('Passwd File Permissions', 'MEDIUM', 'File Permissions', check_passwd_perms)

def check_suid_binaries():
    try:
        r = subprocess.run(['find', '/usr/bin', '/usr/sbin', '/bin', '/sbin',
                          '-perm', '-4000', '-type', 'f'], capture_output=True, text=True, timeout=30)
        suids = [s for s in r.stdout.strip().split('\n') if s]
        unexpected = [s for s in suids if not any(k in s for k in ['sudo', 'su', 'passwd', 'pkexec', 'newgrp', 'gpasswd'])]
        if unexpected:
            return False, f"Unexpected SUID: {', '.join(unexpected[:5])}"
        return True, f"SUID count: {len(suids)}"
    except:
        return False, "Could not check"

check('SUID Binaries', 'MEDIUM', 'File Permissions', check_suid_binaries)


# ── SSH Configuration ─────────────────────────────────────────────

def check_ssh_root_login():
    try:
        r = subprocess.run(['grep', '^PermitRootLogin', '/etc/ssh/sshd_config'],
                         capture_output=True, text=True, timeout=10)
        for line in r.stdout.strip().split('\n'):
            if 'no' in line.split()[-1] if line.split() else False:
                return True, "Root login disabled"
            elif 'yes' in line.split()[-1] if line.split() else False:
                return False, "Root login enabled"
        return False, "PermitRootLogin not set (defaults to yes on some systems)"
    except:
        return False, "Could not check"

check('SSH Root Login', 'HIGH', 'SSH Configuration', check_ssh_root_login)

def check_ssh_protocol():
    try:
        r = subprocess.run(['grep', '^Protocol', '/etc/ssh/sshd_config'],
                         capture_output=True, text=True, timeout=10)
        if '2' in r.stdout: return True, "Protocol 2"
        return False, f"Protocol: {r.stdout.strip() or 'not set (defaults to 2)'}"
    except:
        return False, "Could not check"

check('SSH Protocol Version', 'HIGH', 'SSH Configuration', check_ssh_protocol)

def check_ssh_password_auth():
    try:
        r = subprocess.run(['grep', '^PasswordAuthentication', '/etc/ssh/sshd_config'],
                         capture_output=True, text=True, timeout=10)
        for line in r.stdout.strip().split('\n'):
            parts = line.split()
            if len(parts) >= 2:
                if parts[-1].lower() == 'no':
                    return True, "Password auth disabled"
                return False, "Password auth enabled"
        return False, "PasswordAuthentication not set (defaults to yes)"
    except:
        return False, "Could not check"

check('SSH Password Auth', 'MEDIUM', 'SSH Configuration', check_ssh_password_auth)


# ── Network Security ──────────────────────────────────────────────

def check_ip_forward():
    try:
        r = subprocess.run(['sysctl', '-n', 'net.ipv4.ip_forward'], capture_output=True, text=True, timeout=5)
        if r.stdout.strip() == '0': return True, "IP forwarding disabled"
        return False, f"IP forwarding: {r.stdout.strip()}"
    except:
        return False, "Could not check"

check('IP Forwarding', 'HIGH', 'Network Security', check_ip_forward)

def check_broadcast_ping():
    try:
        r = subprocess.run(['sysctl', '-n', 'net.ipv4.icmp_echo_ignore_broadcasts'],
                         capture_output=True, text=True, timeout=5)
        if r.stdout.strip() == '1': return True, "Broadcast ping ignored"
        return False, f"Broadcast ping: {r.stdout.strip()}"
    except:
        return False, "Could not check"

check('Broadcast ICMP', 'MEDIUM', 'Network Security', check_broadcast_ping)

def check_tcp_syncookies():
    try:
        r = subprocess.run(['sysctl', '-n', 'net.ipv4.tcp_syncookies'], capture_output=True, text=True, timeout=5)
        if r.stdout.strip() == '1': return True, "SYN cookies enabled"
        return False, f"SYN cookies: {r.stdout.strip()}"
    except:
        return False, "Could not check"

check('TCP SYN Cookies', 'MEDIUM', 'Network Security', check_tcp_syncookies)


# ── System Configuration ──────────────────────────────────────────

def check_core_dumps():
    try:
        r = subprocess.run(['grep', '^*\s*hard\s*core', '/etc/security/limits.conf'],
                         capture_output=True, text=True, timeout=10)
        r2 = subprocess.run(['sysctl', '-n', 'fs.suid_dumpable'], capture_output=True, text=True, timeout=5)
        if '0' in r2.stdout.strip(): return True, f"Core dumps: {r2.stdout.strip()}"
        return False, f"Core dumps enabled: fs.suid_dumpable={r2.stdout.strip()}"
    except:
        return False, "Could not check"

check('Core Dumps', 'LOW', 'System Security', check_core_dumps)

def check_kernel_kptr():
    try:
        r = subprocess.run(['sysctl', '-n', 'kernel.kptr_restrict'], capture_output=True, text=True, timeout=5)
        if r.stdout.strip() == '2': return True, "kptr_restrict=2"
        elif r.stdout.strip() == '1': return False, "kptr_restrict=1 (should be 2)"
        return False, f"kptr_restrict={r.stdout.strip()} (should be 2)"
    except:
        return False, "Could not check"

check('Kernel Pointer Restriction', 'MEDIUM', 'System Security', check_kernel_kptr)

def check_apparmor():
    try:
        r = subprocess.run(['aa-status', '--enabled'], capture_output=True, text=True, timeout=10)
        if r.returncode == 0: return True, "AppArmor enabled"
        r2 = subprocess.run(['which', 'aa-status'], capture_output=True, text=True, timeout=5)
        if r2.returncode == 0: return False, "AppArmor installed but not enabled"
        return False, "AppArmor not found"
    except:
        return False, "Could not check"

check('AppArmor', 'MEDIUM', 'System Security', check_apparmor)

def check_ufw():
    try:
        r = subprocess.run(['ufw', 'status'], capture_output=True, text=True, timeout=10)
        if 'active' in r.stdout.lower(): return True, "UFW active"
        return False, "UFW not active"
    except:
        return False, "UFW not installed"

check('Firewall (UFW)', 'HIGH', 'System Security', check_ufw)

def check_auditd():
    try:
        r = subprocess.run(['systemctl', 'is-active', 'auditd'], capture_output=True, text=True, timeout=10)
        if r.stdout.strip() == 'active': return True, "auditd running"
        return False, "auditd not running"
    except:
        return False, "Could not check"

check('Audit Daemon', 'MEDIUM', 'System Security', check_auditd)

def check_kernel_version():
    try:
        r = subprocess.run(['uname', '-r'], capture_output=True, text=True, timeout=5)
        return True, f"Kernel: {r.stdout.strip()}"
    except:
        return False, "Could not check"

check('Kernel Version', 'INFO', 'System Information', check_kernel_version)


# ── User Security ─────────────────────────────────────────────────

def check_empty_passwords():
    try:
        r = subprocess.run(['awk', '-F:', '($2 == "") {print $1}', '/etc/shadow'],
                         capture_output=True, text=True, timeout=10)
        if r.stdout.strip(): return False, f"Users with empty password: {r.stdout.strip()}"
        return True, "No empty passwords"
    except:
        return False, "Could not check"

check('Empty Passwords', 'CRITICAL', 'User Security', check_empty_passwords)

def check_uid0():
    try:
        r = subprocess.run(['awk', '-F:', '($3 == 0) {print $1}', '/etc/passwd'],
                         capture_output=True, text=True, timeout=10)
        users = [u for u in r.stdout.strip().split('\n') if u]
        unexpected = [u for u in users if u != 'root']
        if unexpected: return False, f"Non-root UID 0: {', '.join(unexpected)}"
        return True, f"UID 0 users: {', '.join(users) if users else 'root only'}"
    except:
        return False, "Could not check"

check('UID 0 Accounts', 'HIGH', 'User Security', check_uid0)


def main():
    parser = argparse.ArgumentParser(description='System Hardening Checker')
    parser.add_argument('--format', choices=['terminal', 'json'], default='terminal')
    parser.add_argument('--output', '-o', help='Save report')
    parser.add_argument('--category', help='Filter by category')
    parser.add_argument('--min-severity', default='LOW', choices=['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'])
    args = parser.parse_args()

    severity_levels = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
    min_level = severity_levels.get(args.min_severity, 3)

    results = []

    print(f"System Hardening Checker")
    print(f"{'='*60}\n")

    for name, severity, category, func in CHECKS:
        if args.category and category.lower() != args.category.lower():
            continue
        if severity_levels.get(severity, 4) > min_level:
            continue

        try:
            passed, detail = func()
        except Exception as e:
            passed, detail = False, str(e)

        result = {'check': name, 'severity': severity, 'category': category, 'passed': passed, 'detail': detail}
        results.append(result)

        status = '\033[92mPASS\033[0m' if passed else '\033[91mFAIL\033[0m'
        color = {'CRITICAL': '\033[91m', 'HIGH': '\033[93m', 'MEDIUM': '\033[94m', 'LOW': '\033[92m', 'INFO': '\033[96m'}
        c = color.get(severity, '\033[0m')
        print(f"  {status} {c}[{severity}]{'\033[0m'} {name}")
        print(f"         {detail}")
        print()

    passed_count = sum(1 for r in results if r['passed'])
    failed_count = sum(1 for r in results if not r['passed'])

    print(f"{'='*60}")
    print(f"  RESULTS: {passed_count} passed, {failed_count} failed of {len(results)} checks")

    if failed_count > 0:
        print(f"\n  \033[93mFailed checks (by severity):\033[0m")
        for s in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']:
            count = sum(1 for r in results if not r['passed'] and r['severity'] == s)
            if count > 0:
                c = {'CRITICAL': '\033[91m', 'HIGH': '\033[93m', 'MEDIUM': '\033[94m', 'LOW': '\033[92m', 'INFO': '\033[96m'}
                print(f"    {c[s]}[{s}]{'\033[0m'} {count}")

    if args.output:
        with open(args.output, 'w') as f:
            json.dump({'timestamp': datetime.now().isoformat(),
                      'results': results, 'passed': passed_count, 'failed': failed_count}, f, indent=2)
        print(f"\nReport saved: {args.output}")


if __name__ == '__main__':
    main()
