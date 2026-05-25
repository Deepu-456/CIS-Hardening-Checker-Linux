# System Hardening Checker

CIS-inspired Linux security configuration checks. Scans file permissions, SSH configuration, network settings, kernel parameters, user security, and system services.

## Checks (20+)

### File Permissions
- /etc/shadow permissions (should be 000 or 600)
- /etc/passwd permissions (should be 644)
- Unexpected SUID binaries

### SSH Configuration
- Root login disabled
- Protocol 2 enforced
- Password authentication disabled

### Network Security
- IP forwarding disabled
- Broadcast ICMP ignored
- TCP SYN cookies enabled

### System Security
- Core dumps disabled
- Kernel pointer restriction (kptr_restrict=2)
- AppArmor enabled
- UFW firewall active
- auditd running

### User Security
- No empty passwords
- Only root has UID 0

## Usage

```bash
# Full audit
python hardening-check.py

# Filter by severity
python hardening-check.py --min-severity HIGH

# Filter by category
python hardening-check.py --category "SSH Configuration"

# JSON output
python hardening-check.py -o hardening-report.json
```
