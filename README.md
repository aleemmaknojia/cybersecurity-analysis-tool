# Local Security Audit Utility

A defensive Python script for auditing local system configurations, checking open listening network sockets, inspecting sensitive file permissions, and verifying dependency auditing capabilities.

## Features

- **Port & Service Inspection**: Queries locally active network listeners (`ss` / `netstat`) to detect bound ports and running services.
- **Permission Auditing**: Checks Unix/Linux permissions on critical system configuration files (`/etc/shadow`, `/etc/passwd`, `/etc/sudoers`).
- **Dependency Audit Integration**: Checks for local vulnerability scanners like `pip-audit` to detect known CVEs in Python packages.

---

## Requirements

- **Python**: 3.6 or higher.
- **Permissions**: Standard user privileges for basic output; `root`/`Administrator` privileges for inspecting privileged process ports and system files.

---

## Usage

Run the script directly via terminal or command prompt:

```bash
# Basic run
python3 local_security_audit.py

# Run with elevated privileges for full file permission and socket visibility
sudo python3 local_security_audit.py