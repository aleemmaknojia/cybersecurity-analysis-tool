# Firewall Configuration Detector

A cross-platform Python utility designed to inspect and report the current status and active profiles of local operating system firewalls.

## Features

- **Cross-Platform Compatibility**: Automatically detects the underlying OS (Windows, macOS, or Linux).
- **Windows Support**: Queries Windows Defender Firewall profiles (Domain, Private, Public) and default inbound/outbound actions using PowerShell CIM cmdlets.
- **macOS Support**: Audits both the Application Firewall (`socketfilterfw`) and the native Packet Filter (`pfctl`).
- **Linux Support**: Sequentially inspects `ufw`, `nftables`, and `iptables` to discover the active filtering framework.

---

## Requirements

- **Python**: Version 3.6 or higher.
- **Permissions**: Administrator or `sudo` privileges (recommended) to allow full inspection of security policies.

---

## Execution

### 1. Linux / macOS

Give execution permissions and run with elevated privileges to view full rule tables:

```bash
chmod +x detect_firewall.py
sudo python3 detect_firewall.py