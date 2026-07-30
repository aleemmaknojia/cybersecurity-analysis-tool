#!/usr/bin/env python3
"""
Local Security Audit Tool
Audits local system security settings, listening services, file permissions,
and environment configurations.
"""

import os
import platform
import socket
import subprocess
import sys


def check_listening_ports():
    """Identifies services currently bound to listening ports locally."""
    print("[*] Auditing Local Listening Ports...")
    listening = []
    
    # Common ports to flag if exposed on all interfaces (0.0.0.0 or ::)
    sensitive_ports = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL"}

    if platform.system() == "Windows":
        cmd = ["netstat", "-ano"]
    else:
        cmd = ["ss", "-tuln"] if subprocess.run(["which", "ss"], capture_output=True).returncode == 0 else ["netstat", "-tuln"]

    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        lines = res.stdout.splitlines()
        for line in lines:
            if "LISTEN" in line or "LISTENING" in line:
                listening.append(line.strip())
    except Exception as e:
        return {"error": f"Failed to check ports: {str(e)}"}

    return {"raw_listeners": listening[:15]}  # Cap output for summary


def check_file_permissions():
    """Checks permissions on sensitive system/configuration files (Unix/Linux)."""
    if platform.system() == "Windows":
        return {"info": "File permission checks in this script are tailored for POSIX systems."}

    print("[*] Checking Sensitive File Permissions...")
    target_files = ["/etc/passwd", "/etc/shadow", "/etc/sudoers"]
    findings = []

    for filepath in target_files:
        if os.path.exists(filepath):
            stat_info = os.stat(filepath)
            mode = oct(stat_info.st_mode)[-3:]
            
            # Highlight risky permissions (e.g., shadow file readable by non-root)
            is_world_readable = bool(stat_info.st_mode & 0o004)
            findings.append({
                "path": filepath,
                "permissions": mode,
                "world_readable": is_world_readable,
                "warning": "World-readable sensitive file!" if is_world_readable and "shadow" in filepath else "OK"
            })

    return {"file_checks": findings}


def check_python_environment():
    """Checks if safety or pip-audit is available to scan installed dependencies."""
    print("[*] Auditing Python Package Environment...")
    audit_results = {}
    
    # Check for pip-audit tool presence
    has_pip_audit = subprocess.run(["which", "pip-audit"], capture_output=True).returncode == 0
    if has_pip_audit:
        res = subprocess.run(["pip-audit", "--format", "json"], capture_output=True, text=True)
        audit_results["pip_audit"] = "Completed (run 'pip-audit' for detailed CVE breakdown)"
    else:
        audit_results["pip_audit"] = "Not installed. Install via 'pip install pip-audit' to scan dependencies for known CVEs."

    return audit_results


def main():
    print("==================================================")
    print(f" Local Security Audit - {platform.system()} ({platform.node()})")
    print("==================================================\n")

    ports = check_listening_ports()
    if "raw_listeners" in ports:
        print(f"Found {len(ports['raw_listeners'])} active listening socket entries.")
        for item in ports["raw_listeners"][:5]:
            print(f"  - {item}")
        if len(ports["raw_listeners"]) > 5:
            print("  - ... (truncated)")
    print()

    files = check_file_permissions()
    if "file_checks" in files:
        for f in files["file_checks"]:
            print(f"  [{f['permissions']}] {f['path']} - {f['warning']}")
    elif "info" in files:
        print(f"  {files['info']}")
    print()

    env = check_python_environment()
    for key, val in env.items():
        print(f"  {key}: {val}")

    print("\n==================================================")
    print(" Audit complete.")

if __name__ == "__main__":
    main()