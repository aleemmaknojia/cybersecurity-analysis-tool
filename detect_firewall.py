#!/usr/bin/env python3
"""
Firewall Configuration Detector
Supports: Linux (ufw, iptables, nftables), macOS (socketfilterfw, pf), and Windows (NetFirewallProfile)
"""

import json
import os
import platform
import subprocess
import sys


def run_command(cmd):
    """Executes a system command and returns stdout, stderr, and returncode."""
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except FileNotFoundError:
        return "", f"Command not found: {cmd[0]}", -1
    except Exception as e:
        return "", str(e), -1


def detect_windows():
    """Detects Windows Defender Firewall status and active profiles."""
    ps_cmd = (
        "Get-NetFirewallProfile | Select-Name Name, Enabled, DefaultInboundAction, DefaultOutboundAction "
        "| ConvertTo-Json"
    )
    stdout, stderr, code = run_command(["powershell", "-Command", ps_cmd])

    result = {
        "os": "Windows",
        "raw_status": stdout if code == 0 else stderr,
        "profiles": [],
        "errors": [] if code == 0 else [stderr]
    }

    if code == 0 and stdout:
        try:
            data = json.loads(stdout)
            if isinstance(data, dict):
                data = [data]
            for profile in data:
                result["profiles"].append({
                    "name": profile.get("Name"),
                    "enabled": profile.get("Enabled") == 1,
                    "inbound": profile.get("DefaultInboundAction"),
                    "outbound": profile.get("DefaultOutboundAction")
                })
        except json.JSONDecodeError:
            result["errors"].append("Failed to parse PowerShell JSON output.")

    return result


def detect_macos():
    """Detects macOS Application Firewall (socketfilterfw) and Packet Filter (pf)."""
    result = {
        "os": "macOS",
        "app_firewall": {},
        "pf_firewall": {},
        "errors": []
    }

    # 1. Application Firewall (socketfilterfw)
    cmd = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]
    out, err, code = run_command(cmd)
    if code == 0:
        result["app_firewall"]["enabled"] = "enabled" in out.lower()
        result["app_firewall"]["raw"] = out
    else:
        result["errors"].append(f"socketfilterfw check failed: {err}")

    # 2. PF Status
    out, err, code = run_command(["sudo", "pfctl", "-s", "info"])
    if code == 0:
        result["pf_firewall"]["enabled"] = "Status: Enabled" in out
        result["pf_firewall"]["raw"] = out.split("\n")[0] if out else "Unknown"
    else:
        result["pf_firewall"]["enabled"] = False
        result["pf_firewall"]["raw"] = "Disabled or Root privileges required for pfctl"

    return result


def detect_linux():
    """Detects Linux firewalls: UFW, nftables, or iptables."""
    result = {
        "os": "Linux",
        "detected_engine": "Unknown",
        "status": "Unknown",
        "details": "",
        "errors": []
    }

    # Check UFW
    out, err, code = run_command(["ufw", "status"])
    if code == 0:
        result["detected_engine"] = "ufw"
        result["status"] = "Active" if "status: active" in out.lower() else "Inactive"
        result["details"] = out
        return result

    # Check nftables
    out, err, code = run_command(["nft", "list", "ruleset"])
    if code == 0:
        result["detected_engine"] = "nftables"
        result["status"] = "Active" if out.strip() else "Empty Ruleset"
        result["details"] = out[:500] + ("..." if len(out) > 500 else "")
        return result

    # Check iptables
    out, err, code = run_command(["iptables", "-L", "-n"])
    if code == 0:
        result["detected_engine"] = "iptables"
        result["status"] = "Active"
        result["details"] = out[:500] + ("..." if len(out) > 500 else "")
        return result

    result["errors"].append("Could not retrieve firewall status. Ensure root/sudo privileges are used.")
    return result


def main():
    system = platform.system()
    print(f"==================================================")
    print(f" Detecting Firewall Configuration ({system})")
    print(f"==================================================\n")

    if system == "Windows":
        info = detect_windows()
        print(f"Operating System: {info['os']}")
        if info["profiles"]:
            for p in info["profiles"]:
                status = "ENABLED" if p["enabled"] else "DISABLED"
                print(f" Profile [{p['name']}]: {status}")
                print(f"   Inbound Policy  : {p['inbound']}")
                print(f"   Outbound Policy : {p['outbound']}\n")
        else:
            print("Could not retrieve Windows firewall profiles.")
            if info["errors"]:
                print(f"Errors: {info['errors']}")

    elif system == "Darwin":
        info = detect_macos()
        print(f"Operating System: macOS")
        app_fw = "ENABLED" if info["app_firewall"].get("enabled") else "DISABLED/UNKNOWN"
        pf_fw = "ENABLED" if info["pf_firewall"].get("enabled") else "DISABLED/RESTRICTED"
        print(f" Application Firewall : {app_fw}")
        print(f" Packet Filter (pf)   : {pf_fw}\n")

    elif system == "Linux":
        info = detect_linux()
        print(f"Operating System : Linux")
        print(f"Engine Detected  : {info['detected_engine']}")
        print(f"Status           : {info['status']}\n")
        if info["details"]:
            print("--- Rule Details Snippet ---")
            print(info["details"])

    else:
        print(f"Unsupported OS: {system}")

if __name__ == "__main__":
    main()