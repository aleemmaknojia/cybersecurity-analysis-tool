#!/usr/bin/env python3
"""
Log Analysis Tool
Parses Web Access Logs (Apache/Nginx Combined) & Application Error Logs.
Generates traffic metrics, security highlights, and status code distributions.
"""

import argparse
import json
import re
from collections import Counter
from pathlib import Path

# Regular Expressions for parsing standard log formats
NGINX_APACHE_REGEX = re.compile(
    r'(?P<ip>[\d\.:a-fA-F]+)\s+-\s+-\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)?\s*(?P<endpoint>\S*)\s*HTTP/\d\.\d"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
)

GENERIC_LOG_REGEX = re.compile(
    r'^(?P<time>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})?\s*\[?(?P<level>INFO\vert{}WARN\vert{}WARNING\vert{}ERROR\vert{}CRITICAL\vert{}FATAL\vert{}DEBUG)\]?\s*(?P<message>.*)$',
    re.IGNORECASE,
)


def parse_web_log(lines):
    """Parses Apache / Nginx combined access log lines."""
    ip_counter = Counter()
    endpoint_counter = Counter()
    status_counter = Counter()
    methods_counter = Counter()
    total_bytes = 0
    parsed_count = 0

    for line in lines:
        match = NGINX_APACHE_REGEX.search(line)
        if match:
            parsed_count += 1
            data = match.groupdict()
            ip_counter[data["ip"]] += 1
            
            if data["endpoint"]:
                endpoint_counter[data["endpoint"]] += 1
            if data["status"]:
                status_counter[data["status"]] += 1
            if data["method"]:
                methods_counter[data["method"]] += 1
            
            if data["bytes"] and data["bytes"] != "-":
                total_bytes += int(data["bytes"])

    return {
        "log_type": "Web Access Log (Apache/Nginx)",
        "total_parsed": parsed_count,
        "total_bandwidth_mb": round(total_bytes / (1024 * 1024), 2),
        "status_codes": dict(status_counter),
        "top_ip_addresses": dict(ip_counter.most_common(10)),
        "top_endpoints": dict(endpoint_counter.most_common(10)),
        "http_methods": dict(methods_counter),
    }


def parse_app_log(lines):
    """Parses generic application/system logs for log levels and error patterns."""
    level_counter = Counter()
    errors = []
    parsed_count = 0

    for line_num, line in enumerate(lines, 1):
        match = GENERIC_LOG_REGEX.search(line)
        if match:
            parsed_count += 1
            level = match.group("level").upper() if match.group("level") else "UNKNOWN"
            level_counter[level] += 1
            
            if level in ("ERROR", "CRITICAL", "FATAL"):
                msg = match.group("message").strip()
                errors.append({"line": line_num, "level": level, "message": msg[:120]})

    return {
        "log_type": "Application / System Log",
        "total_parsed": parsed_count,
        "log_levels": dict(level_counter),
        "error_highlights": errors[:10],  # Top 10 errors
    }


def analyze_log(file_path):
    """Detects format and analyzes log content."""
    path = Path(file_path)
    if not path.exists():
        return {"error": f"File not found: {file_path}"}

    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    except Exception as e:
        return {"error": f"Failed to read file: {str(e)}"}

    if not lines:
        return {"error": "File is empty"}

    # Sample first 20 lines to detect format
    sample = lines[:20]
    web_matches = sum(1 for line in sample if NGINX_APACHE_REGEX.search(line))

    if web_matches > 0:
        return parse_web_log(lines)
    else:
        return parse_app_log(lines)


def print_terminal_report(results):
    """Outputs report formatted for terminal readability."""
    if "error" in results:
        print(f"\n[!] Error: {results['error']}")
        return

    print("\n" + "=" * 55)
    print(f" LOG ANALYSIS REPORT: {results['log_type']}")
    print("=" * 55)
    print(f"Total Entries Analyzed : {results['total_parsed']}")

    if "total_bandwidth_mb" in results:
        print(f"Total Traffic          : {results['total_bandwidth_mb']} MB")

    if "status_codes" in results:
        print("\n--- HTTP Status Codes ---")
        for code, count in sorted(results["status_codes"].items()):
            print(f"  {code} : {count:7d}")

    if "top_ip_addresses" in results:
        print("\n--- Top 10 Requester IPs ---")
        for ip, count in results["top_ip_addresses"].items():
            print(f"  {ip:<20} {count:7d} requests")

    if "top_endpoints" in results:
        print("\n--- Top 10 Requested Endpoints ---")
        for endpoint, count in results["top_endpoints"].items():
            print(f"  {endpoint:<35} {count:7d} hits")

    if "log_levels" in results:
        print("\n--- Log Level Distribution ---")
        for level, count in results["log_levels"].items():
            print(f"  {level:<10} : {count:7d}")

    if "error_highlights" in results and results["error_highlights"]:
        print("\n--- Error Highlights (First 10) ---")
        for err in results["error_highlights"]:
            print(f"  [Line {err['line']}] {err['level']}: {err['message']}")

    print("=" * 55 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Multi-format Log Analysis Utility")
    parser.add_argument("log_file", help="Path to the log file to analyze")
    parser.add_argument(
        "--json", action="store_true", help="Output results in JSON format"
    )
    parser.add_argument(
        "-o", "--output", help="Save report to specified output file path"
    )

    args = parser.parse_args()
    results = analyze_log(args.log_file)

    if args.json:
        output_str = json.dumps(results, indent=2)
        print(output_str)
    else:
        print_terminal_report(results)
        output_str = json.dumps(results, indent=2)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(output_str if args.json or args.output.endswith(".json") else output_str)
        print(f"[+] Saved analysis output to: {args.output}")


if __name__ == "__main__":
    main()