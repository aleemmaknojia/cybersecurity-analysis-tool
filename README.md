# Log Analysis Utility

A lightweight, zero-dependency Python tool for parsing, analyzing, and summarizing web access logs (Nginx, Apache) and application event/system logs.

## Features

- **Auto-Format Detection**: Distinguishes automatically between web access logs and generic application error logs.
- **Traffic Analysis**: Summarizes request volumes, top IP addresses, popular endpoints, and total bandwidth consumed.
- **HTTP Status Tracking**: Breaks down response codes (200 OK, 404 Not Found, 500 Server Errors, etc.).
- **Security & Error Highlights**: Extracts log error levels (`ERROR`, `CRITICAL`, `FATAL`) and extracts line-by-line error previews.
- **Flexible Output**: Supports clean human-readable terminal summaries as well as JSON output for downstream processing.

---

## Requirements

- **Python**: 3.6+
- No external library dependencies required (built using standard library modules).

---

## Usage

### Basic Analysis (Terminal Summary)

```bash
python log_analyzer.py /path/to/access.log