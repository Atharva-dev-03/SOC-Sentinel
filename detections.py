from collections import defaultdict
from datetime import datetime, timedelta
from urllib.parse import unquote

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

def parse_time(value):
    return datetime.strptime(value, TIME_FORMAT)

def alert(rule, severity, source, timestamp, description, evidence):
    return {
        "rule": rule, "severity": severity, "source": source,
        "timestamp": timestamp, "description": description,
        "evidence": evidence,
    }

def detect_brute_force(auth_rows, threshold=5, window_minutes=10):
    groups = defaultdict(list)
    for row in auth_rows:
        if row.get("status", "").lower() == "failed":
            groups[row.get("source_ip", "")].append(row)
    alerts = []
    for ip, rows in groups.items():
        rows = sorted(rows, key=lambda x: parse_time(x["timestamp"]))
        for end in range(len(rows)):
            start_time = parse_time(rows[end]["timestamp"]) - timedelta(minutes=window_minutes)
            window = [r for r in rows[:end + 1] if start_time <= parse_time(r["timestamp"]) <= parse_time(rows[end]["timestamp"])]
            if len(window) >= threshold:
                alerts.append(alert(
                    "Brute Force", "High", ip, rows[end]["timestamp"],
                    f"{len(window)} failed logins from {ip} within {window_minutes} minutes.",
                    [f'{r["username"]}: {r["timestamp"]}' for r in window]
                ))
                break
    return alerts

def detect_success_after_failures(auth_rows, threshold=5, window_minutes=10):
    grouped = defaultdict(list)
    for row in auth_rows:
        grouped[(row.get("source_ip", ""), row.get("username", ""))].append(row)
    alerts = []
    for (ip, username), rows in grouped.items():
        rows = sorted(rows, key=lambda x: parse_time(x["timestamp"]))
        for i, row in enumerate(rows):
            if row.get("status", "").lower() != "success":
                continue
            start = parse_time(row["timestamp"]) - timedelta(minutes=window_minutes)
            failures = [r for r in rows[:i] if r.get("status", "").lower() == "failed"
                        and start <= parse_time(r["timestamp"]) < parse_time(row["timestamp"])]
            if len(failures) >= threshold:
                alerts.append(alert(
                    "Successful Login After Repeated Failures", "Critical", ip, row["timestamp"],
                    f"Account {username} logged in successfully after {len(failures)} failures from the same IP.",
                    [f'Failed: {r["timestamp"]}' for r in failures] + [f'Success: {row["timestamp"]}']
                ))
                break
    return alerts

def detect_web_attacks(web_rows):
    alerts = []
    sql_markers = ("union select", " or 1=1", "' or ", "drop table", "information_schema")
    for row in web_rows:
        request = unquote(row.get("request", "")).lower()
        ip, ts = row.get("source_ip", "unknown"), row.get("timestamp", "")
        if any(marker in request for marker in sql_markers):
            alerts.append(alert("Possible SQL Injection", "High", ip, ts,
                                "Web request contains a suspicious SQL pattern.", [row.get("request", "")]))
        if "../" in request or "..%2f" in request or "%2e%2e" in request:
            alerts.append(alert("Possible Directory Traversal", "High", ip, ts,
                                "Web request contains a path traversal pattern.", [row.get("request", "")]))
    return alerts

def detect_port_scan(network_rows, threshold=10, window_seconds=60):
    grouped = defaultdict(list)
    for row in network_rows:
        grouped[row.get("source_ip", "")].append(row)
    alerts = []
    for ip, rows in grouped.items():
        rows = sorted(rows, key=lambda x: parse_time(x["timestamp"]))
        for i, row in enumerate(rows):
            end_time = parse_time(row["timestamp"])
            start_time = end_time - timedelta(seconds=window_seconds)
            window = [r for r in rows[:i + 1] if start_time <= parse_time(r["timestamp"]) <= end_time]
            ports = sorted({r.get("destination_port", "") for r in window})
            if len(ports) >= threshold:
                alerts.append(alert("Possible Port Scan", "Medium", ip, row["timestamp"],
                                    f"{len(ports)} distinct destination ports contacted within {window_seconds} seconds.",
                                    [f'Port {p}' for p in ports]))
                break
    return alerts

def detect_suspicious_powershell(web_rows):
    # The sample schema uses an "event_type" and "command" field for endpoint-like events.
    markers = ("-enc", "encodedcommand", "downloadstring", "invoke-webrequest", " iwr ")
    alerts = []
    for row in web_rows:
        command = row.get("command", "").lower()
        if command and any(marker in command for marker in markers):
            alerts.append(alert("Suspicious PowerShell Pattern", "High",
                                row.get("source_ip", "unknown"), row.get("timestamp", ""),
                                "Command contains a suspicious PowerShell execution/download pattern.",
                                [row.get("command", "")]))
    return alerts

def run_detections(logs):
    results = []
    results += detect_brute_force(logs["auth"])
    results += detect_success_after_failures(logs["auth"])
    results += detect_web_attacks(logs["web"])
    results += detect_port_scan(logs["network"])
    results += detect_suspicious_powershell(logs["web"])
    # Deduplicate identical rule/source/timestamp combinations.
    seen, unique = set(), []
    for item in results:
        key = (item["rule"], item["source"], item["timestamp"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    return sorted(unique, key=lambda x: (order.get(x["severity"], 9), x["timestamp"]))
