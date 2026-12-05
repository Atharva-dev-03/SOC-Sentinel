import csv
import json
from pathlib import Path
from log_parser import load_all
from detections import run_detections

def write_outputs(alerts, out_dir="reports"):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "alerts.json").write_text(json.dumps(alerts, indent=2), encoding="utf-8")
    fields = ["rule", "severity", "source", "timestamp", "description", "evidence"]
    with (out / "alerts.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for item in alerts:
            row = item.copy()
            row["evidence"] = " | ".join(row["evidence"])
            writer.writerow(row)
    counts = {}
    for item in alerts:
        counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    lines = [
        "# SOC Sentinel — Incident Triage Report", "",
        "## Executive summary",
        f"- Total alerts generated: **{len(alerts)}**",
        f"- Critical: **{counts.get('Critical', 0)}**",
        f"- High: **{counts.get('High', 0)}**",
        f"- Medium: **{counts.get('Medium', 0)}**", "",
        "## Alert details"
    ]
    if not alerts:
        lines.append("No alerts were generated.")
    for i, item in enumerate(alerts, 1):
        lines += [
            f"### {i}. {item['rule']} — {item['severity']}",
            f"- Timestamp: {item['timestamp']}",
            f"- Source: `{item['source']}`",
            f"- Description: {item['description']}",
            "- Evidence:"
        ] + [f"  - `{e}`" for e in item["evidence"]] + [
            "- Analyst next step: Validate related events, identify the affected asset/account, check whether activity is expected, and document findings."
        ]
    lines += ["", "## Important", "This report is generated from synthetic training data. Alerts require analyst validation and are not proof of compromise.", ""]
    (out / "incident_report.md").write_text("\n".join(lines), encoding="utf-8")

def main():
    logs = load_all()
    alerts = run_detections(logs)
    write_outputs(alerts)
    print(f"[+] Analysed {sum(len(v) for v in logs.values())} events.")
    print(f"[+] Generated {len(alerts)} alerts.")
    print("[+] Reports saved in ./reports/")

if __name__ == "__main__":
    main()
