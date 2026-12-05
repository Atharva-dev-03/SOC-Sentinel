import csv
from pathlib import Path

def read_csv(path):
    """Read a CSV file and return rows as dictionaries."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    with path.open("r", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))

def load_all(data_dir="data"):
    root = Path(data_dir)
    return {
        "auth": read_csv(root / "auth_logs.csv"),
        "web": read_csv(root / "web_logs.csv"),
        "network": read_csv(root / "network_logs.csv"),
    }
