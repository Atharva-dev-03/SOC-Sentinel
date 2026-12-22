"""Secure, incremental ingestion of Samruddhi Dairy ERP security events."""

import argparse
import fcntl
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx


ROOT = Path(__file__).resolve().parent
ENV_FILE = ROOT / ".env"
STATE_FILE = ROOT / "data" / "erp_security_events.json"
LOCK_FILE = ROOT / "data" / ".erp_connector.lock"

ENDPOINT = "/api/integrations/soc/security-events"
PAGE_SIZE = 100
TIMEOUT = httpx.Timeout(15.0, connect=5.0)


class ConnectorError(Exception):
    """Safe, user-facing connector error."""


def load_local_env():
    """Load simple KEY=VALUE entries without overriding process environment."""
    if not ENV_FILE.exists():
        return

    for raw_line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue

        name, value = line.split("=", 1)
        name = name.strip()
        value = value.strip()

        if value and value[0:1] in ("'", '"') and value[-1:] == value[0:1]:
            value = value[1:-1]

        if name and name not in os.environ:
            os.environ[name] = value


def validate_base_url(value):
    """Allow HTTPS remotely; allow HTTP only for loopback development."""
    if not value:
        raise ConnectorError("ERP_API_BASE_URL is not configured.")

    parsed = urlsplit(value)

    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise ConnectorError("ERP_API_BASE_URL must be a valid HTTP(S) URL.")

    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConnectorError("ERP_API_BASE_URL contains unsupported URL components.")

    if parsed.scheme == "http":
        import ipaddress

        try:
            is_loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            is_loopback = parsed.hostname.lower() == "localhost"

        if not is_loopback:
            raise ConnectorError("Non-local ERP connections must use HTTPS.")

    return value.rstrip("/")


def read_state():
    """Load the durable event store and its committed cursor."""
    if not STATE_FILE.exists():
        return {"version": 1, "last_id": 0, "events": []}

    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise ConnectorError("ERP event state is unreadable; refusing to continue.")

    if (
        not isinstance(state, dict)
        or state.get("version") != 1
        or not isinstance(state.get("last_id"), int)
        or state["last_id"] < 0
        or not isinstance(state.get("events"), list)
    ):
        raise ConnectorError("ERP event state has an invalid structure.")

    ids = []
    for event in state["events"]:
        if not isinstance(event, dict) or not isinstance(event.get("id"), int):
            raise ConnectorError("ERP event state contains an invalid event.")
        ids.append(event["id"])

    if ids and max(ids) > state["last_id"]:
        raise ConnectorError("ERP event state cursor is behind stored events.")

    return state


def atomic_save_state(state):
    """Commit events and cursor together using an atomic file replacement."""
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_path = tempfile.mkstemp(
        prefix=".erp_security_events.",
        suffix=".tmp",
        dir=STATE_FILE.parent,
    )

    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, STATE_FILE)
        os.chmod(STATE_FILE, 0o600)

        directory_fd = os.open(STATE_FILE.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise


def validate_page(payload, after_id):
    """Validate the API response before accepting any event."""
    if not isinstance(payload, dict):
        raise ConnectorError("ERP returned an invalid page.")

    items = payload.get("items")
    has_more = payload.get("hasMore")
    next_cursor = payload.get("nextAfterId")

    if not isinstance(items, list) or not isinstance(has_more, bool):
        raise ConnectorError("ERP response is missing valid pagination fields.")

    if not isinstance(next_cursor, int) or isinstance(next_cursor, bool):
        raise ConnectorError("ERP response contains an invalid pagination cursor.")

    event_ids = []
    for event in items:
        if not isinstance(event, dict):
            raise ConnectorError("ERP response contains an invalid event.")

        event_id = event.get("id")
        if not isinstance(event_id, int) or isinstance(event_id, bool):
            raise ConnectorError("ERP response contains an invalid event ID.")

        if event_id <= after_id:
            raise ConnectorError("ERP returned an event outside the requested cursor.")

        event_ids.append(event_id)

    if event_ids != sorted(set(event_ids)):
        raise ConnectorError("ERP event IDs are not strictly increasing.")

    if items and next_cursor != event_ids[-1]:
        raise ConnectorError("ERP pagination cursor does not match the last event.")

    if not items and has_more:
        raise ConnectorError("ERP reported more events without returning any.")

    if next_cursor < after_id:
        raise ConnectorError("ERP pagination cursor moved backwards.")

    return items, has_more, next_cursor


def fetch_and_store():
    load_local_env()

    base_url = validate_base_url(os.environ.get("ERP_API_BASE_URL", "").strip())
    integration_key = os.environ.get("ERP_SOC_INTEGRATION_KEY", "").strip()

    if not integration_key:
        raise ConnectorError("ERP_SOC_INTEGRATION_KEY is not configured.")

    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)

    lock_fd = os.open(LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)

    try:
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        state = read_state()
        known_ids = {event["id"] for event in state["events"]}
        total_received = 0
        total_added = 0

        headers = {"X-SOC-Integration-Key": integration_key}

        # Never follow redirects with an integration credential.
        with httpx.Client(
            base_url=base_url,
            headers=headers,
            timeout=TIMEOUT,
            verify=True,
            follow_redirects=False,
            trust_env=False,
        ) as client:
            while True:
                cursor = state["last_id"]

                try:
                    response = client.get(
                        ENDPOINT,
                        params={"afterId": cursor, "limit": PAGE_SIZE},
                    )
                except httpx.RequestError:
                    raise ConnectorError(
                        "Could not connect to the ERP. Check connectivity and URL."
                    )

                if response.status_code != 200:
                    if response.status_code in (301, 302, 303, 307, 308):
                        raise ConnectorError("ERP returned a redirect; refusing it.")
                    if response.status_code in (401, 403):
                        raise ConnectorError(
                            "ERP rejected the integration credentials."
                        )
                    raise ConnectorError(
                        f"ERP request failed with HTTP {response.status_code}."
                    )

                try:
                    payload = response.json()
                except ValueError:
                    raise ConnectorError("ERP returned invalid JSON.")

                items, has_more, next_cursor = validate_page(payload, cursor)

                if not items:
                    break

                total_received += len(items)

                for event in items:
                    if event["id"] not in known_ids:
                        state["events"].append(event)
                        known_ids.add(event["id"])
                        total_added += 1

                # Commit the page and cursor together before requesting another.
                state["last_id"] = next_cursor
                atomic_save_state(state)

                if not has_more:
                    break

        if not STATE_FILE.exists():
            atomic_save_state(state)

        return total_received, total_added, state["last_id"], len(state["events"])

    finally:
        os.close(lock_fd)



def normalize_auth_events(events):
    """Map supported ERP login events into SOC Sentinel auth rows."""
    rows = []

    for event in events:
        event_type = event.get("eventType")

        if event_type not in ("LOGIN_SUCCESS", "LOGIN_FAILURE"):
            continue

        timestamp_value = event.get("eventTimestamp")
        actor = event.get("actorEmail")
        source_ip = event.get("sourceIp")

        if not all(isinstance(value, str) and value.strip()
                   for value in (timestamp_value, actor, source_ip)):
            continue

        try:
            parsed = datetime.fromisoformat(timestamp_value)
        except ValueError:
            continue

        # Convert explicitly timezone-aware timestamps to UTC.
        # Preserve naive timestamps as supplied by the ERP.
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)

        rows.append({
            "timestamp": parsed.strftime("%Y-%m-%d %H:%M:%S"),
            "source_ip": source_ip.strip(),
            "username": actor.strip(),
            "status": "success" if event_type == "LOGIN_SUCCESS" else "failed",
        })

    return rows


def write_erp_alerts(events):
    """Run existing authentication detections and save a separate report."""
    from detections import run_detections

    auth_rows = normalize_auth_events(events)
    alerts = run_detections({
        "auth": auth_rows,
        "web": [],
        "network": [],
    })

    report_path = ROOT / "reports" / "erp_alerts.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_path = tempfile.mkstemp(
        prefix=".erp_alerts.",
        suffix=".tmp",
        dir=report_path.parent,
    )

    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(alerts, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(temporary_path, report_path)
        os.chmod(report_path, 0o600)
    except Exception:
        try:
            os.unlink(temporary_path)
        except FileNotFoundError:
            pass
        raise

    return len(auth_rows), len(alerts)

def main():
    parser = argparse.ArgumentParser(
        description="Incrementally ingest Samruddhi Dairy ERP security events."
    )
    parser.parse_args()

    try:
        received, added, cursor, stored = fetch_and_store()
    except ConnectorError as error:
        print(f"[ERROR] {error}")
        raise SystemExit(1)
    except OSError:
        print("[ERROR] Local storage operation failed; cursor was not intentionally advanced.")
        raise SystemExit(1)

    print("[OK] ERP ingestion completed.")
    print(f"Events received this run: {received}")
    print(f"New events stored: {added}")
    print(f"Last committed ERP event ID: {cursor}")
    state = read_state()
    auth_count, alert_count = write_erp_alerts(state["events"])

    print(f"Total stored ERP events: {stored}")
    print(f"Supported authentication events: {auth_count}")
    print(f"ERP authentication alerts: {alert_count}")
    print(f"Event store: {STATE_FILE.relative_to(ROOT)}")
    print("ERP alert report: reports/erp_alerts.json")


if __name__ == "__main__":
    main()
