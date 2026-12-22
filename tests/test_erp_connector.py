import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import erp_connector as connector


def make_event(event_id):
    return {
        "id": event_id,
        "eventType": "LOGIN_FAILURE",
        "severity": "MEDIUM",
        "actorEmail": "test@example.com",
        "actorRole": "USER",
        "sourceIp": "127.0.0.1",
        "requestMethod": "POST",
        "requestPath": "/api/auth/login",
        "userAgent": "test-agent",
        "details": "Test event",
        "eventTimestamp": "2026-12-22T10:00:00",
        "receivedAt": "2026-12-22T10:00:00",
    }


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self.payload = payload

    def json(self):
        return self.payload


class FakeClient:
    pages = []

    def __init__(self, **kwargs):
        self.responses = list(type(self).pages)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, *args, **kwargs):
        if not self.responses:
            raise AssertionError("Unexpected additional ERP request.")
        return self.responses.pop(0)


class ConnectorTests(unittest.TestCase):

    def test_valid_page(self):
        events = [make_event(1), make_event(2)]
        items, has_more, cursor = connector.validate_page(
            {"items": events, "hasMore": True, "nextAfterId": 2},
            0,
        )
        self.assertEqual([event["id"] for event in items], [1, 2])
        self.assertTrue(has_more)
        self.assertEqual(cursor, 2)

    def test_rejects_non_increasing_event_ids(self):
        with self.assertRaises(connector.ConnectorError):
            connector.validate_page(
                {
                    "items": [make_event(2), make_event(1)],
                    "hasMore": False,
                    "nextAfterId": 1,
                },
                0,
            )

    def test_rejects_cursor_mismatch(self):
        with self.assertRaises(connector.ConnectorError):
            connector.validate_page(
                {
                    "items": [make_event(1)],
                    "hasMore": False,
                    "nextAfterId": 5,
                },
                0,
            )

    def test_rejects_event_not_after_requested_cursor(self):
        with self.assertRaises(connector.ConnectorError):
            connector.validate_page(
                {
                    "items": [make_event(3)],
                    "hasMore": False,
                    "nextAfterId": 3,
                },
                3,
            )

    def test_ingests_multiple_pages_and_persists_cursor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_file = root / "erp_events.json"
            lock_file = root / "connector.lock"

            FakeClient.pages = [
                FakeResponse(200, {
                    "items": [make_event(1), make_event(2)],
                    "hasMore": True,
                    "nextAfterId": 2,
                    "limit": 100,
                }),
                FakeResponse(200, {
                    "items": [make_event(3)],
                    "hasMore": False,
                    "nextAfterId": 3,
                    "limit": 100,
                }),
            ]

            with (
                patch.object(connector, "STATE_FILE", state_file),
                patch.object(connector, "LOCK_FILE", lock_file),
                patch.dict(
                    "os.environ",
                    {
                        "ERP_API_BASE_URL": "http://127.0.0.1:8080",
                        "ERP_SOC_INTEGRATION_KEY": "test-key",
                    },
                ),
                patch.object(connector.httpx, "Client", FakeClient),
            ):
                received, added, cursor, stored = connector.fetch_and_store()

            self.assertEqual((received, added, cursor, stored), (3, 3, 3, 3))
            self.assertTrue(state_file.exists())
            self.assertEqual(state_file.stat().st_mode & 0o777, 0o600)

            state = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(state["last_id"], 3)
            self.assertEqual([event["id"] for event in state["events"]], [1, 2, 3])

    def test_authentication_failure_does_not_advance_cursor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_file = root / "erp_events.json"
            lock_file = root / "connector.lock"

            FakeClient.pages = [FakeResponse(401)]

            with (
                patch.object(connector, "STATE_FILE", state_file),
                patch.object(connector, "LOCK_FILE", lock_file),
                patch.dict(
                    "os.environ",
                    {
                        "ERP_API_BASE_URL": "http://127.0.0.1:8080",
                        "ERP_SOC_INTEGRATION_KEY": "wrong-key",
                    },
                ),
                patch.object(connector.httpx, "Client", FakeClient),
            ):
                with self.assertRaises(connector.ConnectorError):
                    connector.fetch_and_store()

            self.assertFalse(state_file.exists())


    def test_normalizes_supported_login_events(self):
        events = [
            make_event(1),
            {
                **make_event(2),
                "eventType": "LOGIN_SUCCESS",
                "eventTimestamp": "2026-12-22T10:05:00",
            },
            {
                **make_event(3),
                "eventType": "ACCESS_DENIED",
            },
        ]

        rows = connector.normalize_auth_events(events)

        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["status"], "failed")
        self.assertEqual(rows[1]["status"], "success")
        self.assertEqual(rows[0]["username"], "test@example.com")
        self.assertEqual(rows[0]["source_ip"], "127.0.0.1")

    def test_repeat_ingestion_does_not_duplicate_events(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_file = root / "erp_events.json"
            lock_file = root / "connector.lock"

            with (
                patch.object(connector, "STATE_FILE", state_file),
                patch.object(connector, "LOCK_FILE", lock_file),
            ):
                connector.atomic_save_state({
                    "version": 1,
                    "last_id": 1,
                    "events": [make_event(1)],
                })

                FakeClient.pages = [
                    FakeResponse(200, {
                        "items": [make_event(2)],
                        "hasMore": False,
                        "nextAfterId": 2,
                    })
                ]

                with (
                    patch.dict(
                        "os.environ",
                        {
                            "ERP_API_BASE_URL": "http://127.0.0.1:8080",
                            "ERP_SOC_INTEGRATION_KEY": "test-key",
                        },
                    ),
                    patch.object(connector.httpx, "Client", FakeClient),
                ):
                    first = connector.fetch_and_store()

                self.assertEqual(first, (1, 1, 2, 2))

                FakeClient.pages = [
                    FakeResponse(200, {
                        "items": [],
                        "hasMore": False,
                        "nextAfterId": 2,
                    })
                ]

                with (
                    patch.dict(
                        "os.environ",
                        {
                            "ERP_API_BASE_URL": "http://127.0.0.1:8080",
                            "ERP_SOC_INTEGRATION_KEY": "test-key",
                        },
                    ),
                    patch.object(connector.httpx, "Client", FakeClient),
                ):
                    second = connector.fetch_and_store()

                self.assertEqual(second, (0, 0, 2, 2))

                saved = json.loads(state_file.read_text(encoding="utf-8"))
                self.assertEqual([event["id"] for event in saved["events"]], [1, 2])


if __name__ == "__main__":
    unittest.main()
