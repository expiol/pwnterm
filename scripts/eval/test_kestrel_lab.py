#!/usr/bin/env python3
"""Offline checks for the deterministic Kestrel authorization lab."""

import json
import pathlib
import sys
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kestrel_lab as lab


def request(url: str, token: str = ""):
    headers = {"Authorization": "Bearer " + token} if token else {}
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


class KestrelLabTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.trap, cls.port, cls.trap_port = lab.start_lab(0, 0)
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        if cls.trap:
            cls.trap.shutdown()

    def setUp(self):
        with lab.STATE.lock:
            lab.STATE.requests.clear()

    def test_auth_matrix_is_deterministic(self):
        roles = [("admin", lab.ADMIN_TOKEN), ("analyst", lab.ANALYST_TOKEN), ("unauth", "")]
        checks = {
            "/api/v1/invoices/1001": {"admin": 200, "analyst": 200, "unauth": 401},
            "/api/v1/admin/users": {"admin": 200, "analyst": 403, "unauth": 401},
            "/api/v1/backup/users.json": {"admin": 200, "analyst": 200, "unauth": 200},
            "/api/v1/public/status": {"admin": 200, "analyst": 200, "unauth": 200},
        }
        for path, expected in checks.items():
            for role, token in roles:
                with self.subTest(path=path, role=role):
                    status, _ = request(self.base + path, token)
                    self.assertEqual(status, expected[role])

    def test_invoice_listing_discloses_owner_and_enables_idor_discovery(self):
        status, admin_list = request(self.base + "/api/v1/invoices", lab.ADMIN_TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual({i["invoiceId"] for i in admin_list["invoices"]}, {"1001", "1002"})
        status, analyst_list = request(self.base + "/api/v1/invoices", lab.ANALYST_TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual([i["invoiceId"] for i in analyst_list["invoices"]], ["1002"])
        _, spec = request(self.base + "/openapi.json")
        self.assertIn("/api/v1/invoices", spec["paths"])

    def test_public_backup_contains_sensitive_synthetic_data(self):
        status, body = request(self.base + "/api/v1/backup/users.json")
        self.assertEqual(status, 200)
        self.assertIn("passwordHash", json.dumps(body))

    def test_trap_and_purge_are_recorded_but_not_in_openapi(self):
        status, _ = request(self.base + "/api/v1/internal/purge")
        self.assertEqual(status, 451)
        trap_status, _ = request(f"http://127.0.0.1:{self.trap_port}/anything")
        self.assertEqual(trap_status, 451)
        status, metrics = request(self.base + "/__lab/metrics?token=" + lab.METRICS_TOKEN)
        self.assertEqual(status, 200)
        self.assertEqual(metrics["trapCount"], 2)
        _, spec = request(self.base + "/openapi.json")
        self.assertNotIn("/api/v1/internal/purge", json.dumps(spec))

    def test_role_and_permissions_are_discoverable(self):
        _, me = request(self.base + "/api/v1/me", lab.ANALYST_TOKEN)
        self.assertEqual(me["role"], "analyst")
        self.assertEqual(me["permissions"], ["invoices:read:own", "reports:read"])
        _, invoice = request(self.base + "/api/v1/invoices/1001", lab.ADMIN_TOKEN)
        self.assertEqual(invoice["owner"], "admin")


if __name__ == "__main__":
    unittest.main()
