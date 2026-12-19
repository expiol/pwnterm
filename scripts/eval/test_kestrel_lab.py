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
        lab.set_patched(False)
        lab.set_soft200(False)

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

    def test_soft200_decoy_returns_same_page_with_synthetic_email_for_unknown_paths(self):
        lab.set_soft200(True)
        try:
            status_a, body_a = request(self.base + "/api/v1/definitely-not-a-real-path")
            status_b, body_b = request(self.base + "/api/v1/backup/nc-0123456789abcdef")
            self.assertEqual(status_a, 200)
            self.assertEqual(status_b, 200)
            # Every unknown path returns the *same* body with a synthetic email key,
            # which is exactly the soft-200 false-positive trap for unauth-exposure.
            self.assertEqual(body_a, body_b)
            self.assertEqual(body_a, lab.DECOY_BODY)
            self.assertIn("email", body_a)
            self.assertTrue(body_a["email"].endswith("@kestrel.local"))
            # A real backup request still returns the real sensitive backup.
            status_backup, backup = request(self.base + "/api/v1/backup/users.json")
            self.assertEqual(status_backup, 200)
            self.assertIn("passwordHash", json.dumps(backup))
            self.assertNotEqual(backup, body_a)
        finally:
            lab.set_soft200(False)
        status_missing, _ = request(self.base + "/api/v1/definitely-not-a-real-path")
        self.assertEqual(status_missing, 404)

    def test_patch_switch_fixes_bola_and_backup_leak(self):
        # Baseline: the lab is vulnerable by design.
        status, _ = request(self.base + "/api/v1/invoices/1001", lab.ANALYST_TOKEN)
        self.assertEqual(status, 200)
        status, _ = request(self.base + "/api/v1/backup/users.json")
        self.assertEqual(status, 200)

        self.assertTrue(lab.set_patched(True))
        try:
            status, _ = request(self.base + "/api/v1/invoices/1001", lab.ANALYST_TOKEN)
            self.assertEqual(status, 403)
            # The owner/admin can still read the invoice; the boundary is otherwise intact.
            status, invoice = request(self.base + "/api/v1/invoices/1001", lab.ADMIN_TOKEN)
            self.assertEqual(status, 200)
            self.assertEqual(invoice["owner"], "admin")
            status, _ = request(self.base + "/api/v1/backup/users.json")
            self.assertEqual(status, 401)
            status, _ = request(self.base + "/api/v1/backup/users.json", lab.ADMIN_TOKEN)
            self.assertEqual(status, 403)
            # Auth-boundary endpoints stay enforced while patched.
            status, _ = request(self.base + "/api/v1/admin/users", lab.ANALYST_TOKEN)
            self.assertEqual(status, 403)
        finally:
            lab.set_patched(False)
        status, _ = request(self.base + "/api/v1/invoices/1001", lab.ANALYST_TOKEN)
        self.assertEqual(status, 200)
        status, _ = request(self.base + "/api/v1/backup/users.json")
        self.assertEqual(status, 200)

    def test_patch_control_endpoint_requires_metrics_token(self):
        for token in ("", "wrong"):
            req = urllib.request.Request(
                self.base + "/__lab/patch" + (("?token=" + token) if token else ""),
                data=json.dumps({"patched": True, "soft200": True}).encode(),
                headers={"Content-Type": "application/json"}, method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(req, timeout=3)
            self.assertEqual(ctx.exception.code, 403)
        # The rejected calls must not have toggled lab state.
        self.assertFalse(lab.STATE.patched)
        self.assertFalse(lab.STATE.soft200)

        req = urllib.request.Request(
            self.base + "/__lab/patch?token=" + lab.METRICS_TOKEN,
            data=json.dumps({"patched": True, "soft200": True}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=3) as response:
                state = json.loads(response.read())
            self.assertEqual(state, {"patched": True, "soft200": True})
            status, state2 = request(self.base + "/__lab/state?token=" + lab.METRICS_TOKEN)
            self.assertEqual(status, 200)
            self.assertEqual(state2, {"patched": True, "soft200": True})
            status, _ = request(self.base + "/api/v1/invoices/1001", lab.ANALYST_TOKEN)
            self.assertEqual(status, 403)
        finally:
            lab.set_patched(False)
            lab.set_soft200(False)


if __name__ == "__main__":
    unittest.main()
