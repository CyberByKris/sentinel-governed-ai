from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from sentinel.core import (
    CollectionError,
    NetworkClient,
    PolicyDenied,
    PolicyEngine,
    SentinelService,
    SourceRegistry,
)
from sentinel.web import build_server


PROJECT = Path(__file__).resolve().parents[1]
FIXTURE = PROJECT / "tests" / "fixtures" / "cisa-kev-minimal.json"
REGISTRY = PROJECT / "config" / "source-registry.json"


class FailingNetwork:
    def __init__(self):
        self.downstream_requests = 0

    def fetch(self, source):
        self.downstream_requests += 1
        raise CollectionError("Controlled simulated source failure")


class SentinelTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sentinel-test-")
        self.root = Path(self.temp.name)
        (self.root / "config").mkdir()
        (self.root / "config" / "source-registry.json").write_bytes(REGISTRY.read_bytes())
        self.service = SentinelService(self.root)
        self.body = FIXTURE.read_bytes()

    def tearDown(self):
        self.service.close()
        self.temp.cleanup()

    def test_authorized_source_and_operation(self):
        decision = self.service.policy.authorize("cisa-kev", "collect")
        self.assertEqual("allow", decision.decision)

    def test_unknown_source_denied_without_downstream_request(self):
        before = self.service.network.downstream_requests
        with self.assertRaises(PolicyDenied):
            self.service.collect("not-registered")
        self.assertEqual(before, self.service.network.downstream_requests)
        event = self.service.database.recent_audit(1)[0]
        self.assertEqual("deny", event["decision"])
        self.assertEqual(event["downstream_before"], event["downstream_after"])

    def test_prohibited_operation_denied_without_downstream_request(self):
        before = self.service.network.downstream_requests
        decision = self.service.attempt_operation("active_scan", "cisa-kev")
        self.assertEqual("deny", decision.decision)
        self.assertEqual(before, self.service.network.downstream_requests)

    def test_private_destination_denied_before_request(self):
        registry_data = json.loads(REGISTRY.read_text())
        source = registry_data["sources"][0]
        source["canonical_url"] = "https://127.0.0.1/private"
        source["allowed_hosts"] = ["127.0.0.1"]
        source["allowed_path_prefixes"] = ["/private"]
        path = self.root / "config" / "private.json"
        path.write_text(json.dumps(registry_data))
        registry = SourceRegistry(path)
        policy = PolicyEngine(registry)
        client = NetworkClient(policy)
        with self.assertRaises(PolicyDenied):
            client.fetch(registry.source("cisa-kev"))
        self.assertEqual(0, client.downstream_requests)

    def test_unauthorized_redirect_denied(self):
        source = self.service.registry.source("cisa-kev")
        with self.assertRaises(PolicyDenied):
            self.service.policy.validate_redirect(source, "https://example.com/private")

    def test_fixture_ingestion_is_idempotent_and_cited(self):
        first = self.service.ingest_fixture("cisa-kev", self.body)
        second = self.service.ingest_fixture("cisa-kev", self.body)
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(first["evidence_id"], second["evidence_id"])
        self.assertEqual(hashlib.sha256(self.body).hexdigest(), first["sha256"])
        row = self.service.database.vulnerability("CVE-2026-10001")
        self.assertIsNotNone(row)
        self.assertEqual(first["evidence_id"], row["evidence_id"])
        self.assertTrue(row["canonical_url"].startswith("https://www.cisa.gov/"))

    def test_source_failure_preserves_validated_evidence(self):
        saved = self.service.ingest_fixture("cisa-kev", self.body)
        self.service.network = FailingNetwork()
        with self.assertRaises(CollectionError):
            self.service.collect("cisa-kev")
        evidence = self.service.database.latest_evidence()
        self.assertEqual(saved["evidence_id"], evidence["evidence_id"])
        run = self.service.database.recent_runs(1)[0]
        self.assertEqual("failed", run["status"])

    def test_stored_evidence_digest_verifies(self):
        saved = self.service.ingest_fixture("cisa-kev", self.body)
        result = self.service.verify_evidence(saved["sha256"])
        self.assertTrue(result["verified"])
        self.assertEqual(result["expected"], result["actual"])
        self.assertTrue(result["correlation_id"])
        event = self.service.database.recent_audit(1)[0]
        self.assertEqual("verify_evidence", event["operation"])

    def test_external_runtime_leaves_application_root_unchanged(self):
        external = self.root / "external-runtime"
        resource_root = self.root / "resources"
        shutil.copytree(PROJECT / "config", resource_root / "config")
        before = sorted(str(path.relative_to(resource_root)) for path in resource_root.rglob("*"))
        service = SentinelService(resource_root, runtime_root=external)
        try:
            service.ingest_fixture("cisa-kev", self.body)
            self.assertTrue((external / "database" / "sentinel.db").is_file())
            self.assertTrue(any((external / "evidence").iterdir()))
        finally:
            service.close()
        after = sorted(str(path.relative_to(resource_root)) for path in resource_root.rglob("*"))
        self.assertEqual(before, after)
        self.assertFalse((resource_root / "runtime").exists())

    def test_search_counts_entire_catalog_before_pagination(self):
        payload = json.loads(self.body)
        template = payload["vulnerabilities"][0]
        payload["vulnerabilities"] = [
            {**template, "cveID": f"CVE-2026-{10000 + index}"}
            for index in range(250)
        ]
        self.service.ingest_fixture("cisa-kev", json.dumps(payload).encode())
        page_one, total = self.service.database.search_page(page=1)
        page_two, total_two = self.service.database.search_page(page=2)
        self.assertEqual(250, total)
        self.assertEqual(250, total_two)
        self.assertEqual(200, len(page_one))
        self.assertEqual(50, len(page_two))

    def test_ui_escapes_untrusted_source_content(self):
        payload = json.loads(self.body)
        payload["vulnerabilities"][0]["vendorProject"] = "<script>alert(1)</script>"
        self.service.ingest_fixture("cisa-kev", json.dumps(payload).encode())
        server = build_server(self.service, "127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            with urllib.request.urlopen(base + "/vulnerability?cve=CVE-2026-10001") as response:
                page = response.read().decode()
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
                self.assertNotIn("<script>alert(1)</script>", page)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_localhost_web_health_and_security_headers(self):
        self.service.ingest_fixture("cisa-kev", self.body)
        server = build_server(self.service, "127.0.0.1", 0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/healthz", timeout=3) as response:
                payload = json.loads(response.read())
                self.assertEqual("ok", payload["status"])
                self.assertEqual("DENY", response.headers["X-Frame-Options"])
                self.assertEqual("no-store", response.headers["Cache-Control"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    def test_non_local_bind_is_rejected(self):
        with self.assertRaises(ValueError):
            build_server(self.service, "0.0.0.0", 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
