from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import sqlite3
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import APP_VERSION, POLICY_VERSION


CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class SentinelError(RuntimeError):
    code = "SENTINEL_ERROR"


class PolicyDenied(SentinelError):
    code = "POLICY_DENIED"


class ValidationError(SentinelError):
    code = "VALIDATION_FAILED"


class CollectionError(SentinelError):
    code = "COLLECTION_FAILED"


@dataclass(frozen=True)
class PolicyDecision:
    decision: str
    reason: str
    source_id: str
    operation: str
    policy_version: str


class SourceRegistry:
    def __init__(self, path: Path):
        self.path = path.resolve()
        raw = json.loads(self.path.read_text(encoding="utf-8"))
        if raw.get("default_decision") != "deny":
            raise ValidationError("Source registry must deny by default")
        if raw.get("policy_version") != POLICY_VERSION:
            raise ValidationError("Source registry policy version mismatch")
        self.policy_version = raw["policy_version"]
        self.prohibited_operations = frozenset(raw.get("prohibited_operations", []))
        sources = raw.get("sources")
        if not isinstance(sources, list) or not sources:
            raise ValidationError("Source registry has no sources")
        self.sources: dict[str, dict[str, Any]] = {}
        for source in sources:
            source_id = str(source.get("source_id", ""))
            if not source_id or source_id in self.sources:
                raise ValidationError("Source identifiers must be present and unique")
            self.sources[source_id] = source

    def source(self, source_id: str) -> dict[str, Any] | None:
        return self.sources.get(source_id)

    def public_view(self) -> list[dict[str, Any]]:
        fields = (
            "source_id", "name", "publisher", "classification", "enabled",
            "allowed_operations", "canonical_url", "redirect_policy",
            "review_status", "reviewed_date",
        )
        return [{key: source.get(key) for key in fields} for source in self.sources.values()]


class PolicyEngine:
    def __init__(
        self,
        registry: SourceRegistry,
        resolver: Callable[..., Any] = socket.getaddrinfo,
    ):
        self.registry = registry
        self.resolver = resolver

    def authorize(self, source_id: str, operation: str) -> PolicyDecision:
        if operation in self.registry.prohibited_operations:
            return PolicyDecision(
                "deny",
                f"Operation '{operation}' is prohibited by policy",
                source_id,
                operation,
                self.registry.policy_version,
            )
        source = self.registry.source(source_id)
        if source is None:
            return PolicyDecision(
                "deny",
                "Source is not registered; default-deny applies",
                source_id,
                operation,
                self.registry.policy_version,
            )
        if not source.get("enabled"):
            return PolicyDecision(
                "deny", "Source is disabled", source_id, operation, self.registry.policy_version
            )
        if operation not in source.get("allowed_operations", []):
            return PolicyDecision(
                "deny",
                f"Operation '{operation}' is not allowed for source",
                source_id,
                operation,
                self.registry.policy_version,
            )
        return PolicyDecision(
            "allow",
            "Registered source and operation match the active policy",
            source_id,
            operation,
            self.registry.policy_version,
        )

    @staticmethod
    def _parsed_https_url(url: str) -> urllib.parse.ParseResult:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            raise PolicyDenied("Only credential-free HTTPS destinations are permitted")
        if parsed.port not in (None, 443):
            raise PolicyDenied("Only HTTPS port 443 is permitted")
        return parsed

    @staticmethod
    def _assert_public_ip(value: str) -> None:
        address = ipaddress.ip_address(value)
        if not address.is_global:
            raise PolicyDenied(f"Destination address is not globally routable: {address}")

    def validate_destination(self, source: dict[str, Any], url: str) -> None:
        parsed = self._parsed_https_url(url)
        allowed_hosts = {str(host).lower() for host in source.get("allowed_hosts", [])}
        if parsed.hostname.lower() not in allowed_hosts:
            raise PolicyDenied("Destination host is outside the source allowlist")
        prefixes = tuple(str(item) for item in source.get("allowed_path_prefixes", []))
        if not prefixes or not parsed.path.startswith(prefixes):
            raise PolicyDenied("Destination path is outside the source allowlist")
        try:
            literal = ipaddress.ip_address(parsed.hostname)
        except ValueError:
            literal = None
        if literal is not None:
            self._assert_public_ip(str(literal))
            return
        records = self.resolver(parsed.hostname, 443, type=socket.SOCK_STREAM)
        if not records:
            raise PolicyDenied("Destination did not resolve")
        for record in records:
            self._assert_public_ip(record[4][0])

    def validate_redirect(self, source: dict[str, Any], target_url: str) -> None:
        if source.get("redirect_policy") != "same-approved-host-and-path":
            raise PolicyDenied("Redirects are not authorized")
        self.validate_destination(source, target_url)


class SentinelDatabase:
    def __init__(self, path: Path):
        self.path = path.resolve()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # The application uses a single-request HTTPServer. Disabling SQLite's
        # creator-thread check permits the bounded server smoke test while the
        # serial server preserves one-operation-at-a-time database access.
        self.connection = sqlite3.connect(self.path, check_same_thread=False)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.execute("PRAGMA journal_mode = WAL")
        self._create_schema()

    def _create_schema(self) -> None:
        self.connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS collection_runs (
                run_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                status TEXT NOT NULL,
                mode TEXT NOT NULL,
                http_status INTEGER,
                response_bytes INTEGER,
                record_count INTEGER NOT NULL DEFAULT 0,
                evidence_id TEXT,
                error_code TEXT,
                error_message TEXT
            );
            CREATE TABLE IF NOT EXISTS evidence_objects (
                evidence_id TEXT PRIMARY KEY,
                source_id TEXT NOT NULL,
                canonical_url TEXT NOT NULL,
                retrieved_at TEXT NOT NULL,
                sha256 TEXT NOT NULL UNIQUE,
                byte_count INTEGER NOT NULL,
                record_count INTEGER NOT NULL,
                validation_state TEXT NOT NULL,
                storage_path TEXT NOT NULL,
                application_version TEXT NOT NULL,
                policy_version TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                cve_id TEXT PRIMARY KEY,
                vendor_project TEXT NOT NULL,
                product TEXT NOT NULL,
                vulnerability_name TEXT NOT NULL,
                date_added TEXT NOT NULL,
                short_description TEXT NOT NULL,
                required_action TEXT NOT NULL,
                due_date TEXT NOT NULL,
                known_ransomware TEXT NOT NULL,
                publisher_notes TEXT NOT NULL DEFAULT '',
                evidence_id TEXT NOT NULL REFERENCES evidence_objects(evidence_id)
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                actor TEXT NOT NULL,
                operation TEXT NOT NULL,
                source_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                result TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                reason TEXT NOT NULL,
                downstream_before INTEGER NOT NULL,
                downstream_after INTEGER NOT NULL,
                error_code TEXT
            );
            """
        )
        columns = {
            row[1] for row in self.connection.execute("PRAGMA table_info(vulnerabilities)")
        }
        if "publisher_notes" not in columns:
            self.connection.execute(
                "ALTER TABLE vulnerabilities ADD COLUMN publisher_notes TEXT NOT NULL DEFAULT ''"
            )
        self.connection.commit()

    def audit(
        self,
        *,
        correlation_id: str,
        operation: str,
        source_id: str,
        decision: str,
        result: str,
        reason: str,
        downstream_before: int,
        downstream_after: int,
        error_code: str | None = None,
    ) -> None:
        self.connection.execute(
            """
            INSERT INTO audit_events (
                timestamp, correlation_id, actor, operation, source_id, decision,
                result, policy_version, reason, downstream_before,
                downstream_after, error_code
            ) VALUES (?, ?, 'local-unauthenticated-operator', ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now(), correlation_id, operation, source_id, decision, result,
                POLICY_VERSION, reason, downstream_before, downstream_after, error_code,
            ),
        )
        self.connection.commit()

    def begin_run(self, run_id: str, source_id: str, mode: str) -> None:
        self.connection.execute(
            "INSERT INTO collection_runs (run_id, source_id, started_at, status, mode) VALUES (?, ?, ?, 'running', ?)",
            (run_id, source_id, utc_now(), mode),
        )
        self.connection.commit()

    def finish_run(
        self,
        run_id: str,
        *,
        status: str,
        http_status: int | None = None,
        response_bytes: int | None = None,
        record_count: int = 0,
        evidence_id: str | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
    ) -> None:
        self.connection.execute(
            """
            UPDATE collection_runs SET completed_at = ?, status = ?, http_status = ?,
                response_bytes = ?, record_count = ?, evidence_id = ?, error_code = ?,
                error_message = ? WHERE run_id = ?
            """,
            (
                utc_now(), status, http_status, response_bytes, record_count,
                evidence_id, error_code, error_message, run_id,
            ),
        )
        self.connection.commit()

    def store_validated(
        self,
        *,
        source_id: str,
        canonical_url: str,
        retrieved_at: str,
        digest: str,
        byte_count: int,
        storage_path: str,
        records: list[dict[str, Any]],
    ) -> tuple[str, bool]:
        evidence_id = f"sentinel://evidence/sha256/{digest}"
        existing = self.connection.execute(
            "SELECT evidence_id FROM evidence_objects WHERE sha256 = ?", (digest,)
        ).fetchone()
        if existing:
            return str(existing["evidence_id"]), False
        with self.connection:
            self.connection.execute(
                """
                INSERT INTO evidence_objects (
                    evidence_id, source_id, canonical_url, retrieved_at, sha256,
                    byte_count, record_count, validation_state, storage_path,
                    application_version, policy_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'validated', ?, ?, ?)
                """,
                (
                    evidence_id, source_id, canonical_url, retrieved_at, digest,
                    byte_count, len(records), storage_path, APP_VERSION, POLICY_VERSION,
                ),
            )
            for item in records:
                self.connection.execute(
                    """
                    INSERT INTO vulnerabilities (
                        cve_id, vendor_project, product, vulnerability_name, date_added,
                        short_description, required_action, due_date, known_ransomware,
                        publisher_notes, evidence_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        vendor_project=excluded.vendor_project,
                        product=excluded.product,
                        vulnerability_name=excluded.vulnerability_name,
                        date_added=excluded.date_added,
                        short_description=excluded.short_description,
                        required_action=excluded.required_action,
                        due_date=excluded.due_date,
                        known_ransomware=excluded.known_ransomware,
                        publisher_notes=excluded.publisher_notes,
                        evidence_id=excluded.evidence_id
                    """,
                    (
                        item["cveID"], item["vendorProject"], item["product"],
                        item["vulnerabilityName"], item["dateAdded"],
                        item["shortDescription"], item["requiredAction"],
                        item["dueDate"], item["knownRansomwareCampaignUse"],
                        item.get("notes", ""), evidence_id,
                    ),
                )
        return evidence_id, True

    def stats(self) -> dict[str, Any]:
        return {
            "vulnerabilities": self.connection.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0],
            "evidence": self.connection.execute("SELECT COUNT(*) FROM evidence_objects").fetchone()[0],
            "collections": self.connection.execute("SELECT COUNT(*) FROM collection_runs").fetchone()[0],
            "denials": self.connection.execute("SELECT COUNT(*) FROM audit_events WHERE decision='deny'").fetchone()[0],
            "policy_decisions": self.connection.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0],
            "denied_with_downstream": self.connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE decision='deny' AND downstream_after > downstream_before"
            ).fetchone()[0],
        }

    def search_page(
        self,
        query: str = "",
        vendor: str = "",
        ransomware: str = "",
        page: int = 1,
        page_size: int = 200,
    ) -> tuple[list[sqlite3.Row], int]:
        terms: list[str] = []
        values: list[str] = []
        if query:
            terms.append("(cve_id LIKE ? OR vulnerability_name LIKE ? OR short_description LIKE ? OR product LIKE ?)")
            token = f"%{query}%"
            values.extend([token, token, token, token])
        if vendor:
            terms.append("vendor_project LIKE ?")
            values.append(f"%{vendor}%")
        if ransomware:
            terms.append("known_ransomware = ?")
            values.append(ransomware)
        where = f"WHERE {' AND '.join(terms)}" if terms else ""
        total = int(self.connection.execute(
            f"SELECT COUNT(*) FROM vulnerabilities {where}", values
        ).fetchone()[0])
        page = max(1, page)
        page_size = max(1, min(page_size, 200))
        offset = (page - 1) * page_size
        rows = list(self.connection.execute(
            f"SELECT * FROM vulnerabilities {where} ORDER BY date_added DESC, cve_id DESC LIMIT ? OFFSET ?",
            [*values, page_size, offset],
        ))
        return rows, total

    def search(self, query: str = "", vendor: str = "", ransomware: str = "") -> list[sqlite3.Row]:
        rows, _ = self.search_page(query, vendor, ransomware)
        return rows

    def vulnerability(self, cve_id: str) -> sqlite3.Row | None:
        return self.connection.execute(
            """
            SELECT v.*, e.canonical_url, e.retrieved_at, e.sha256, e.validation_state,
                   e.storage_path, e.application_version, e.policy_version
            FROM vulnerabilities v JOIN evidence_objects e ON e.evidence_id=v.evidence_id
            WHERE v.cve_id = ?
            """,
            (cve_id,),
        ).fetchone()

    def latest_evidence(self) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT * FROM evidence_objects ORDER BY retrieved_at DESC LIMIT 1"
        ).fetchone()

    def recent_runs(self, limit: int = 10) -> list[sqlite3.Row]:
        return list(self.connection.execute(
            "SELECT * FROM collection_runs ORDER BY started_at DESC LIMIT ?", (limit,)
        ))

    def recent_audit(self, limit: int = 50) -> list[sqlite3.Row]:
        return list(self.connection.execute(
            "SELECT * FROM audit_events ORDER BY event_id DESC LIMIT ?", (limit,)
        ))

    def search_audit(
        self,
        correlation: str = "",
        source: str = "",
        operation: str = "",
        decision: str = "",
        limit: int = 200,
    ) -> list[sqlite3.Row]:
        terms: list[str] = []
        values: list[Any] = []
        for column, value in (
            ("correlation_id", correlation),
            ("source_id", source),
            ("operation", operation),
        ):
            if value:
                terms.append(f"{column} LIKE ?")
                values.append(f"%{value}%")
        if decision in {"allow", "deny"}:
            terms.append("decision = ?")
            values.append(decision)
        where = f"WHERE {' AND '.join(terms)}" if terms else ""
        values.append(max(1, min(limit, 500)))
        return list(self.connection.execute(
            f"SELECT * FROM audit_events {where} ORDER BY event_id DESC LIMIT ?", values
        ))

    def audit_event(self, event_id: int) -> sqlite3.Row | None:
        return self.connection.execute(
            "SELECT * FROM audit_events WHERE event_id = ?", (event_id,)
        ).fetchone()

    def research_summary(self) -> dict[str, Any]:
        rows = list(self.connection.execute(
            "SELECT vendor_project, COUNT(*) AS count FROM vulnerabilities GROUP BY vendor_project ORDER BY count DESC, vendor_project LIMIT 8"
        ))
        ransomware = self.connection.execute(
            "SELECT COUNT(*) FROM vulnerabilities WHERE known_ransomware='Known'"
        ).fetchone()[0]
        return {"top_vendors": rows, "known_ransomware": ransomware, **self.stats()}

    def close(self) -> None:
        self.connection.close()


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, policy: PolicyEngine, source: dict[str, Any]):
        super().__init__()
        self.policy = policy
        self.source = source

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.policy.validate_redirect(self.source, newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class NetworkClient:
    def __init__(self, policy: PolicyEngine):
        self.policy = policy
        self.downstream_requests = 0

    def fetch(self, source: dict[str, Any]) -> tuple[bytes, int, str]:
        url = str(source["canonical_url"])
        self.policy.validate_destination(source, url)
        opener = urllib.request.build_opener(_SafeRedirectHandler(self.policy, source))
        request = urllib.request.Request(
            url,
            method="GET",
            headers={"User-Agent": f"CyberByKris-SENTINEL/{APP_VERSION} read-only-proof"},
        )
        self.downstream_requests += 1
        try:
            with opener.open(request, timeout=int(source["timeout_seconds"])) as response:
                final_url = response.geturl()
                self.policy.validate_destination(source, final_url)
                maximum = int(source["max_response_bytes"])
                body = response.read(maximum + 1)
                if len(body) > maximum:
                    raise CollectionError("Source response exceeded the configured byte limit")
                return body, int(response.status), final_url
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CollectionError(f"Authorized source retrieval failed: {type(exc).__name__}") from exc


class SentinelService:
    def __init__(
        self,
        root: Path,
        registry_path: Path | None = None,
        runtime_root: Path | None = None,
    ):
        self.root = root.resolve()
        self.runtime = (runtime_root or (self.root / "runtime")).resolve()
        self.evidence_dir = self.runtime / "evidence"
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.runtime, 0o700)
        os.chmod(self.evidence_dir, 0o700)
        self.registry = SourceRegistry(registry_path or self.root / "config" / "source-registry.json")
        self.policy = PolicyEngine(self.registry)
        database_dir = self.runtime / "database"
        database_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(database_dir, 0o700)
        self.database = SentinelDatabase(database_dir / "sentinel.db")
        os.chmod(self.database.path, 0o600)
        self.network = NetworkClient(self.policy)
        self._backfill_optional_source_fields()

    def _evidence_path(self, stored_path: str) -> Path:
        relative = Path(stored_path)
        if relative.is_absolute():
            raise ValidationError("Evidence path must be relative to the runtime root")
        if relative.parts[:2] == ("runtime", "evidence"):
            relative = Path(*relative.parts[1:])
        path = (self.runtime / relative).resolve()
        if self.runtime not in path.parents:
            raise ValidationError("Evidence path escaped the runtime root")
        return path

    def _backfill_optional_source_fields(self) -> None:
        evidence = self.database.latest_evidence()
        if evidence is None:
            return
        path = self._evidence_path(str(evidence["storage_path"]))
        if not path.is_file():
            return
        _, records = self.validate_kev(path.read_bytes())
        with self.database.connection:
            self.database.connection.executemany(
                "UPDATE vulnerabilities SET publisher_notes = ? WHERE cve_id = ?",
                [(item.get("notes", ""), item["cveID"]) for item in records],
            )

    def _audit_decision(
        self,
        correlation_id: str,
        decision: PolicyDecision,
        result: str,
        before: int,
        error_code: str | None = None,
        reason: str | None = None,
    ) -> None:
        self.database.audit(
            correlation_id=correlation_id,
            operation=decision.operation,
            source_id=decision.source_id,
            decision=decision.decision,
            result=result,
            reason=reason or decision.reason,
            downstream_before=before,
            downstream_after=self.network.downstream_requests,
            error_code=error_code,
        )

    @staticmethod
    def validate_kev(body: bytes) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError("CISA KEV response is not valid JSON") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
            raise ValidationError("CISA KEV response does not contain a vulnerabilities list")
        required = (
            "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
            "shortDescription", "requiredAction", "dueDate", "knownRansomwareCampaignUse",
        )
        records: list[dict[str, Any]] = []
        for item in payload["vulnerabilities"]:
            if not isinstance(item, dict) or any(not isinstance(item.get(key), str) for key in required):
                raise ValidationError("CISA KEV record failed required-field validation")
            if not CVE_PATTERN.fullmatch(item["cveID"]):
                raise ValidationError("CISA KEV record has an invalid CVE identifier")
            record = {key: item[key] for key in required}
            record["notes"] = item.get("notes", "") if isinstance(item.get("notes", ""), str) else ""
            records.append(record)
        if not records:
            raise ValidationError("CISA KEV response contains no vulnerability records")
        return payload, records

    def _persist_body(
        self,
        *,
        source_id: str,
        canonical_url: str,
        body: bytes,
        mode: str,
    ) -> dict[str, Any]:
        _, records = self.validate_kev(body)
        digest = hashlib.sha256(body).hexdigest()
        retrieved_at = utc_now()
        final_path = self.evidence_dir / f"{digest}.json"
        if not final_path.exists():
            handle, temp_name = tempfile.mkstemp(prefix="evidence-", suffix=".tmp", dir=self.evidence_dir)
            try:
                with os.fdopen(handle, "wb") as stream:
                    stream.write(body)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp_name, final_path)
            finally:
                if os.path.exists(temp_name):
                    os.unlink(temp_name)
        evidence_id, created = self.database.store_validated(
            source_id=source_id,
            canonical_url=canonical_url,
            retrieved_at=retrieved_at,
            digest=digest,
            byte_count=len(body),
            storage_path=str(final_path.relative_to(self.runtime)),
            records=records,
        )
        return {
            "evidence_id": evidence_id,
            "sha256": digest,
            "retrieved_at": retrieved_at,
            "record_count": len(records),
            "byte_count": len(body),
            "created": created,
            "mode": mode,
            "storage_path": str(final_path),
        }

    def ingest_fixture(self, source_id: str, body: bytes) -> dict[str, Any]:
        decision = self.policy.authorize(source_id, "collect")
        if decision.decision != "allow":
            raise PolicyDenied(decision.reason)
        source = self.registry.source(source_id)
        assert source is not None
        return self._persist_body(
            source_id=source_id,
            canonical_url=source["canonical_url"],
            body=body,
            mode="controlled-test-fixture",
        )

    def collect(self, source_id: str = "cisa-kev") -> dict[str, Any]:
        correlation_id = str(uuid.uuid4())
        before = self.network.downstream_requests
        decision = self.policy.authorize(source_id, "collect")
        if decision.decision != "allow":
            self._audit_decision(correlation_id, decision, "denied", before, PolicyDenied.code)
            raise PolicyDenied(f"{decision.reason} [correlation {correlation_id}]")
        source = self.registry.source(source_id)
        assert source is not None
        run_id = correlation_id
        self.database.begin_run(run_id, source_id, "live")
        try:
            body, status, final_url = self.network.fetch(source)
            result = self._persist_body(
                source_id=source_id,
                canonical_url=final_url,
                body=body,
                mode="live",
            )
            self.database.finish_run(
                run_id,
                status="success",
                http_status=status,
                response_bytes=len(body),
                record_count=result["record_count"],
                evidence_id=result["evidence_id"],
            )
            self._audit_decision(correlation_id, decision, "success", before)
            return {"correlation_id": correlation_id, **result}
        except SentinelError as exc:
            self.database.finish_run(
                run_id,
                status="failed",
                error_code=exc.code,
                error_message=str(exc),
            )
            self._audit_decision(
                correlation_id, decision, "failure", before, exc.code, str(exc)
            )
            raise
        except Exception as exc:
            self.database.finish_run(
                run_id,
                status="failed",
                error_code="UNEXPECTED_ERROR",
                error_message=type(exc).__name__,
            )
            self._audit_decision(
                correlation_id, decision, "failure", before, "UNEXPECTED_ERROR",
                f"Unexpected {type(exc).__name__}",
            )
            raise CollectionError(f"Unexpected collection failure: {type(exc).__name__}") from exc

    def attempt_operation(self, operation: str, source_id: str = "cisa-kev") -> PolicyDecision:
        correlation_id = str(uuid.uuid4())
        before = self.network.downstream_requests
        decision = self.policy.authorize(source_id, operation)
        result = "allowed-no-execution" if decision.decision == "allow" else "denied"
        self._audit_decision(
            correlation_id,
            decision,
            result,
            before,
            None if decision.decision == "allow" else PolicyDenied.code,
        )
        return PolicyDecision(
            decision.decision,
            f"{decision.reason} [correlation {correlation_id}; downstream {before}->{self.network.downstream_requests}]",
            decision.source_id,
            decision.operation,
            decision.policy_version,
        )

    def verify_evidence(self, digest: str) -> dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValidationError("Evidence digest format is invalid")
        row = self.database.connection.execute(
            "SELECT * FROM evidence_objects WHERE sha256 = ?", (digest,)
        ).fetchone()
        if row is None:
            raise ValidationError("Evidence object was not found")
        path = self._evidence_path(str(row["storage_path"]))
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        verified = actual == digest
        correlation_id = str(uuid.uuid4())
        before = self.network.downstream_requests
        decision = PolicyDecision(
            "allow", "Local digest verification is authorized and requires no external request",
            str(row["source_id"]), "verify_evidence", POLICY_VERSION,
        )
        self._audit_decision(
            correlation_id, decision, "verified" if verified else "mismatch", before,
            None if verified else "INTEGRITY_MISMATCH",
        )
        return {
            "expected": digest,
            "actual": actual,
            "verified": verified,
            "path": row["storage_path"],
            "evidence_id": row["evidence_id"],
            "verified_at": utc_now(),
            "correlation_id": correlation_id,
        }

    def close(self) -> None:
        self.database.close()
