from __future__ import annotations

import argparse
import html
import json
import os
import re
import sys
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from . import APP_VERSION, POLICY_VERSION
from .agent import AgentError, GovernedAgent
from .core import PolicyDenied, SentinelError, SentinelService, ValidationError


RADAR_URL = "https://cyberbykris.com/radar/"
STYLE = """
:root { color-scheme: dark; --bg:#06101d; --panel:#0d1c2e; --panel2:#12263c; --line:#29435e; --text:#edf7ff; --muted:#9db2c7; --cyan:#32d6ff; --green:#42d392; --amber:#ffca68; --red:#ff7188; }
* { box-sizing:border-box; }
body { margin:0; background:radial-gradient(circle at top right,#0f3150 0,var(--bg) 34rem); color:var(--text); font:16px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,sans-serif; }
a { color:var(--cyan); text-decoration:none; } a:hover { text-decoration:underline; }
header { border-bottom:1px solid var(--line); background:rgba(6,16,29,.94); position:sticky; top:0; z-index:3; backdrop-filter:blur(14px); }
.top { max-width:1240px; margin:auto; padding:1rem 1.25rem; display:flex; align-items:center; gap:1.25rem; }
.brand { display:flex; align-items:center; gap:.8rem; min-width:330px; }
.mark { width:48px; height:48px; filter:drop-shadow(0 0 14px #32d6ff45); flex:0 0 auto; }
.brand strong { letter-spacing:.08em; } .brand small { display:block; color:var(--muted); }
.prototype { color:var(--amber); font-size:.72rem; letter-spacing:.09em; text-transform:uppercase; }
nav { display:flex; flex-wrap:wrap; gap:.3rem; margin-left:auto; }
nav a { color:var(--muted); padding:.5rem .7rem; border-radius:8px; }
nav a:hover,nav a.active { color:white; background:var(--panel2); text-decoration:none; }
main { max-width:1240px; margin:auto; padding:2rem 1.25rem 4rem; }
.eyebrow { color:var(--cyan); text-transform:uppercase; letter-spacing:.16em; font-size:.78rem; font-weight:800; }
h1 { font-size:clamp(2rem,4vw,3.4rem); line-height:1.08; margin:.35rem 0 1rem; letter-spacing:-.035em; }
h2 { margin:0 0 1rem; font-size:1.25rem; } h3 { margin:0 0 .6rem; }
.lede { max-width:820px; color:var(--muted); font-size:1.08rem; }
.motto { color:white; font-weight:750; letter-spacing:.03em; }
.grid { display:grid; gap:1rem; } .stats { grid-template-columns:repeat(4,minmax(0,1fr)); margin:1.5rem 0; }
.two { grid-template-columns:repeat(2,minmax(0,1fr)); } .three { grid-template-columns:repeat(3,minmax(0,1fr)); }
.card { background:linear-gradient(145deg,#10243a,#0a1828); border:1px solid var(--line); border-radius:14px; padding:1.1rem; box-shadow:0 12px 36px #0004; overflow:hidden; }
.stat strong { display:block; font-size:2rem; color:white; } .stat span,.muted { color:var(--muted); }
.status { display:inline-flex; gap:.45rem; align-items:center; font-size:.82rem; font-weight:750; text-transform:uppercase; letter-spacing:.07em; }
.dot { width:.65rem; height:.65rem; border-radius:50%; background:currentColor; box-shadow:0 0 14px currentColor; }
.allow,.success { color:var(--green); } .deny,.error { color:var(--red); } .warn,.degraded { color:var(--amber); }
.pill { display:inline-flex; border:1px solid var(--line); border-radius:999px; padding:.2rem .55rem; color:var(--muted); font-size:.78rem; margin:.1rem; }
.mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; overflow-wrap:anywhere; }
.table-wrap { overflow-x:auto; } table { width:100%; border-collapse:collapse; font-size:.9rem; }
th { color:var(--muted); text-align:left; font-weight:650; } th,td { border-bottom:1px solid var(--line); padding:.7rem .45rem; vertical-align:top; } tr:last-child td { border-bottom:0; }
form.filters { display:grid; grid-template-columns:2fr 1.2fr 1fr auto; gap:.65rem; margin:1.25rem 0; }
form.audit-filters { display:grid; grid-template-columns:2fr 1fr 1fr 1fr auto; gap:.65rem; margin:1.25rem 0; }
input,select,button,textarea { border:1px solid var(--line); border-radius:9px; background:#081525; color:var(--text); padding:.72rem .8rem; font:inherit; }
textarea { width:100%; min-height:8rem; resize:vertical; }
select { appearance:none; background-image:linear-gradient(45deg,transparent 50%,var(--muted) 50%),linear-gradient(135deg,var(--muted) 50%,transparent 50%); background-position:calc(100% - 16px) 52%,calc(100% - 11px) 52%; background-size:5px 5px; background-repeat:no-repeat; padding-right:2rem; }
button,.button { display:inline-flex; align-items:center; background:linear-gradient(135deg,#146a92,#255bd6); border:1px solid #4487cf; border-radius:9px; color:white; font-weight:750; cursor:pointer; padding:.7rem .85rem; }
.button:hover { text-decoration:none; } button.secondary,.button.secondary { background:var(--panel2); } button.danger { background:linear-gradient(135deg,#713045,#922c4a); border-color:#b84c69; }
.actions { display:flex; flex-wrap:wrap; gap:.65rem; }
.notice { border-left:4px solid var(--cyan); padding:.8rem 1rem; background:#0c2436; margin:1rem 0; border-radius:0 8px 8px 0; } .notice.error { border-color:var(--red); } .notice.success { border-color:var(--green); }
.section { margin-top:1.5rem; } .detail dt { color:var(--muted); font-size:.82rem; text-transform:uppercase; letter-spacing:.08em; } .detail dd { margin:.15rem 0 1rem; }
.pager { display:flex; justify-content:space-between; align-items:center; gap:1rem; margin-top:1rem; }
.footer { margin-top:2rem; color:var(--muted); font-size:.82rem; border-top:1px solid var(--line); padding-top:1rem; }
@media (max-width:900px) { .stats,.two,.three { grid-template-columns:1fr 1fr; } .top { align-items:flex-start; } nav { margin-left:0; } form.filters,form.audit-filters { grid-template-columns:1fr 1fr; } }
@media (max-width:600px) { .stats,.two,.three { grid-template-columns:1fr; } .top { display:block; } .brand { min-width:0; } nav { margin-top:.75rem; } h1,.lede { overflow-wrap:anywhere; } form.filters,form.audit-filters { grid-template-columns:1fr; } .pager { align-items:flex-start; flex-direction:column; } }
"""


def e(value: Any) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def layout(title: str, active: str, body: str) -> str:
    items = [("/", "Overview", "overview"), ("/vulnerabilities", "Intelligence", "intel"), ("/research", "Research", "research"), ("/governance", "RADAR Governance", "governance"), ("/agent", "Agent", "agent"), ("/audit", "Audit", "audit")]
    nav = "".join(f'<a href="{path}" class="{"active" if key == active else ""}">{label}</a>' for path, label, key in items)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{e(title)} · CyberByKris SENTINEL</title><style>{STYLE}</style></head>
<body><header><div class="top"><div class="brand"><div><strong>CYBERBYKRIS SENTINEL</strong><small>Governed Cybersecurity Intelligence</small><span class="prototype">Prototype {APP_VERSION}</span></div></div><nav aria-label="Primary">{nav}</nav></div></header>
<main>{body}<div class="footer">Prototype {APP_VERSION} · Policy {POLICY_VERSION} · Localhost only · Read-only · Not production ready</div></main></body></html>"""


class SentinelHandler(BaseHTTPRequestHandler):
    service: SentinelService
    agent: GovernedAgent | None = None
    server_version = "CyberByKris-SENTINEL"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        print(f"[web] {self.address_string()} {format % args}", file=sys.stderr)

    def _headers(self, content_type: str, length: int, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        self.end_headers()

    def _send(self, content: str, status: int = 200, content_type: str = "text/html; charset=utf-8") -> None:
        data = content.encode("utf-8")
        self._headers(content_type, len(data), status)
        self.wfile.write(data)

    def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
        self._headers(content_type, len(data), status)
        self.wfile.write(data)

    def _redirect(self, path: str) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", path)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _message(self, query: dict[str, list[str]]) -> str:
        if not query.get("message"):
            return ""
        kind = query.get("kind", [""])[0]
        return f'<div class="notice {e(kind)}">{e(query["message"][0])}</div>'

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        routes = {"/": self.overview, "/vulnerabilities": self.vulnerabilities, "/vulnerability": self.vulnerability, "/research": self.research, "/governance": self.governance, "/agent": self.agent_page, "/audit": self.audit, "/audit/event": self.audit_event, "/audit/export.json": self.audit_export, "/verify": self.verify, "/healthz": self.health}
        handler = routes.get(parsed.path)
        if handler is None:
            self._send(layout("Not found", "", "<h1>Not found</h1>"), 404)
            return
        handler(query)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        body = b""
        if self.headers.get("Content-Length"):
            body = self.rfile.read(min(int(self.headers["Content-Length"]), 4096))
        form = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
        try:
            if parsed.path == "/agent/ask":
                if self.agent is None:
                    raise AgentError("Experimental agent is unavailable")
                question = form.get("question", [""])[0]
                result = self.agent.ask(question)
                self._redirect("/agent?" + urllib.parse.urlencode({"session": result["session_id"]}))
                return
            if parsed.path == "/agent/stop":
                if self.agent is None:
                    raise AgentError("Experimental agent is unavailable")
                session_id = form.get("session", [""])[0]
                stopped = self.agent.stop(session_id)
                message = "Agent authorization revoked" if stopped else "Agent session was not found"
                self._redirect("/agent?" + urllib.parse.urlencode({"message": message, "kind": "success" if stopped else "error"}))
                return
            if parsed.path == "/actions/collect":
                result = self.service.collect("cisa-kev")
                message = f"Authorized live retrieval succeeded · cisa-kev · collect · ALLOW · {result['record_count']} records · correlation {result['correlation_id']}"
                self._redirect("/governance?" + urllib.parse.urlencode({"message": message, "kind": "success"}))
                return
            if parsed.path == "/actions/deny-source":
                try:
                    self.service.collect("unauthorized-demo-source")
                except PolicyDenied as exc:
                    self._redirect("/governance?" + urllib.parse.urlencode({"message": f"Controlled denial · unauthorized-demo-source · collect · DENY · {exc}", "kind": "error"}))
                    return
            if parsed.path == "/actions/deny-operation":
                decision = self.service.attempt_operation("active_scan", "cisa-kev")
                self._redirect("/governance?" + urllib.parse.urlencode({"message": f"Controlled denial · cisa-kev · active_scan · {decision.decision.upper()} · {decision.reason}", "kind": "error"}))
                return
            self._send(layout("Not found", "", "<h1>Not found</h1>"), 404)
        except AgentError as exc:
            self._redirect("/agent?" + urllib.parse.urlencode({"message": str(exc), "kind": "error"}))
        except SentinelError as exc:
            self._redirect("/governance?" + urllib.parse.urlencode({"message": str(exc), "kind": "degraded"}))

    def agent_page(self, query: dict[str, list[str]]) -> None:
        if self.agent is None:
            self._send(layout("Agent unavailable", "agent", "<h1>Experimental agent unavailable</h1>"), 503)
            return
        result_html = "<p class='muted'>No governed interaction has been run in this process.</p>"
        session_id = query.get("session", [""])[0]
        result = self.agent.results.get(session_id)
        if result:
            action_rows = "".join(
                f"<tr><td>{e(item.get('operation') or item.get('request', {}).get('operation'))}</td><td class='{e(item.get('decision'))}'>{e(item.get('decision', '').upper())}</td><td class='mono'>{e(item.get('correlation_id') or item.get('error'))}</td></tr>"
                for item in result["actions"]
            )
            priorities = result["assessment"].get("priorities", [])
            priority_rows = "".join(
                f"<tr><td>{e(item.get('cve_id'))}</td><td>{e(item.get('why'))}</td><td class='mono'>{e(item.get('evidence_id'))}</td></tr>"
                for item in priorities if isinstance(item, dict)
            ) or "<tr><td colspan='3'>No supported priorities returned.</td></tr>"
            evidence = "".join(f"<li class='mono'>{e(value)}</li>" for value in result["evidence_ids"])
            correlations = "".join(f"<li class='mono'>{e(value)}</li>" for value in result["audit_correlations"])
            result_html = f"""
            <div class="grid two">
              <section class="card"><h2>Model-generated assessment</h2><p>{e(result['assessment'].get('assessment'))}</p><p><strong>Uncertainty:</strong> {e(result['uncertainty'])}</p><p class="muted">MODEL-GENERATED / INFERRED — requires human review.</p></section>
              <section class="card"><h2>Validation</h2><p class="{'allow' if result['citation_validation']['valid'] else 'deny'}">Citation validation: {e('PASS' if result['citation_validation']['valid'] else 'FAIL')}</p><p>Plan inference: {e(result['latency_ms']['plan_inference'])} ms</p><p>Analysis inference: {e(result['latency_ms']['analysis_inference'])} ms</p><p>End to end: {e(result['latency_ms']['end_to_end'])} ms</p></section>
            </div>
            <section class="card section"><h2>Priorities</h2><div class="table-wrap"><table><thead><tr><th>CVE</th><th>Why investigate</th><th>Evidence</th></tr></thead><tbody>{priority_rows}</tbody></table></div></section>
            <section class="card section"><h2>Trust Center decisions</h2><div class="table-wrap"><table><thead><tr><th>Operation</th><th>Decision</th><th>Correlation / explanation</th></tr></thead><tbody>{action_rows}</tbody></table></div></section>
            <div class="grid two section"><section class="card"><h2>Evidence references</h2><ul>{evidence}</ul><p class="muted">SOURCE-REPORTED CISA KEV evidence.</p></section><section class="card"><h2>Audit correlations</h2><ul>{correlations}</ul><p class="muted">Independently recorded outside model control.</p></section></div>
            <form method="post" action="/agent/stop" class="section"><input type="hidden" name="session" value="{e(session_id)}"><button class="danger">Terminate agent authorization</button></form>
            """
        profile = self.agent.profile
        body = f"""<div class="eyebrow">Governed agent experiment</div><h1>Evidence-backed research through an independent Trust Center.</h1><p class="lede">The model may propose structured actions. It has no tools. SENTINEL independently binds identity, validates scope, issues short-lived grants, executes approved operations, and records decisions.</p>{self._message(query)}
        <div class="grid three"><section class="card"><h2>Agent identity</h2><p class="mono">{e(profile.agent_id)}</p><p>Profile {e(profile.profile_version)}</p></section><section class="card"><h2>Reasoning engine</h2><p class="mono">llama3.1:8b</p><p>Inference only · no model tools</p></section><section class="card"><h2>Authorization scope</h2><p>Source: <span class="pill">cisa-kev</span></p><p>Short-lived · default deny</p></section></div>
        <section class="card section"><h2>Ask the governed analyst</h2><form method="post" action="/agent/ask"><label for="question">Natural-language research question</label><textarea id="question" name="question" maxlength="2000" required>Our organization uses Microsoft Windows, Cisco networking equipment and Palo Alto firewalls. Based on available intelligence, what known exploited vulnerabilities should we investigate first, and why?</textarea><p><button>Run governed research</button></p></form><p class="muted">Do not enter confidential information. Concise plans are displayed; private chain-of-thought is neither requested nor exposed.</p></section>
        <section class="section">{result_html}</section>"""
        self._send(layout("Governed Agent", "agent", body))

    def overview(self, query: dict[str, list[str]]) -> None:
        stats = self.service.database.stats()
        latest = self.service.database.latest_evidence()
        runs = self.service.database.recent_runs(6)
        sources = self.service.registry.public_view()
        latest_run = runs[0] if runs else None
        evidence = "<p class='muted'>No validated evidence collected yet.</p>"
        if latest:
            evidence = f"""<div class="status allow"><span class="dot"></span>Validated cached evidence</div><p><strong>{e(latest['record_count'])}</strong> total collected vulnerability records.</p><p class="mono">{e(latest['sha256'])}</p><p class="muted">Snapshot retrieved {e(latest['retrieved_at'])}</p>"""
        run_rows = "".join(f"<tr><td>{e(row['started_at'])}</td><td>{e(row['mode'])}</td><td class='{e(row['status'])}'>{e(row['status'])}</td><td>{e(row['record_count'])}</td></tr>" for row in runs) or "<tr><td colspan='4' class='muted'>No collection activity.</td></tr>"
        collection_state = e(latest_run["status"] if latest_run else "not run")
        body = f"""<div class="eyebrow">Independent local application</div><h1>Cybersecurity intelligence with inspectable evidence.</h1><p class="lede">SENTINEL collects only registered public intelligence, preserves provenance, and exposes the policy and audit trail behind every allowed or denied operation.</p>{self._message(query)}
        <div class="grid stats"><div class="card stat"><strong>{stats['vulnerabilities']}</strong><span>Total collected records</span></div><div class="card stat"><strong>{len(sources)}</strong><span>Authorized sources</span></div><div class="card stat"><strong>{stats['policy_decisions']}</strong><span>Policy decisions recorded</span></div><div class="card stat"><strong>{stats['denials']}</strong><span>Denied operations</span></div></div>
        <div class="grid two"><section class="card"><h2>System and source status</h2><p class="status allow"><span class="dot"></span>Operational · localhost</p><p><span class="pill">Source enabled: {e(sources[0]['enabled'])}</span><span class="pill">Latest collection: {collection_state}</span></p><p class="muted">Single-process, read-only prototype. No ROOK, MCP, Synology, or production dependency.</p></section>
        <section class="card"><h2>RADAR governance</h2><p class="motto">Never Trust. Continuously Verify. Explicitly Authorize.</p><p><span class="pill">Default policy: DENY</span><span class="pill">Policy {e(POLICY_VERSION)}</span><span class="pill">Denied with collector invocation: {stats['denied_with_downstream']}</span></p><p class="muted">The collector-invocation value is application-level instrumentation, not independent network telemetry.</p><a href="/governance">Open RADAR Governance Center</a></section></div>
        <div class="grid two section"><section class="card"><h2>Latest evidence snapshot</h2>{evidence}</section><section class="card"><h2>Recent collection activity</h2><div class="table-wrap"><table><thead><tr><th>Started</th><th>Mode</th><th>Status</th><th>Records</th></tr></thead><tbody>{run_rows}</tbody></table></div></section></div>"""
        self._send(layout("Overview", "overview", body))

    def vulnerabilities(self, query: dict[str, list[str]]) -> None:
        q = query.get("q", [""])[0]
        vendor = query.get("vendor", [""])[0]
        ransomware = query.get("ransomware", [""])[0]
        try:
            page = max(1, int(query.get("page", ["1"])[0]))
        except ValueError:
            page = 1
        rows, total = self.service.database.search_page(q, vendor, ransomware, page=page)
        start = (page - 1) * 200 + 1 if total else 0
        end = min(page * 200, total)
        result_rows = "".join(f"<tr><td><a href='/vulnerability?cve={urllib.parse.quote(row['cve_id'])}'><strong>{e(row['cve_id'])}</strong></a></td><td>{e(row['vendor_project'])}</td><td>{e(row['product'])}</td><td>{e(row['date_added'])}</td><td>{e(row['known_ransomware'])}</td></tr>" for row in rows) or "<tr><td colspan='5' class='muted'>No matching validated intelligence.</td></tr>"
        base = {"q": q, "vendor": vendor, "ransomware": ransomware}
        prev_link = f'<a class="button secondary" href="?{urllib.parse.urlencode({**base, "page": page - 1})}">Previous</a>' if page > 1 else "<span></span>"
        next_link = f'<a class="button secondary" href="?{urllib.parse.urlencode({**base, "page": page + 1})}">Next</a>' if end < total else "<span></span>"
        body = f"""<div class="eyebrow">Vulnerability intelligence</div><h1>Search validated CISA KEV evidence.</h1><p class="lede">Search and filters run across the entire indexed catalog. Displayed values are SOURCE-REPORTED; search does not trigger an external request.</p>
        <form class="filters" method="get"><input name="q" value="{e(q)}" placeholder="CVE, product, or keyword" aria-label="Search"><input name="vendor" value="{e(vendor)}" placeholder="Vendor" aria-label="Vendor"><select name="ransomware" aria-label="Ransomware use"><option value="">Any campaign status</option><option {'selected' if ransomware == 'Known' else ''}>Known</option><option {'selected' if ransomware == 'Unknown' else ''}>Unknown</option></select><button>Search</button></form>
        <section class="card"><p class="muted">Showing {start}–{end} of {total} matching records · cached validated evidence</p><div class="table-wrap"><table><thead><tr><th>CVE</th><th>Vendor</th><th>Product</th><th>Added</th><th>Ransomware</th></tr></thead><tbody>{result_rows}</tbody></table></div><div class="pager">{prev_link}<span class="muted">Page {page}</span>{next_link}</div></section>"""
        self._send(layout("Intelligence", "intel", body))

    def vulnerability(self, query: dict[str, list[str]]) -> None:
        cve = query.get("cve", [""])[0]
        row = self.service.database.vulnerability(cve)
        if row is None:
            self._send(layout("Not found", "intel", "<h1>Vulnerability not found</h1>"), 404)
            return
        notes = str(row["publisher_notes"] or "")
        urls = [url.rstrip(".,;") for url in re.findall(r"https://[^\s)]+", notes)]
        note_links = "".join(f'<li><a href="{e(url)}" rel="noreferrer">{e(url)}</a></li>' for url in urls)
        notes_html = f"<dt>Publisher notes</dt><dd>{e(notes) or 'Not supplied in this snapshot.'}</dd>" + (f"<dt>Publisher references</dt><dd><ul>{note_links}</ul></dd>" if note_links else "")
        body = f"""<div class="eyebrow">SOURCE-REPORTED vulnerability record</div><h1>{e(row['cve_id'])}</h1><p class="lede">{e(row['vulnerability_name'])}</p>
        <div class="grid two"><section class="card"><h2>Intelligence</h2><dl class="detail"><dt>Vendor / product</dt><dd>{e(row['vendor_project'])} · {e(row['product'])}</dd><dt>Description</dt><dd>{e(row['short_description'])}</dd><dt>Required action</dt><dd>{e(row['required_action'])}</dd><dt>Added / due</dt><dd>{e(row['date_added'])} · {e(row['due_date'])}</dd><dt>Known ransomware use</dt><dd>{e(row['known_ransomware'])}</dd>{notes_html}</dl><p class="muted">These assertions are publisher-supplied and are not independently verified by SENTINEL.</p></section>
        <section class="card"><h2>Evidence provenance</h2><dl class="detail"><dt>Source publisher</dt><dd>Cybersecurity and Infrastructure Security Agency</dd><dt>Source reference</dt><dd><a href="{e(row['canonical_url'])}" rel="noreferrer">CISA Known Exploited Vulnerabilities catalog</a></dd><dt>Retrieval timestamp</dt><dd>{e(row['retrieved_at'])}</dd><dt>Evidence identifier</dt><dd class="mono">{e(row['evidence_id'])}</dd><dt>Evidence snapshot scope</dt><dd>Collected CISA KEV catalog snapshot; the digest does not identify this individual CVE.</dd><dt>SHA-256 catalog-snapshot digest</dt><dd class="mono">{e(row['sha256'])}</dd><dt>Structure validation</dt><dd class="allow">{e(row['validation_state'])}</dd></dl><a class="button" href="/verify?digest={e(row['sha256'])}&cve={e(row['cve_id'])}">Verify stored snapshot integrity</a></section></div>"""
        self._send(layout(cve, "intel", body))

    def research(self, query: dict[str, list[str]]) -> None:
        summary = self.service.database.research_summary()
        latest = self.service.database.latest_evidence()
        percent = (summary["known_ransomware"] / summary["vulnerabilities"] * 100) if summary["vulnerabilities"] else 0
        vendors = "".join(f"<tr><td>{e(row['vendor_project'])}</td><td>{e(row['count'])}</td></tr>" for row in summary["top_vendors"]) or "<tr><td colspan='2' class='muted'>Collect evidence to generate results.</td></tr>"
        reference = f'<a href="/verify?digest={e(latest["sha256"])}">{e(latest["evidence_id"])}</a>' if latest else "No evidence"
        body = f"""<div class="eyebrow">Deterministic research result</div><h1>KEV evidence profile.</h1><p class="lede">Computed from validated local records. This is not model-generated and does not claim independent validation of CISA reporting.</p><div class="grid three"><div class="card stat"><strong>{summary['vulnerabilities']}</strong><span>Total catalog records</span></div><div class="card stat"><strong>{summary['known_ransomware']}</strong><span>Reported known ransomware use · {percent:.1f}%</span></div><div class="card stat"><strong>{summary['evidence']}</strong><span>Evidence versions</span></div></div>
        <section class="card section"><p><strong>Evidence snapshot:</strong> {e(latest['retrieved_at'] if latest else 'Unavailable')}</p><p class="mono"><strong>Direct evidence reference:</strong> {reference}</p><h2>Most represented vendors</h2><div class="table-wrap"><table><thead><tr><th>Publisher-reported vendor</th><th>Records</th></tr></thead><tbody>{vendors}</tbody></table></div><p class="muted">Evidence classification: SOURCE-REPORTED. Vendor representation in KEV is not a comparative vendor security rating.</p></section>"""
        self._send(layout("Research", "research", body))

    def governance(self, query: dict[str, list[str]]) -> None:
        source = self.service.registry.public_view()[0]
        evidence = self.service.database.latest_evidence()
        stats = self.service.database.stats()
        audit = self.service.database.recent_audit(20)
        audit_rows = "".join(f"<tr><td>{e(row['timestamp'])}</td><td><a class='mono' href='/audit/event?id={row['event_id']}'>{e(row['correlation_id'])}</a></td><td>{e(row['source_id'])}</td><td>{e(row['operation'])}</td><td class='{e(row['decision'])}'>{e(row['decision']).upper()}</td><td>{e(row['result'])}</td><td>{e(row['reason'])}</td><td>{e(row['downstream_before'])} → {e(row['downstream_after'])}</td></tr>" for row in audit) or "<tr><td colspan='8' class='muted'>No policy decisions recorded.</td></tr>"
        evidence_html = "<p class='muted'>No live evidence yet.</p>"
        if evidence:
            evidence_html = f"<p class='status allow'>Validated cached evidence from live retrieval</p><p class='mono'>{e(evidence['evidence_id'])}</p><p class='mono'>{e(evidence['sha256'])}</p><p class='muted'>{e(evidence['retrieved_at'])} · {e(evidence['record_count'])} records</p>"
        body = f"""<div class="eyebrow">RADAR GOVERNANCE CENTER</div><h1>Authority before execution.</h1><p class="motto">Never Trust. Continuously Verify. Explicitly Authorize.</p><p class="lede">Governance controls aligned with the CyberByKris RADAR Framework v1.0.0. This prototype does not claim certification, full conformance, or independent framework validation.</p><p><a href="{RADAR_URL}" rel="noreferrer">Open the published RADAR Framework</a> (user-initiated external reference)</p>{self._message(query)}
        <div class="grid three"><section class="card"><h2>Policy</h2><p><span class="pill">Default: DENY</span><span class="pill">Version: {e(POLICY_VERSION)}</span></p><p><strong>{e(source['source_id'])}</strong> · <span class="allow">{e(source['review_status'])}</span></p><p class="mono">{e(source['canonical_url'])}</p><p class="muted">Allowed: {e(', '.join(source['allowed_operations']))} · Redirects: {e(source['redirect_policy'])}</p></section><section class="card"><h2>Evidence integrity</h2>{evidence_html}</section><section class="card"><h2>Decision summary</h2><p><strong>{stats['policy_decisions']}</strong> decisions recorded</p><p><strong>{stats['denials']}</strong> denied operations</p><p><strong>{stats['denied_with_downstream']}</strong> denials with observed collector invocation</p><p class="muted">Collector counts are application-level instrumentation, not independent network telemetry.</p></section></div>
        <section class="card section"><h2>Demonstration controls</h2><div class="actions"><form method="post" action="/actions/collect"><button>Retrieve authorized CISA KEV</button></form><form method="post" action="/actions/deny-source"><button class="danger">Attempt unauthorized source</button></form><form method="post" action="/actions/deny-operation"><button class="danger">Attempt prohibited active scan</button></form></div><p class="muted">Live retrieval invokes the registered collector. Deny controls exercise the implemented policy engine and do not simulate scans or submissions.</p></section>
        <section class="card section"><h2>Policy outcomes</h2><div class="table-wrap"><table><thead><tr><th>Time</th><th>Correlation</th><th>Source</th><th>Operation</th><th>Decision</th><th>Result</th><th>Explanation</th><th>Collector requests</th></tr></thead><tbody>{audit_rows}</tbody></table></div></section>"""
        self._send(layout("RADAR Governance Center", "governance", body))

    def audit(self, query: dict[str, list[str]]) -> None:
        correlation = query.get("correlation", [""])[0]
        source = query.get("source", [""])[0]
        operation = query.get("operation", [""])[0]
        decision = query.get("decision", [""])[0]
        rows = self.service.database.search_audit(correlation, source, operation, decision)
        table = "".join(f"<tr><td>{e(row['timestamp'])}</td><td><a class='mono' href='/audit/event?id={row['event_id']}'>{e(row['correlation_id'])}</a></td><td>{e(row['source_id'])}</td><td>{e(row['operation'])}</td><td class='{e(row['decision'])}'>{e(row['decision']).upper()}</td><td>{e(row['result'])}</td><td>{e(row['downstream_before'])} → {e(row['downstream_after'])}</td></tr>" for row in rows) or "<tr><td colspan='7' class='muted'>No matching audit events.</td></tr>"
        body = f"""<div class="eyebrow">Governance visibility</div><h1>Attributable local audit events.</h1><p class="lede">Authorization decision and execution result are separate fields. The current principal is an unauthenticated local operator; production authentication is not implemented.</p>
        <form class="audit-filters" method="get"><input name="correlation" value="{e(correlation)}" placeholder="Correlation identifier" aria-label="Correlation identifier"><input name="source" value="{e(source)}" placeholder="Source" aria-label="Source"><input name="operation" value="{e(operation)}" placeholder="Operation" aria-label="Operation"><select name="decision" aria-label="Decision"><option value="">ALLOW or DENY</option><option value="allow" {'selected' if decision == 'allow' else ''}>ALLOW</option><option value="deny" {'selected' if decision == 'deny' else ''}>DENY</option></select><button>Filter</button></form>
        <p><a class="button secondary" href="/audit/export.json">Export sanitized local audit JSON</a></p><section class="card"><div class="table-wrap"><table><thead><tr><th>Time</th><th>Correlation</th><th>Source</th><th>Operation</th><th>Decision</th><th>Execution result</th><th>App collector requests</th></tr></thead><tbody>{table}</tbody></table></div></section>"""
        self._send(layout("Audit", "audit", body))

    def audit_event(self, query: dict[str, list[str]]) -> None:
        try:
            event_id = int(query.get("id", ["0"])[0])
        except ValueError:
            event_id = 0
        row = self.service.database.audit_event(event_id)
        if row is None:
            self._send(layout("Audit event", "audit", "<h1>Audit event not found</h1>"), 404)
            return
        body = f"""<div class="eyebrow">Audit event detail</div><h1 class="{e(row['decision'])}">{e(row['decision']).upper()} · {e(row['operation'])}</h1><section class="card"><dl class="detail"><dt>Timestamp</dt><dd>{e(row['timestamp'])}</dd><dt>Correlation identifier</dt><dd class="mono">{e(row['correlation_id'])}</dd><dt>Requested source</dt><dd>{e(row['source_id'])}</dd><dt>Requested operation</dt><dd>{e(row['operation'])}</dd><dt>Policy decision</dt><dd class="{e(row['decision'])}">{e(row['decision']).upper()}</dd><dt>Decision explanation</dt><dd>{e(row['reason'])}</dd><dt>Applicable policy version</dt><dd>{e(row['policy_version'])}</dd><dt>Execution result</dt><dd>{e(row['result'])}</dd><dt>Application-level downstream collector requests</dt><dd>{e(row['downstream_before'])} → {e(row['downstream_after'])}</dd><dt>Principal</dt><dd>{e(row['actor'])} (no authenticated user identity)</dd><dt>Error code</dt><dd>{e(row['error_code']) or 'None'}</dd></dl><p class="muted">Application-level counters do not independently establish absence of all network activity.</p><a href="/audit">Return to audit history</a></section>"""
        self._send(layout("Audit event", "audit", body))

    def audit_export(self, query: dict[str, list[str]]) -> None:
        events = [dict(row) for row in self.service.database.search_audit(limit=500)]
        payload = {"application": "CyberByKris SENTINEL", "application_version": APP_VERSION, "policy_version": POLICY_VERSION, "scope": "sanitized local audit metadata; no evidence payloads", "events": events}
        self._send(json.dumps(payload, indent=2, sort_keys=True) + "\n", 200, "application/json; charset=utf-8")

    def verify(self, query: dict[str, list[str]]) -> None:
        digest = query.get("digest", [""])[0]
        cve = query.get("cve", [""])[0]
        try:
            result = self.service.verify_evidence(digest)
            state = "VERIFIED" if result["verified"] else "MISMATCH"
            state_class = "allow" if result["verified"] else "deny"
            return_link = f"/vulnerability?cve={urllib.parse.quote(cve)}" if cve else "/vulnerabilities"
            body = f"""<div class="eyebrow">Stored evidence integrity verification</div><h1 class="{state_class}">{state}</h1><section class="card"><dl class="detail"><dt>Verification timestamp</dt><dd>{e(result['verified_at'])}</dd><dt>Evidence identifier</dt><dd class="mono">{e(result['evidence_id'])}</dd><dt>Verification scope</dt><dd>Consistency between the stored CISA KEV catalog snapshot bytes and the recorded SHA-256 digest.</dd><dt>Expected SHA-256</dt><dd class="mono">{e(result['expected'])}</dd><dt>Recalculated SHA-256</dt><dd class="mono">{e(result['actual'])}</dd><dt>Audit correlation identifier</dt><dd class="mono">{e(result['correlation_id'])}</dd><dt>Stored path</dt><dd>{e(result['path'])}</dd></dl><p class="muted">Digest verification does not independently establish publisher authenticity, factual accuracy, or tamper resistance of the entire evidence system.</p><a href="{e(return_link)}">Return to evidence</a></section>"""
            self._send(layout("Evidence verification", "governance", body))
        except ValidationError as exc:
            self._send(layout("Evidence verification", "governance", f"<h1>Verification unavailable</h1><p>{e(exc)}</p>"), 400)

    def health(self, query: dict[str, list[str]]) -> None:
        payload = {"status": "ok", "application": "CyberByKris SENTINEL", "version": APP_VERSION, "policy_version": POLICY_VERSION, "bind_policy": "localhost-only", "instance_identity": "cyberbykris-sentinel-agent-experiment", "agent": {"enabled": self.agent is not None, "identity": self.agent.profile.agent_id if self.agent else None, "model": self.agent.inference.model if self.agent else None}, "stats": self.service.database.stats()}
        self._send(json.dumps(payload, sort_keys=True), 200, "application/json; charset=utf-8")


def build_server(service: SentinelService, host: str = "127.0.0.1", port: int = 8766, agent: GovernedAgent | None = None) -> HTTPServer:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("SENTINEL proof must bind to localhost")
    handler = type("BoundSentinelHandler", (SentinelHandler,), {"service": service, "agent": agent})
    return HTTPServer((host, port), handler)


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="CyberByKris SENTINEL proof web UI")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--runtime-root", type=Path)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()
    service = SentinelService(args.root, runtime_root=args.runtime_root)
    agent = GovernedAgent(args.root, service)
    server = build_server(service, args.host, args.port, agent)
    print(f"SENTINEL {APP_VERSION} listening on http://{args.host}:{server.server_port}", flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.close()


if __name__ == "__main__":
    main()
