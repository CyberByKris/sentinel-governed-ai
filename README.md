# SENTINEL Public Review Candidate

SENTINEL is a local-first proof of enforcement for bounded AI-assisted vulnerability research. It treats model output as untrusted and places authorization, evidence validation, execution, and audit controls outside the model.

> Status: sanitized local review candidate. Do not publish until the gates in `PUBLICATION_GATES.md` are resolved.

## Why this exists

An AI model can propose useful research actions, but its reasoning is not authority. SENTINEL demonstrates a narrow architecture in which a fixed policy engine decides whether a proposed action may reach a read-only executor.

## Architecture

```mermaid
flowchart LR
    H[Human request] --> A[Untrusted agent output]
    A --> T[Independent Trust Center]
    T -->|deny| D[Audited denial]
    T -->|short-lived grant| E[Fixed read-only executor]
    E --> S[Approved public evidence]
    S --> V[Citation and integrity validation]
    V --> H
```

## Security and trust model

- Default-deny action and source policy.
- Application-created agent/session identity; caller-provided identity is not trusted.
- HMAC-signed, expiring, single-use capability grants.
- Fixed read-only operations rather than arbitrary model tools.
- Evidence fields are treated as untrusted data.
- Citation allowlisting and stored-evidence integrity checks.
- Fail-closed behavior when policy, authorization, evidence, or the Trust Center is unavailable.
- Correlated authorization, execution, evidence, and inference audit records.

The prompt is not a security boundary. Enforcement occurs in deterministic policy and executor code outside the model.

## Key capabilities

- Query previously validated vulnerability evidence.
- Retrieve one explicitly approved public source.
- Inspect evidence provenance and verify content digests.
- Perform bounded local analysis for human review.
- Deny active scanning, arbitrary commands, remediation, publication, protected-data access, and self-escalation.

## Technology

- Python 3.11+
- Standard-library HTTP and SQLite components
- JSON Schema action contracts
- Local inference adapter with exact-model and response-budget checks
- `unittest` security and behavior tests

## Getting started

```bash
python3 -m unittest discover -s tests -v
```

The test suite uses local fixtures and ephemeral loopback listeners. It does not run active scans or production remediation.

## Design decisions

- Model output is parsed as an untrusted proposal.
- Grants are exact-action, short-lived, single-use, and independently checked.
- The executor implements a fixed operation set and never exposes a shell.
- Evidence and model output are separately classified and audited.
- Human initiation and review remain mandatory.

## Limitations

- Proof of concept, not production software.
- No production authentication or multi-user authorization.
- No process/container isolation, hardware-backed signing, or packet-level egress enforcement.
- One process contains policy and execution components.
- Public-source facts and model prose are not independently guaranteed correct.
- No live model or production deployment is included in this public review candidate.

## Related work

SENTINEL is an implementation study aligned to the [RADAR Framework](https://github.com/CyberByKris/radar-framework). RADAR remains a separate reference architecture.

## Author

Kris Boehm
CyberByKris
