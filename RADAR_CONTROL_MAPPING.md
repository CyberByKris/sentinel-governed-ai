# RADAR Agent Control Mapping

This is a limited engineering mapping, not a claim of full RADAR conformance or independent validation.

| Demonstrated control | Implementation | Verified evidence | Limitation |
|---|---|---|---|
| Authority before execution | Trust Center validates action and issues signed grant | Allowed and denied audit events; tests | Application boundary only |
| Explicit source authorization | Sole source `cisa-kev`; exact operation allowlist | Policy profile; unauthorized-source tests | No production policy service |
| Continuous verification | Session expiry/revocation, grant signature/replay checks, evidence digest and citation checks | Unit tests; evidence identifier validation | No continuous external attestation |
| Least privilege | Model has inference only; executor has fixed read-only methods | Architecture review; prohibited-action tests | Python process lacks OS sandbox |
| Evidence provenance | Evidence IDs, SHA-256 digest, retrieval time, source classification | Isolated runtime and result JSON | Publisher authenticity not independently proven |
| Accountability | Correlation identifiers across decisions and output | Agent action and session records | Human operator is unauthenticated |
| Human termination | Explicit session stop and mandatory process/tunnel shutdown | Governed run result and final shutdown report | No multi-user approval workflow |
| Fail closed | Unknown/malformed/revoked/expired/unavailable cases denied | 23-test suite | Availability is single-process |
