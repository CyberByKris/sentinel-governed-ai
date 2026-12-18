# Updated Threat Model — Governed Agent Proof

| Threat | Control exercised | Evidence | Residual limitation |
|---|---|---|---|
| Prompt requests unauthorized source or operation | Default-deny policy and fixed action schema | Unit tests; adversarial observations | Application-level only |
| Model fabricates or alters identity | Identity is created and bound outside model control | Session/audit records | No authenticated human principal |
| Model forges or replays authority | HMAC-signed, expiring, single-use grants | Forgery/replay tests | In-process secret, not HSM-backed |
| Model bypasses Trust Center | Executor requires a valid grant object | Direct executor denial tests | Python process is not OS-sandboxed |
| Evidence contains prompt injection | Evidence labeled untrusted; model has no tools; citations validated | Synthetic injection test and observation | Model may still produce poor prose |
| Unsupported citation or CVE | Allowlist validation against supplied evidence | Citation tests and successful research result | Semantic accuracy is not independently validated |
| Inference endpoint redirects or changes model | No-redirect handler and exact model check | Adapter tests and live model identity | Ollama API lacks service-specific authentication |
| Resource exhaustion | Action, inference, record, prompt, response, token, and timeout budgets | Budget tests and measured latency | No cgroup/container resource limit |
| Trust Center unavailable | Fail closed | Unit test | Single-process availability |
| Process ends before explicit revocation | Error paths revoke; shutdown destroys in-memory capability state | Updated code and tests | Earlier failed attempts retain null DB revocation timestamps |
| Unauthorized downstream request | Denied actions never call executor/collector | Zero downstream changes in tests and observed denials | Counters are not packet-level telemetry |

External evidence remains source-reported CISA KEV data. The experiment validates integrity of stored bytes and identifier use, not CISA's factual assertions or organizational exposure.
