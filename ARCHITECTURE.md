# Architecture

SENTINEL separates five concerns:

1. A human supplies a bounded research objective.
2. A model proposes structured actions but receives no direct executor, shell, filesystem, or publication capability.
3. The Trust Center binds application-controlled identity and evaluates the proposed action against explicit source, operation, data, time, and budget policy.
4. A fixed executor accepts only a valid, unexpired, unused grant and performs read-only operations against isolated evidence.
5. Citation and integrity validation compare the response with the evidence supplied for that request.

The example inference endpoint is loopback-only. Operators must supply their own local endpoint and authentication/transport controls. No personal hostnames, routes, or addresses are included in this edition.

Audit records correlate the request, decision, grant, execution result, evidence identifiers, validation outcome, and timing. Auditability supports review but does not replace independent host or network telemetry.
