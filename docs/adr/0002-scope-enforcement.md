# 0002. Scope is enforced in code, before any packet

Date: 2026-12-17. Status: accepted.

## Context
A scanner that can be pointed at the wrong target is a liability. Scope cannot be a convention.

## Decision
Every target passes two checks (`scope.rs`, unit-tested):
- The hostname against allowed domain suffixes, before it is resolved. `evil-lab.test` does not match `lab.test`; only the domain itself or a subdomain of it.
- Every resolved IP against allowed networks, before any port or web request.
Anything outside is dropped and logged, never scanned. ZAP alerts are filtered to in-scope hosts again before they become findings, in case the spider followed an off-site link.

## Consequences
- The lab network is `internal` (no internet route) so a target cannot be reached from outside, and the scanners cannot reach the internet through it; only the orchestrator has a separate egress path for EPSS and KEV.
- The authorized scope is explicit configuration (`ASM_SCOPE_NETWORKS`, `ASM_SCOPE_DOMAINS`), not a default.
