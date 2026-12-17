# 0001. A Rust orchestrator over known security tools, not a reimplementation

Date: 2026-12-17. Status: accepted.

## Decision
The engine is a Rust program (`orchestrator/`) that runs the established tools as workers and owns the parts they do not: scope enforcement, one finding model, deduplication across tools, prioritization, lifecycle (new/fixed/reopened) and reporting. Discovery and scanning stay with dnsx, naabu, Nmap, httpx, nuclei and OWASP ZAP.

## Why
- Those tools are the standard and are maintained; rewriting them would be worse and endless.
- The value a platform adds is between the tools: a stable asset and finding model, merging duplicates (nuclei and ZAP both report a missing CSP header), ranking by real-world exploitability, and keeping state across runs.
- Rust gives one static binary per worker image, fast JSON normalization, and a type for every tool's output so a parser change is a compile error.

## Consequences
- Each tool's output format is a parser with a fixture test (`tools.rs`); a tool upgrade that changes its JSON is caught by a failing test.
- In the cloud the same binary runs as a Fargate task per stage, driven by Step Functions.
