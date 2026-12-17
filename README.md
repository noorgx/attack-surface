# Attack surface and continuous pentest platform

Showcase project. A Rust engine discovers, scans and tracks the exposed surface of a set of targets this
project deploys itself (OWASP Juice Shop and OWASP crAPI), merges and ranks the findings, files them in
DefectDojo, and produces a pentest-style PDF. A manual pentest confirms the critical issues with live
evidence. Everything runs against an isolated lab network; nothing scans anything outside it.

![Report cover](docs/screenshots/04-report-p1.png)

## Results

| What | Result |
|---|---|
| Discovery and scanning (one full run, 862 s) | 8 hostnames on 7 addresses, 7 open ports, 6 web services; nuclei 745 s, ZAP 57 s |
| Manual pentest, confirmed with live exploit evidence | **3 issues: 2 critical, 1 high** |
| Automated findings, merged and ranked | 551 raw results into **34 findings** (8 P2, 9 P3, 17 P4); DefectDojo shows the same 34 |
| Scope enforcement | every hostname and resolved IP checked before a packet; out-of-scope targets dropped |
| Prioritization | CVSS + FIRST EPSS + CISA KEV + exposure weight, into P1-P4 (the lab's findings carry no CVEs, so EPSS and KEV do not move these scores) |
| Lifecycle | findings tracked new / open / fixed / reopened across runs; same model pushed to DefectDojo |
| Tests | 10 Rust unit tests (scope, dedupe and instances, prioritization, KEV decoding, tool parsers), clippy clean; Terraform validates |

### Manual findings (the headline results)

| Finding | Severity | Target | Evidence |
|---|---|---|---|
| JWT signed with a guessable secret allows admin impersonation | Critical | crAPI identity | forged admin token accepted (HTTP 200) |
| SQL injection in login bypasses authentication | Critical | Juice Shop | `' OR 1=1--` logs in as the admin |
| Any user can read other customers' baskets (BOLA) | High | Juice Shop | read baskets of 3 other UserIds |

Each is reproduced end to end by `scripts/manual_tests.py`, which runs the exploit and records the real
response. These are documented teaching vulnerabilities in the two targets; running them here is in scope
because the project deploys the targets.

## What testing found

1. **Scanners could not resolve the lab zone.** Only dnsx and httpx had the resolver; nuclei and ZAP got
   zero results until both were pointed at the lab CoreDNS.
2. **ZAP active scanning OOM-killed the container.** Active-scanning crAPI and Juice Shop built an
   in-memory session larger than ZAP's container, even with scans stopped at their budget and a bounded
   heap. ZAP is now spider + passive only (reliable, low memory); active exploitation is the manual
   pentest's job. Targets are still deduplicated by origin.
3. **The orchestrator's internet route went through the internal lab network**, so EPSS and KEV failed to
   download. The egress network is now its default route, while the lab stays internal.
4. **crAPI requires a unique phone number**, so the JWT test only worked once until the number was made
   unique per run.
5. **DefectDojo showed 20 of our 22 findings.** Its Generic Findings import dedupes on a hash of title, CWE and
   description and ignores the endpoint, so two real findings merged: missing CSP and missing HSTS on the same
   API (nuclei gives both the same generic title), and the server-version leak on ports 80 and 443. DefectDojo
   now dedupes this import by our own fingerprint (`unique_id_from_tool`).
6. **The report printed scores like 49.79999923706055.** Scores, CVSS and EPSS were `f32`; building the report
   JSON widened them to `f64`. They are `f64` end to end now, and the report rounds to one decimal.
7. **EPSS and KEV never loaded.** The KEV record type mapped `cve_id` with camelCase, which expects `cveId`;
   CISA's field is `cveID`, so every decode failed and prioritization quietly fell back to CVSS only (the
   recorded run logged the warning too). The field is now mapped explicitly and a unit test decodes the CISA
   shape.
8. **A deeper ZAP crawl turned 2 issues into 146 findings.** Low-risk page issues were keyed per URL, so
   "Timestamp Disclosure" and "Cross-Domain JavaScript Source File Inclusion" produced one finding per page.
   Low and Info issues are now one finding per origin with an instance count; Medium and above stay per path.

## How it works

```
discover (dnsx)  ->  scope check  ->  ports (naabu)  ->  services (Nmap)  ->  web probe (httpx)
  ->  nuclei + ZAP (spider + passive)  ->  normalize to one finding model
  ->  dedupe across tools  ->  EPSS + KEV + exposure -> P1-P4  ->  store (new/fixed/reopened)
  ->  DefectDojo reimport  ->  report data (PDF via Typst)
```

- **Scope** (`orchestrator/src/scope.rs`): hostname suffix check before resolution, IP-in-network check before any packet. Unit-tested.
- **Dedupe** (`model.rs`): a fingerprint over asset + tool-neutral issue key; nuclei and ZAP reporting the same missing header merge into one finding with two sources.
- **Prioritization** (`intel.rs`): CVSS base, EPSS for likelihood, KEV for active exploitation, plus weight for services that should not be reachable.

## Screenshots

<!-- gallery:screenshots:start -->
7 screenshots from local runs (showcase, not client data).

<table>
<tr><td width="50%" valign="top"><a href="docs/screenshots/01-defectdojo-overview.png"><img src="docs/screenshots/01-defectdojo-overview.png" alt="DefectDojo after two runs: 36 findings this week, 34 active, 2 closed automatically when they stopped appearing"></a><br><sub>DefectDojo after two runs: 36 findings this week, 34 active, 2 closed automatically when they stopped appearing</sub></td><td width="50%" valign="top"><a href="docs/screenshots/02-defectdojo-open-findings.png"><img src="docs/screenshots/02-defectdojo-open-findings.png" alt="Open findings imported by the orchestrator, highest severity first, each with CWE and SLA"></a><br><sub>Open findings imported by the orchestrator, highest severity first, each with CWE and SLA</sub></td></tr>
<tr><td width="50%" valign="top"><a href="docs/screenshots/03-defectdojo-finding.png"><img src="docs/screenshots/03-defectdojo-finding.png" alt="One low-risk ZAP issue seen on 98 URLs is one finding with an instance count, not 98 findings"></a><br><sub>One low-risk ZAP issue seen on 98 URLs is one finding with an instance count, not 98 findings</sub></td><td width="50%" valign="top"><a href="docs/screenshots/04-report-p1.png"><img src="docs/screenshots/04-report-p1.png" alt="Pentest report (Typst), cover page"></a><br><sub>Pentest report (Typst), cover page</sub></td></tr>
<tr><td width="50%" valign="top"><a href="docs/screenshots/05-report-p2.png"><img src="docs/screenshots/05-report-p2.png" alt="Executive summary from this run's data, scope and method, and the first manual findings with exploit evidence"></a><br><sub>Executive summary from this run's data, scope and method, and the first manual findings with exploit evidence</sub></td><td width="50%" valign="top"><a href="docs/screenshots/06-report-p3.png"><img src="docs/screenshots/06-report-p3.png" alt="Remaining manual finding, then the ranked automated findings with scores rounded to one decimal"></a><br><sub>Remaining manual finding, then the ranked automated findings with scores rounded to one decimal</sub></td></tr>
<tr><td width="50%" valign="top"><a href="docs/screenshots/07-run-summary.png"><img src="docs/screenshots/07-run-summary.png" alt="One full run: 551 raw results to 34 findings in 862 s; 'fixed 151' is the first run's per-URL findings closing after the switch to per-origin keys, not remediation"></a><br><sub>One full run: 551 raw results to 34 findings in 862 s; 'fixed 151' is the first run's per-URL findings closing after the switch to per-origin keys, not remediation</sub></td></tr>
</table>
<!-- gallery:screenshots:end -->

## Architecture

<!-- gallery:architecture:start -->
Nine draw.io diagrams; source in `docs/diagrams/architecture.drawio`. Click for full size.

<table>
<tr><td width="33%" valign="top"><a href="docs/diagrams/1-context.png"><img src="docs/diagrams/1-context.png" alt="1. System context"></a><br><sub>1. System context</sub></td><td width="33%" valign="top"><a href="docs/diagrams/2-containers.png"><img src="docs/diagrams/2-containers.png" alt="2. Containers"></a><br><sub>2. Containers</sub></td><td width="33%" valign="top"><a href="docs/diagrams/3-deployment.png"><img src="docs/diagrams/3-deployment.png" alt="3. Deployment"></a><br><sub>3. Deployment</sub></td></tr>
<tr><td width="33%" valign="top"><a href="docs/diagrams/4-data-flow.png"><img src="docs/diagrams/4-data-flow.png" alt="4. Data flow"></a><br><sub>4. Data flow</sub></td><td width="33%" valign="top"><a href="docs/diagrams/5-sequence.png"><img src="docs/diagrams/5-sequence.png" alt="5. Sequence"></a><br><sub>5. Sequence</sub></td><td width="33%" valign="top"><a href="docs/diagrams/6-use-cases.png"><img src="docs/diagrams/6-use-cases.png" alt="6. Use cases"></a><br><sub>6. Use cases</sub></td></tr>
<tr><td width="33%" valign="top"><a href="docs/diagrams/7-modules.png"><img src="docs/diagrams/7-modules.png" alt="7. Modules"></a><br><sub>7. Modules</sub></td><td width="33%" valign="top"><a href="docs/diagrams/8-data-model.png"><img src="docs/diagrams/8-data-model.png" alt="8. Data model"></a><br><sub>8. Data model</sub></td><td width="33%" valign="top"><a href="docs/diagrams/9-state-machines.png"><img src="docs/diagrams/9-state-machines.png" alt="9. State machines"></a><br><sub>9. State machines</sub></td></tr>
</table>
<!-- gallery:architecture:end -->

## Run it

Needs Docker. Everything is on an isolated, internet-free lab network.

```bash
cp .env.example .env
docker compose up -d                 # targets (crAPI, Juice Shop), CoreDNS, ZAP, DefectDojo
python scripts/dojo_token.py         # DefectDojo API token into .env
docker compose --profile scan run --rm asm run          # one full scan
docker run --rm --network asm-lab_lab -v "$PWD/scripts:/s:ro" -v "$PWD/report:/report" \
  python:3.12-slim python -I /s/manual_tests.py         # manual exploits with evidence
bash scripts/report.sh               # render report.pdf (Typst)
```

- DefectDojo: http://localhost:8080
- Scope is set by `ASM_SCOPE_NETWORKS` and `ASM_SCOPE_DOMAINS`; the defaults are the lab only.

## Cloud version

`infra/aws` (Terraform, validates): Step Functions runs the scan stages as ECS Fargate tasks on a
schedule; results in S3 (KMS, private) and RDS Postgres, queryable with Athena; EventBridge sends P1 and
P2 findings to Slack and Jira. Scanners run in private subnets, egress through NAT only.

About **USD 120/month** at a 6-hour cadence (RDS db.t4g.small, a NAT gateway, a little Fargate time). Not applied.

## Scope and safety

- **Authorized targets only.** The lab deploys its own targets; the scanners are confined to `10.30.0.0/24`
  and `*.lab.test` in code, and the target network has no internet route.
- Point this at anything you do not own only with written authorization. The scope settings are not a
  suggestion: the orchestrator drops out-of-scope targets before it sends a packet.
- Showcase results, labeled as such. Not a client engagement.

## Decisions

<!-- gallery:decisions:start -->
- [0001. A Rust orchestrator over known security tools, not a reimplementation](docs/adr/0001-rust-orchestrator-known-tools.md)
- [0002. Scope is enforced in code, before any packet](docs/adr/0002-scope-enforcement.md)
- [0003. One finding per issue, ranked by exploitability](docs/adr/0003-dedupe-and-prioritization.md)
- [0004. Step Functions over Fargate, findings to S3 and RDS, EventBridge to Slack and Jira](docs/adr/0004-aws-architecture.md)
<!-- gallery:decisions:end -->

## Limits

- One Docker host; the lab network stands in for the internet-facing surface.
- ZAP runs passive only in the automated pipeline; active exploitation is the manual pentest. This is the
  usual breadth-vs-depth split: nuclei and passive ZAP for coverage, a human (here scripted) for proof.
- CI is committed but has not run (GitHub Actions billing).
