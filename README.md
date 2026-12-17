# Attack surface and continuous pentest platform

Showcase project. A Rust engine discovers, scans and tracks the exposed surface of a set of targets this
project deploys itself (OWASP Juice Shop and OWASP crAPI), merges and ranks the findings, files them in
DefectDojo, and produces a pentest-style PDF. A manual pentest confirms the critical issues with live
evidence. Everything runs against an isolated lab network; nothing scans anything outside it.

![Report cover](docs/screenshots/03-report-p1.png)

## Results

| What | Result |
|---|---|
| Discovery and scanning (one full run) | 8 hostnames on 7 addresses, 7 open ports, 6 web services |
| Manual pentest, confirmed with live exploit evidence | **3 issues: 2 critical, 1 high** |
| Automated findings, merged and ranked | see run stats below |
| Scope enforcement | every hostname and resolved IP checked before a packet; out-of-scope targets dropped |
| Prioritization | CVSS + FIRST EPSS + CISA KEV + exposure weight, into P1-P4 |
| Lifecycle | findings tracked new / open / fixed / reopened across runs; same model pushed to DefectDojo |
| Tests | 7 Rust unit tests (scope, dedupe, prioritization, 6 tool parsers), clippy clean; Terraform validates |

### Manual findings (the headline results)

| Finding | Severity | Target | Evidence |
|---|---|---|---|
| JWT signed with a guessable secret allows admin impersonation | Critical | crAPI identity | forged admin token accepted (HTTP 200) |
| SQL injection in login bypasses authentication | Critical | Juice Shop | `' OR 1=1--` logs in as the admin |
| Any user can read other customers' baskets (BOLA) | High | Juice Shop | read baskets of 3 other UserIds |

Each is reproduced end to end by `scripts/manual_tests.py`, which runs the exploit and records the real
response. These are documented teaching vulnerabilities in the two targets; running them here is in scope
because the project deploys the targets.

## What testing found (in the platform itself)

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

## Pipeline

```
discover (dnsx)  ->  scope check  ->  ports (naabu)  ->  services (Nmap)  ->  web probe (httpx)
  ->  nuclei + ZAP (spider + passive)  ->  normalize to one finding model
  ->  dedupe across tools  ->  EPSS + KEV + exposure -> P1-P4  ->  store (new/fixed/reopened)
  ->  DefectDojo reimport  ->  report data (PDF via Typst)
```

- **Scope** (`orchestrator/src/scope.rs`): hostname suffix check before resolution, IP-in-network check before any packet. Unit-tested.
- **Dedupe** (`model.rs`): a fingerprint over asset + tool-neutral issue key; nuclei and ZAP reporting the same missing header merge into one finding with two sources.
- **Prioritization** (`intel.rs`): CVSS base, EPSS for likelihood, KEV for active exploitation, plus weight for services that should not be reachable.

## Architecture

![Containers](docs/diagrams/2-containers.png)

| | |
|---|---|
| ![Context](docs/diagrams/1-context.png) | ![Deployment](docs/diagrams/3-deployment.png) |
| ![Data flow](docs/diagrams/4-data-flow.png) | ![Sequence](docs/diagrams/5-sequence.png) |
| ![Use cases](docs/diagrams/6-use-cases.png) | ![Modules](docs/diagrams/7-modules.png) |
| ![Data model](docs/diagrams/8-data-model.png) | ![State machines](docs/diagrams/9-state-machines.png) |

![DefectDojo](docs/screenshots/report-2.png)

Decisions in `docs/adr/`: a Rust orchestrator over known tools, scope enforced in code, dedupe and prioritization, the AWS architecture.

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

## Limits

- One Docker host; the lab network stands in for the internet-facing surface.
- ZAP runs passive only in the automated pipeline; active exploitation is the manual pentest. This is the
  usual breadth-vs-depth split: nuclei and passive ZAP for coverage, a human (here scripted) for proof.
- CI is committed but has not run (GitHub Actions billing).
