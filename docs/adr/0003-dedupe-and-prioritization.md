# 0003. One finding per issue, ranked by exploitability

Date: 2026-12-17. Status: accepted.

## Deduplication
A finding's identity is a fingerprint over the asset and a tool-neutral issue key (`model.rs`). Header and transport issues apply to the whole origin; everything else is per path, so `/a?x=1` and `/b` are different SQLi findings but the same missing-CSP header from nuclei and ZAP merges into one finding with two sources. The highest severity and CVSS win; sources and CVEs are unioned.

## Prioritization
Score out of 100: CVSS sets the base (up to 60), FIRST EPSS adds up to 25 (chance of exploitation in 30 days), CISA KEV adds 15 (exploited in the wild now), and a service that should not be reachable adds 10. P1 >= 70, P2 >= 45, P3 >= 20, else P4. This puts a KEV-listed, high-EPSS CVE on an exposed host above a high-CVSS issue nobody is exploiting.

## Lifecycle
Each finding carries status, first/last seen and a reopened counter. A run marks anything not seen this time as fixed; if it comes back, it reopens. DefectDojo reimport mirrors the same lifecycle for ticketing.
