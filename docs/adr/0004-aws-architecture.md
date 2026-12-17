# 0004. Step Functions over Fargate, findings to S3 and RDS, EventBridge to Slack and Jira

Date: 2026-12-17. Status: accepted.

## Decision
- **Orchestration:** Step Functions runs the scan stages as ECS Fargate tasks on a schedule. Scanning is bursty; Fargate costs nothing between runs and scales per stage.
- **Storage:** results in S3 (KMS encrypted, private), findings in RDS Postgres; Athena over the S3 data for the OCSF-style history.
- **Alerting:** EventBridge routes P1 and P2 findings to Slack and Jira; lower priorities stay in the dashboard.
- **Network:** scanners run in private subnets, egress through a NAT gateway only; the database is reachable only from the worker security group.

## Why not always-on
A continuous scanner is idle most of the time. A long-lived cluster would bill around the clock for bursts of work. Fargate tasks started by Step Functions match the cost to the work.

## Cost
About USD 120/month at a 6-hour cadence: RDS db.t4g.small, a NAT gateway (the largest line), and a few Fargate task-hours a day. Not applied (needs an AWS account).
