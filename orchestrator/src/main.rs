//! asm: attack surface monitoring and continuous scanning for the lab's own domains.
//! Stages: discover -> scope check -> ports -> services -> web probe -> nuclei + ZAP -> normalize ->
//! dedupe -> EPSS/KEV priority -> store with new/fixed/reopened diff -> DefectDojo -> report data.
mod intel;
mod model;
mod scope;
mod tools;

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use model::{Finding, Severity};
use scope::Scope;
use serde_json::json;
use sqlx::PgPool;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    #[arg(long, env = "ASM_SCOPE_NETWORKS", default_value = "10.30.0.0/24")]
    scope_networks: String,
    #[arg(long, env = "ASM_SCOPE_DOMAINS", default_value = "lab.test")]
    scope_domains: String,
    #[arg(long, env = "ASM_RESOLVER", default_value = "10.30.0.2")]
    resolver: String,
    #[arg(long, env = "ASM_WORDLIST", default_value = "/app/wordlist.txt")]
    wordlist: String,
    #[arg(long, env = "ASM_ZAP", default_value = "http://10.30.0.40:8080")]
    zap: String,
    #[arg(long, env = "DATABASE_URL")]
    database_url: String,
    #[arg(long, env = "DOJO_URL")]
    dojo_url: Option<String>,
    #[arg(long, env = "DOJO_TOKEN")]
    dojo_token: Option<String>,
    #[arg(long, env = "ASM_OUT", default_value = "/out")]
    out: String,
    /// Hosts that should never be reachable from users (raise priority when they are).
    #[arg(
        long,
        env = "ASM_INTERNAL_HOSTS",
        default_value = "api.lab.test,workshop.lab.test,mail.lab.test,db.lab.test"
    )]
    internal_hosts: String,
    /// ZAP spider budget per web target, minutes (passive scanning follows).
    #[arg(long, env = "ASM_ZAP_SPIDER_MINUTES", default_value_t = 2)]
    zap_spider_minutes: u32,
}

#[derive(Subcommand)]
enum Cmd {
    /// One full run.
    Run,
    /// Run forever on an interval (the Step Functions schedule in the cloud version).
    Schedule {
        #[arg(long, default_value_t = 360)]
        every_minutes: u64,
    },
}

struct Ctx {
    cli: Cli,
    scope: Scope,
    pool: PgPool,
    http: reqwest::Client,
}

async fn discover(c: &Ctx) -> Result<Vec<(String, String)>> {
    let roots: Vec<&String> = c.scope.domains.iter().collect();
    let words = tokio::fs::read_to_string(&c.cli.wordlist).await?;
    let candidates: String = roots
        .iter()
        .flat_map(|d| {
            words
                .lines()
                .filter(|w| !w.trim().is_empty())
                .map(move |w| format!("{}.{d}\n", w.trim()))
        })
        .collect();
    let out = tools::run(
        "dnsx",
        &[
            "-silent",
            "-json",
            "-a",
            "-resp",
            "-r",
            &c.cli.resolver,
            "-t",
            "50",
        ],
        Some(&candidates),
    )
    .await?;
    let mut kept = Vec::new();
    for (name, ip) in tools::parse_dnsx(&out) {
        let ip_ok = ip.parse().map(|ip| c.scope.ip_allowed(ip)).unwrap_or(false);
        if c.scope.name_allowed(&name) && ip_ok {
            kept.push((name, ip));
        } else {
            tracing::warn!(%name, %ip, "out of scope, dropped");
        }
    }
    Ok(kept)
}

async fn run_once(c: &Ctx) -> Result<serde_json::Value> {
    let t0 = Instant::now();
    let run_id: i64 = sqlx::query_scalar("INSERT INTO run DEFAULT VALUES RETURNING id")
        .fetch_one(&c.pool)
        .await?;
    let mut timings = BTreeMap::new();

    // 1. Discovery (DNS brute force against the zone's resolver) and scope.
    let t = Instant::now();
    let hosts = discover(c).await?;
    timings.insert("discover", t.elapsed().as_secs_f64());
    let ips: Vec<String> = hosts
        .iter()
        .map(|(_, ip)| ip.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    tracing::info!(hosts = hosts.len(), ips = ips.len(), "discovered");

    // 2. Ports (connect scan: no raw sockets needed in a container or on Fargate), then service versions.
    let t = Instant::now();
    let naabu = tools::run(
        "naabu",
        &[
            "-silent",
            "-json",
            "-scan-type",
            "c",
            "-top-ports",
            "1000",
            "-rate",
            "2000",
            "-host",
            &ips.join(","),
        ],
        None,
    )
    .await?;
    let open = tools::parse_naabu(&naabu);
    timings.insert("ports", t.elapsed().as_secs_f64());
    let t = Instant::now();
    let mut services = Vec::new();
    for (ip, ports) in &open {
        let plist = ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let out = tools::run(
            "nmap",
            &[
                "-sT",
                "-sV",
                "--version-light",
                "-Pn",
                "-n",
                "-p",
                &plist,
                "-oG",
                "-",
                ip,
            ],
            None,
        )
        .await
        .unwrap_or_default();
        services.extend(tools::parse_nmap_grepable(&out));
    }
    timings.insert("services", t.elapsed().as_secs_f64());
    for (host, ip) in &hosts {
        for (sip, port, svc, ver) in services.iter().filter(|s| &s.0 == ip) {
            let _ = sip;
            sqlx::query("INSERT INTO asset (host, ip, port, service, version) VALUES ($1, $2::inet, $3, $4, $5)
                         ON CONFLICT (host, port) DO UPDATE SET ip = EXCLUDED.ip, service = EXCLUDED.service, version = EXCLUDED.version, last_seen = now()")
                .bind(host).bind(ip).bind(*port as i32).bind(svc).bind(ver).execute(&c.pool).await?;
        }
    }

    // 3. Web probe on every host:port pair (virtual hosts matter: same IP, different names).
    let t = Instant::now();
    let targets: String = hosts
        .iter()
        .flat_map(|(h, ip)| {
            open.get(ip)
                .into_iter()
                .flatten()
                .map(move |p| format!("{h}:{p}\n"))
        })
        .collect();
    let httpx = tools::run(
        "httpx",
        &[
            "-silent",
            "-json",
            "-title",
            "-status-code",
            "-tech-detect",
            "-web-server",
            "-r",
            &c.cli.resolver,
        ],
        Some(&targets),
    )
    .await
    .unwrap_or_default();
    let web = tools::parse_httpx(&httpx);
    timings.insert("probe", t.elapsed().as_secs_f64());
    let urls: Vec<String> = web.iter().map(|w| w.url.clone()).collect();
    tracing::info!(web = urls.len(), "web services");

    // 4. Findings from non-web exposure (anything listening that should not be).
    let mut findings: Vec<Finding> = Vec::new();
    let internal: HashSet<String> = c
        .cli
        .internal_hosts
        .split(',')
        .map(str::to_string)
        .collect();
    for (host, ip) in &hosts {
        for (_, port, svc, ver) in services.iter().filter(|s| &s.0 == ip) {
            if matches!(svc.as_str(), "postgresql" | "mongodb" | "mysql" | "redis") {
                let key = format!("exposed-{svc}");
                findings.push(Finding {
                    fingerprint: model::fingerprint(host, *port, "/", &key, Severity::High),
                    host: host.clone(),
                    port: *port,
                    path: "/".into(),
                    issue_key: key,
                    title: format!("Database port reachable: {svc}"),
                    severity: Severity::High,
                    cvss: 7.5,
                    cves: vec![],
                    cwe: Some(284),
                    sources: vec!["nmap".into()],
                    evidence: format!("{ip}:{port} {svc} {ver}"),
                    remediation: "Allow the database port only from the application subnet; never from user networks.".into(),
                    epss: None,
                    kev: false,
                    priority: None,
                    score: None,
                    instances: 1,
                });
            }
        }
    }

    // 5. Vulnerability scanning: nuclei on every web service, ZAP spider + passive + time-boxed active.
    let t = Instant::now();
    let nuclei = tools::run(
        "nuclei",
        &[
            "-silent",
            "-jsonl",
            "-severity",
            "low,medium,high,critical,info",
            "-etags",
            "dos,fuzz,intrusive",
            "-rl",
            "150",
            "-c",
            "25",
            "-ni",
            "-duc", // templates are pinned in the image; never update at scan time
            "-r",
            "/app/resolvers.txt", // the lab CoreDNS, so *.lab.test resolves
        ],
        Some(&urls.join("\n")),
    )
    .await
    .unwrap_or_default();
    findings.extend(tools::parse_nuclei(&nuclei));
    timings.insert("nuclei", t.elapsed().as_secs_f64());
    // ZAP is best-effort: it must never lose the whole run. One origin per address and port (two
    // hostnames on the same address are the same app), and a fresh ZAP session per target so its
    // in-memory message store cannot grow across targets and exhaust the container.
    let t = Instant::now();
    let host_ip: std::collections::HashMap<&str, &str> = hosts
        .iter()
        .map(|(h, ip)| (h.as_str(), ip.as_str()))
        .collect();
    let mut scanned_origins: HashSet<(String, u16)> = HashSet::new();
    for w in web.iter().filter(|w| w.status_code.unwrap_or(0) < 500) {
        let (h, port, _) = tools::split_url(&w.url);
        if !scanned_origins.insert((
            host_ip.get(h.as_str()).unwrap_or(&h.as_str()).to_string(),
            port,
        )) {
            continue;
        }
        match zap_scan(c, &w.url).await {
            Ok(fs) => findings.extend(fs.into_iter().filter(|f| c.scope.name_allowed(&f.host))),
            Err(e) => tracing::warn!(url = %w.url, error = %e, "zap scan failed, continuing"),
        }
    }
    timings.insert("zap", t.elapsed().as_secs_f64());

    // 6. Merge, enrich, prioritize.
    let raw = findings.len();
    let mut findings: Vec<Finding> = model::dedupe(findings)
        .into_iter()
        .filter(|f| f.severity > Severity::Info || f.issue_key.starts_with("missing-"))
        .collect();
    let cves: Vec<String> = findings
        .iter()
        .flat_map(|f| f.cves.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let intel = intel::Intel::fetch(&c.http, &cves)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "EPSS/KEV unavailable; CVSS only");
            intel::Intel::default()
        });
    intel::apply(&mut findings, &intel, &internal);
    findings.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap());

    // 7. Store with lifecycle: new, still open, fixed (not seen this run), reopened.
    let mut new = 0;
    let mut reopened = 0;
    for f in &findings {
        let prev: Option<String> =
            sqlx::query_scalar("SELECT status FROM finding WHERE fingerprint = $1")
                .bind(&f.fingerprint)
                .fetch_optional(&c.pool)
                .await?;
        match prev.as_deref() {
            None => new += 1,
            Some("fixed") => reopened += 1,
            _ => {}
        }
        sqlx::query(
            "INSERT INTO finding (fingerprint, host, port, path, issue_key, title, severity, cvss, cves, cwe, sources, evidence, remediation, epss, kev, priority, score, last_run)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
             ON CONFLICT (fingerprint) DO UPDATE SET title = EXCLUDED.title, severity = EXCLUDED.severity, cvss = EXCLUDED.cvss, cves = EXCLUDED.cves,
               sources = EXCLUDED.sources, evidence = EXCLUDED.evidence, epss = EXCLUDED.epss, kev = EXCLUDED.kev, priority = EXCLUDED.priority,
               score = EXCLUDED.score, last_seen = now(), last_run = EXCLUDED.last_run,
               reopened = finding.reopened + CASE WHEN finding.status = 'fixed' THEN 1 ELSE 0 END, status = 'open'",
        )
        .bind(&f.fingerprint).bind(&f.host).bind(f.port as i32).bind(&f.path).bind(&f.issue_key).bind(&f.title)
        .bind(serde_json::to_value(f.severity)?.as_str().unwrap_or("info")).bind(f.cvss).bind(&f.cves).bind(f.cwe.map(|x| x as i32))
        .bind(&f.sources).bind(&f.evidence).bind(&f.remediation).bind(f.epss).bind(f.kev).bind(&f.priority).bind(f.score).bind(run_id)
        .execute(&c.pool).await?;
    }
    let fixed =
        sqlx::query("UPDATE finding SET status = 'fixed' WHERE status = 'open' AND last_run < $1")
            .bind(run_id)
            .execute(&c.pool)
            .await?
            .rows_affected();

    // 8. Ticketing: DefectDojo (reimport keeps one test per engagement and closes what disappeared).
    let dojo = match (&c.cli.dojo_url, &c.cli.dojo_token) {
        (Some(u), Some(t)) => dojo_import(c, u, t, &findings)
            .await
            .map_err(|e| e.to_string()),
        _ => Err("not configured".into()),
    };

    let by_priority: BTreeMap<String, usize> = findings.iter().fold(BTreeMap::new(), |mut m, f| {
        *m.entry(f.priority.clone().unwrap_or_default()).or_default() += 1;
        m
    });
    let stats = json!({
        "run": run_id, "seconds": t0.elapsed().as_secs_f64(), "stage_seconds": timings,
        "hosts": hosts.len(), "ips": ips.len(), "open_ports": open.values().map(Vec::len).sum::<usize>(), "web_services": urls.len(),
        "raw_findings": raw, "findings": findings.len(), "by_priority": by_priority,
        "new": new, "fixed": fixed, "reopened": reopened, "kev": findings.iter().filter(|f| f.kev).count(),
        "dojo": match &dojo { Ok(v) => v.clone(), Err(e) => json!({"error": e}) },
    });
    sqlx::query("UPDATE run SET finished_at = now(), stats = $2 WHERE id = $1")
        .bind(run_id)
        .bind(&stats)
        .execute(&c.pool)
        .await?;

    // 9. Report data for the PDF.
    tokio::fs::create_dir_all(&c.cli.out).await?;
    let assets: Vec<serde_json::Value> = web.iter().map(|w| json!({"url": w.url, "title": w.title, "status": w.status_code, "tech": w.tech, "server": w.webserver})).collect();
    let report = json!({"generated": chrono::Utc::now(), "stats": stats, "hosts": hosts, "services": services, "web": assets, "findings": findings});
    tokio::fs::write(
        format!("{}/run-{run_id}.json", c.cli.out),
        serde_json::to_vec_pretty(&report)?,
    )
    .await?;
    tokio::fs::write(
        format!("{}/latest.json", c.cli.out),
        serde_json::to_vec_pretty(&report)?,
    )
    .await?;
    Ok(stats)
}

async fn zap_get(c: &Ctx, path: &str, q: &[(&str, &str)]) -> Result<serde_json::Value> {
    Ok(c.http
        .get(format!("{}{path}", c.cli.zap))
        .query(q)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}

/// Scan one target and return its findings. A fresh ZAP session first, so the previous target's
/// messages are freed and the in-memory store cannot grow across targets and exhaust the container.
/// Spider (bounded), let the passive scanner drain, then read this session's alerts. Passive only:
/// active scanning crAPI and Juice Shop builds a session large enough to OOM ZAP, so active attacks
/// are left to the manual pentest (scripts/manual_tests.py). Passive scanning still finds missing
/// headers, insecure cookies, information disclosure and CSP/CORS issues, merged with nuclei's findings.
async fn zap_scan(c: &Ctx, url: &str) -> Result<Vec<Finding>> {
    zap_get(c, "/JSON/core/action/newSession/", &[("overwrite", "true")]).await?;
    zap_get(
        c,
        "/JSON/spider/action/setOptionMaxDuration/",
        &[("Integer", &c.cli.zap_spider_minutes.to_string())],
    )
    .await?;
    let id = zap_get(
        c,
        "/JSON/spider/action/scan/",
        &[("url", url), ("maxChildren", "25")],
    )
    .await?["scan"]
        .as_str()
        .unwrap_or("0")
        .to_string();
    wait_spider(c, &id, c.cli.zap_spider_minutes as u64 * 60 + 30).await?;
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let left = zap_get(c, "/JSON/pscan/view/recordsToScan/", &[]).await?["recordsToScan"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        if left == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    // This session's alerts, paged so one response never carries thousands.
    let mut out = Vec::new();
    let mut start = 0u32;
    loop {
        let page = zap_get(
            c,
            "/JSON/core/view/alerts/",
            &[
                ("baseurl", url),
                ("start", &start.to_string()),
                ("count", "500"),
            ],
        )
        .await?;
        let got = page["alerts"].as_array().map(Vec::len).unwrap_or(0);
        out.extend(tools::parse_zap(&page.to_string()));
        if got < 500 {
            break;
        }
        start += 500;
    }
    Ok(out)
}

/// Polls the spider to completion or the budget, then stops it.
async fn wait_spider(c: &Ctx, id: &str, max_secs: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(max_secs);
    let mut done = false;
    while Instant::now() < deadline {
        let v = zap_get(c, "/JSON/spider/view/status/", &[("scanId", id)]).await?;
        if v["status"]
            .as_str()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0)
            >= 100
        {
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    if !done {
        zap_get(c, "/JSON/spider/action/stop/", &[("scanId", id)])
            .await
            .ok();
    }
    Ok(())
}

async fn dojo_import(
    c: &Ctx,
    base: &str,
    token: &str,
    findings: &[Finding],
) -> Result<serde_json::Value> {
    let generic = json!({"findings": findings.iter().map(|f| json!({
        "title": f.title,
        "severity": match f.severity { Severity::Critical => "Critical", Severity::High => "High", Severity::Medium => "Medium", Severity::Low => "Low", Severity::Info => "Info" },
        "description": format!("{}\n\nSeen on {} URL(s). Priority {} (score {}). Sources: {}. EPSS: {}. CISA KEV: {}.", f.evidence, f.instances, f.priority.clone().unwrap_or_default(), f.score.unwrap_or(0.0), f.sources.join(", "), f.epss.map(|e| format!("{e:.3}")).unwrap_or("n/a".into()), f.kev),
        "mitigation": f.remediation,
        "cwe": f.cwe.unwrap_or(0),
        "cve": f.cves.first(),
        "cvssv3_score": f.cvss,
        "unique_id_from_tool": f.fingerprint,
        "vuln_id_from_tool": f.issue_key,
        "endpoints": [format!("http://{}:{}{}", f.host, f.port, f.path)],
    })).collect::<Vec<_>>()});
    let form = reqwest::multipart::Form::new()
        .text("scan_type", "Generic Findings Import")
        .text("product_type_name", "Lab")
        .text("product_name", "lab.test attack surface")
        .text("engagement_name", "Continuous scanning")
        .text("test_title", "asm")
        .text("auto_create_context", "true")
        .text("close_old_findings", "true")
        .text("deduplication_on_engagement", "true")
        .part(
            "file",
            reqwest::multipart::Part::bytes(serde_json::to_vec(&generic)?)
                .file_name("asm.json")
                .mime_str("application/json")?,
        );
    let r = c
        .http
        .post(format!("{base}/api/v2/reimport-scan/"))
        .header("Authorization", format!("Token {token}"))
        .multipart(form)
        .send()
        .await?;
    let status = r.status();
    let body: serde_json::Value = r.json().await.unwrap_or(json!({}));
    if !status.is_success() {
        anyhow::bail!("DefectDojo {status}: {body}");
    }
    Ok(json!({"test": body["test"], "statistics": body["statistics"]["after"]}))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .init();
    let cli = Cli::parse();
    let scope = Scope::parse(&cli.scope_networks, &cli.scope_domains)?;
    let pool = PgPool::connect(&cli.database_url)
        .await
        .context("database")?;
    sqlx::migrate!().run(&pool).await?;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let every = match cli.cmd {
        Cmd::Run => None,
        Cmd::Schedule { every_minutes } => Some(every_minutes),
    };
    let c = Ctx {
        cli,
        scope,
        pool,
        http,
    };
    loop {
        let stats = run_once(&c).await?;
        println!("{}", serde_json::to_string_pretty(&stats)?);
        match every {
            None => return Ok(()),
            Some(m) => tokio::time::sleep(Duration::from_secs(m * 60)).await,
        }
    }
}
