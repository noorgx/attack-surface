//! Workers: each known tool runs as a subprocess (an ECS task in the cloud version) and its output is
//! parsed into assets or findings. Parsers are pure and tested on tool-shaped fixtures.
use std::collections::BTreeMap;
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::model::{Finding, Severity, canonical_issue, fingerprint};

/// Runs a tool with optional stdin; non-zero exit with no output is an error, otherwise output is kept
/// (several tools exit non-zero when they find something).
pub async fn run(bin: &str, args: &[&str], stdin: Option<&str>) -> Result<String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("start {bin}"))?;
    if let Some(input) = stdin {
        let mut s = child.stdin.take().context("stdin")?;
        s.write_all(input.as_bytes()).await?;
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().await?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if !out.status.success() && stdout.trim().is_empty() {
        bail!(
            "{bin} failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .last()
                .unwrap_or("")
        );
    }
    Ok(stdout)
}

/// dnsx -json: name -> A records.
pub fn parse_dnsx(out: &str) -> Vec<(String, String)> {
    out.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .flat_map(|v| {
            let host = v["host"].as_str().unwrap_or("").to_string();
            v["a"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter_map(move |ip| ip.as_str().map(|ip| (host.clone(), ip.to_string())))
        })
        .collect()
}

/// naabu -json: ip -> open ports.
pub fn parse_naabu(out: &str) -> BTreeMap<String, Vec<u16>> {
    let mut m: BTreeMap<String, Vec<u16>> = BTreeMap::new();
    for v in out
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
    {
        if let (Some(ip), Some(port)) = (v["ip"].as_str(), v["port"].as_u64()) {
            let e = m.entry(ip.to_string()).or_default();
            if !e.contains(&(port as u16)) {
                e.push(port as u16);
            }
        }
    }
    m
}

/// nmap -sV -oG -: (ip, port, service, version).
pub fn parse_nmap_grepable(out: &str) -> Vec<(String, u16, String, String)> {
    let mut v = Vec::new();
    for line in out
        .lines()
        .filter(|l| l.starts_with("Host:") && l.contains("Ports:"))
    {
        let ip = line.split_whitespace().nth(1).unwrap_or("").to_string();
        let ports = line
            .split("Ports:")
            .nth(1)
            .unwrap_or("")
            .split('\t')
            .next()
            .unwrap_or("");
        for p in ports.split(',') {
            let f: Vec<&str> = p.trim().split('/').collect();
            if f.len() >= 7 && f[1] == "open" {
                v.push((
                    ip.clone(),
                    f[0].parse().unwrap_or(0),
                    f[4].to_string(),
                    f[6].to_string(),
                ));
            }
        }
    }
    v
}

#[derive(Deserialize, Debug, Clone)]
pub struct HttpService {
    pub url: String,
    pub title: Option<String>,
    pub status_code: Option<u16>,
    pub tech: Option<Vec<String>>,
    pub webserver: Option<String>,
}

pub fn parse_httpx(out: &str) -> Vec<HttpService> {
    out.lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

pub fn split_url(u: &str) -> (String, u16, String) {
    let scheme_https = u.starts_with("https://");
    let rest = u.split("://").nth(1).unwrap_or(u);
    let (authority, path) = rest
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .unwrap_or((rest, "/".into()));
    let (host, port) = authority
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse().ok().map(|p| (h.to_string(), p)))
        .unwrap_or((authority.to_string(), if scheme_https { 443 } else { 80 }));
    (host, port, path)
}

/// nuclei -jsonl.
pub fn parse_nuclei(out: &str) -> Vec<Finding> {
    out.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| {
            let url = v["matched-at"]
                .as_str()
                .or(v["url"].as_str())
                .unwrap_or("")
                .to_string();
            let (host, port, path) = split_url(&url);
            let info = &v["info"];
            let sev = Severity::parse(info["severity"].as_str().unwrap_or("info"));
            let tid = v["template-id"].as_str().unwrap_or("unknown");
            let raw_key = match v["matcher-name"].as_str() {
                Some(m) => format!("{tid}:{m}"),
                None => tid.to_string(),
            };
            let key = canonical_issue(&raw_key);
            let cves: Vec<String> = info["classification"]["cve-id"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .filter_map(|c| c.as_str().map(|s| s.to_uppercase()))
                .collect();
            Finding {
                fingerprint: fingerprint(&host, port, &path, &key, sev),
                host,
                port,
                path,
                issue_key: key,
                title: info["name"].as_str().unwrap_or(tid).to_string(),
                severity: sev,
                cvss: info["classification"]["cvss-score"]
                    .as_f64()
                    .unwrap_or(sev.default_cvss()),
                cves,
                cwe: info["classification"]["cwe-id"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|c| c.as_str())
                    .and_then(|c| c.to_lowercase().trim_start_matches("cwe-").parse().ok()),
                sources: vec!["nuclei".into()],
                evidence: v["extracted-results"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("matched at {url}")),
                remediation: info["remediation"].as_str().unwrap_or("").to_string(),
                epss: None,
                kev: false,
                priority: None,
                score: None,
                instances: 1,
            }
        })
        .collect()
}

/// ZAP /JSON/core/view/alerts.
pub fn parse_zap(out: &str) -> Vec<Finding> {
    let v: Value = serde_json::from_str(out).unwrap_or(Value::Null);
    v["alerts"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            let url = a["url"].as_str().unwrap_or("").to_string();
            let (host, port, path) = split_url(&url);
            let sev = Severity::parse(a["risk"].as_str().unwrap_or("Informational"));
            let name = a["alert"]
                .as_str()
                .or(a["name"].as_str())
                .unwrap_or("ZAP alert")
                .to_string();
            let key = canonical_issue(&name);
            let param = a["param"].as_str().unwrap_or("");
            let fp_path = if param.is_empty() {
                path.clone()
            } else {
                format!("{path}#{param}")
            };
            Finding {
                fingerprint: fingerprint(&host, port, &fp_path, &key, sev),
                host,
                port,
                path,
                issue_key: key,
                title: name,
                severity: sev,
                cvss: sev.default_cvss(),
                cves: vec![],
                cwe: a["cweid"]
                    .as_str()
                    .and_then(|c| c.parse().ok())
                    .filter(|c: &u32| *c > 0),
                sources: vec!["zap".into()],
                evidence: [
                    a["param"].as_str(),
                    a["attack"].as_str(),
                    a["evidence"].as_str(),
                ]
                .into_iter()
                .flatten()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" | "),
                remediation: a["solution"].as_str().unwrap_or("").to_string(),
                epss: None,
                kev: false,
                priority: None,
                score: None,
                instances: 1,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnsx_and_naabu() {
        let d = parse_dnsx(
            r#"{"host":"shop.lab.test","a":["10.30.0.30"],"status_code":"NOERROR"}
{"host":"api.lab.test","a":["10.30.0.21"]}"#,
        );
        assert_eq!(
            d,
            vec![
                ("shop.lab.test".into(), "10.30.0.30".into()),
                ("api.lab.test".into(), "10.30.0.21".into())
            ]
        );
        let n = parse_naabu(
            r#"{"ip":"10.30.0.30","port":3000}
{"ip":"10.30.0.30","port":3000}
{"ip":"10.30.0.24","port":5432}"#,
        );
        assert_eq!(n["10.30.0.30"], vec![3000]);
        assert_eq!(n["10.30.0.24"], vec![5432]);
    }

    #[test]
    fn nmap_grepable() {
        let out = "Host: 10.30.0.24 ()\tPorts: 5432/open/tcp//postgresql//PostgreSQL DB 14.11/, 22/closed/tcp//ssh///\tIgnored State: closed (998)";
        assert_eq!(
            parse_nmap_grepable(out),
            vec![(
                "10.30.0.24".into(),
                5432,
                "postgresql".into(),
                "PostgreSQL DB 14.11".into()
            )]
        );
    }

    #[test]
    fn nuclei_and_zap_findings() {
        let n = parse_nuclei(
            r#"{"template-id":"http-missing-security-headers","matcher-name":"content-security-policy","info":{"name":"HTTP Missing Security Headers","severity":"info"},"matched-at":"http://shop.lab.test:3000/"}
{"template-id":"CVE-2021-44228","info":{"name":"Log4Shell","severity":"critical","classification":{"cve-id":["cve-2021-44228"],"cvss-score":10.0,"cwe-id":["cwe-502"]}},"matched-at":"http://api.lab.test:8080/login"}"#,
        );
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].issue_key, "missing-csp");
        assert_eq!((n[0].host.as_str(), n[0].port), ("shop.lab.test", 3000));
        assert_eq!(n[1].cves, vec!["CVE-2021-44228".to_string()]);
        assert_eq!((n[1].cvss, n[1].cwe), (10.0, Some(502)));
        let z = parse_zap(
            r#"{"alerts":[{"alert":"SQL Injection - SQLite","risk":"High","url":"http://shop.lab.test:3000/rest/products/search?q=x","param":"q","attack":"'(","evidence":"SQLITE_ERROR","cweid":"89","solution":"Use prepared statements"}]}"#,
        );
        assert_eq!(
            (z[0].issue_key.as_str(), z[0].severity, z[0].cwe),
            ("sqli", Severity::High, Some(89))
        );
        assert_eq!(z[0].path, "/rest/products/search?q=x");
    }
}
