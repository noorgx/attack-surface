//! One finding model for every tool. The fingerprint decides what counts as "the same issue": the asset
//! (host and port, plus the path for Medium and above) and a tool-neutral issue key, so nuclei and ZAP
//! reports of the same missing header merge into one finding with two sources, and a low-risk page issue
//! seen on 96 URLs is one finding with 96 instances, not 96 findings.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "critical" => Self::Critical,
            "high" => Self::High,
            "medium" | "moderate" => Self::Medium,
            "low" => Self::Low,
            _ => Self::Info,
        }
    }
    /// Fallback CVSS when a source gives none: the middle of each CVSS 3.1 band.
    pub fn default_cvss(self) -> f64 {
        match self {
            Self::Critical => 9.5,
            Self::High => 7.9,
            Self::Medium => 5.5,
            Self::Low => 2.5,
            Self::Info => 0.0,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Finding {
    pub fingerprint: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub issue_key: String,
    pub title: String,
    pub severity: Severity,
    pub cvss: f64,
    pub cves: Vec<String>,
    pub cwe: Option<u32>,
    pub sources: Vec<String>,
    pub evidence: String,
    pub remediation: String,
    pub epss: Option<f64>,
    pub kev: bool,
    pub priority: Option<String>,
    pub score: Option<f64>,
    /// How many raw results (URLs, parameters, tools) merged into this finding.
    #[serde(default = "one")]
    pub instances: u32,
}

fn one() -> u32 {
    1
}

/// Issue keys shared across tools for the same weakness.
pub fn canonical_issue(raw: &str) -> String {
    let k = raw.to_lowercase();
    let pairs = [
        ("content-security-policy", "missing-csp"),
        ("csp", "missing-csp"),
        ("strict-transport-security", "missing-hsts"),
        ("x-frame-options", "missing-x-frame-options"),
        ("anti-clickjacking", "missing-x-frame-options"),
        ("x-content-type-options", "missing-x-content-type-options"),
        ("cors", "permissive-cors"),
        ("cross-domain misconfiguration", "permissive-cors"),
        ("sql injection", "sqli"),
        ("sqli", "sqli"),
    ];
    for (needle, key) in pairs {
        if k.contains(needle) {
            return key.to_string();
        }
    }
    k.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

/// Header and transport issues, and anything Low or Info, are one finding per origin (their URLs become
/// instances); Medium and above stay per path, where the exact endpoint matters for the fix.
pub fn fingerprint(host: &str, port: u16, path: &str, issue_key: &str, severity: Severity) -> String {
    let origin_wide =
        issue_key.starts_with("missing-") || issue_key == "permissive-cors" || severity <= Severity::Low;
    let p = if origin_wide {
        "*"
    } else {
        path.split('?').next().unwrap_or(path)
    };
    let mut h = Sha256::new();
    h.update(format!("{}|{port}|{p}|{issue_key}", host.to_lowercase()));
    hex::encode(&h.finalize()[..12])
}

/// Merges findings with the same fingerprint: highest severity and CVSS win, sources and CVEs are unioned.
pub fn dedupe(mut all: Vec<Finding>) -> Vec<Finding> {
    all.sort_by(|a, b| a.fingerprint.cmp(&b.fingerprint));
    let mut out: Vec<Finding> = Vec::new();
    for f in all {
        match out.last_mut() {
            Some(last) if last.fingerprint == f.fingerprint => {
                last.instances += f.instances;
                if f.severity > last.severity {
                    last.severity = f.severity;
                    last.title = f.title;
                }
                last.cvss = last.cvss.max(f.cvss);
                for s in f.sources {
                    if !last.sources.contains(&s) {
                        last.sources.push(s);
                    }
                }
                for c in f.cves {
                    if !last.cves.contains(&c) {
                        last.cves.push(c);
                    }
                }
            }
            _ => out.push(f),
        }
    }
    out
}

#[cfg(test)]
pub fn sample(host: &str, path: &str, raw_issue: &str, sev: Severity, source: &str) -> Finding {
    let key = canonical_issue(raw_issue);
    Finding {
        fingerprint: fingerprint(host, 80, path, &key, sev),
        host: host.into(),
        port: 80,
        path: path.into(),
        issue_key: key,
        title: raw_issue.into(),
        severity: sev,
        cvss: sev.default_cvss(),
        cves: vec![],
        cwe: None,
        sources: vec![source.into()],
        evidence: String::new(),
        remediation: String::new(),
        epss: None,
        kev: false,
        priority: None,
        score: None,
        instances: 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_header_issue_from_two_tools_merges() {
        let a = sample(
            "shop.lab.test",
            "/",
            "Content Security Policy (CSP) Header Not Set",
            Severity::Medium,
            "zap",
        );
        let b = sample(
            "shop.lab.test",
            "/login",
            "http-missing-security-headers:content-security-policy",
            Severity::Info,
            "nuclei",
        );
        let c = sample(
            "shop.lab.test",
            "/rest/products/search",
            "SQL Injection",
            Severity::High,
            "zap",
        );
        let out = dedupe(vec![a, b, c]);
        assert_eq!(out.len(), 2);
        let csp = out.iter().find(|f| f.issue_key == "missing-csp").unwrap();
        assert_eq!(csp.sources.len(), 2);
        assert_eq!(csp.severity, Severity::Medium);
    }

    #[test]
    fn path_specific_issues_stay_apart() {
        let a = sample(
            "shop.lab.test",
            "/a?x=1",
            "SQL Injection",
            Severity::High,
            "zap",
        );
        let b = sample(
            "shop.lab.test",
            "/b",
            "SQL Injection",
            Severity::High,
            "zap",
        );
        let c = sample(
            "shop.lab.test",
            "/a?y=2",
            "SQL Injection",
            Severity::High,
            "nuclei",
        );
        assert_eq!(dedupe(vec![a, b, c]).len(), 2);
    }

    #[test]
    fn low_risk_page_issues_merge_per_origin_with_instances() {
        let a = sample("cars.lab.test", "/a", "Timestamp Disclosure - Unix", Severity::Low, "zap");
        let b = sample("cars.lab.test", "/b", "Timestamp Disclosure - Unix", Severity::Low, "zap");
        let merged = dedupe(vec![a, b]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].instances, 2);
    }

    #[test]
    fn medium_and_above_stay_per_path() {
        let a = sample("cars.lab.test", "/login", "SQL Injection", Severity::High, "zap");
        let b = sample("cars.lab.test", "/search", "SQL Injection", Severity::High, "zap");
        assert_eq!(dedupe(vec![a, b]).len(), 2);
    }
}

