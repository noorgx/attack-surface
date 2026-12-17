//! Prioritization. CVSS says how bad, EPSS how likely to be exploited in the next 30 days, CISA KEV
//! whether it is exploited right now. Exposure adds weight for assets that should not be reachable.
use std::collections::{HashMap, HashSet};

use anyhow::Result;
use serde::Deserialize;

use crate::model::Finding;

#[derive(Default)]
pub struct Intel {
    pub epss: HashMap<String, f64>,
    pub kev: HashSet<String>,
}

#[derive(Deserialize)]
struct EpssResp {
    data: Vec<EpssRow>,
}
#[derive(Deserialize)]
struct EpssRow {
    cve: String,
    epss: String,
}
#[derive(Deserialize)]
struct Kev {
    vulnerabilities: Vec<KevRow>,
}
#[derive(Deserialize)]
struct KevRow {
    // CISA spells it cveID; camelCase would expect cveId, which failed every decode, so KEV never loaded.
    #[serde(rename = "cveID")]
    cve_id: String,
}

impl Intel {
    /// FIRST EPSS API (batched) and the CISA KEV catalog: public data, no keys.
    pub async fn fetch(http: &reqwest::Client, cves: &[String]) -> Result<Self> {
        let mut out = Intel::default();
        let kev: Kev = http.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json").send().await?.json().await?;
        out.kev = kev.vulnerabilities.into_iter().map(|v| v.cve_id).collect();
        for chunk in cves.chunks(80) {
            let r: EpssResp = http
                .get("https://api.first.org/data/v1/epss")
                .query(&[("cve", chunk.join(","))])
                .send()
                .await?
                .json()
                .await?;
            for row in r.data {
                out.epss.insert(row.cve, row.epss.parse().unwrap_or(0.0));
            }
        }
        Ok(out)
    }
}

/// 0-100. CVSS sets the base (up to 60), EPSS adds up to 25, KEV adds 15, exposure of a non-public
/// service (database, mail UI, internal API) adds 10. P1 >= 70, P2 >= 45, P3 >= 20, else P4.
pub fn score(
    f: &Finding,
    epss: Option<f64>,
    kev: bool,
    exposed_internal: bool,
) -> (f64, &'static str) {
    let s = (f.cvss / 10.0) * 60.0
        + epss.unwrap_or(0.0) * 25.0
        + if kev { 15.0 } else { 0.0 }
        + if exposed_internal { 10.0 } else { 0.0 };
    let s = s.min(100.0);
    let p = if s >= 70.0 {
        "P1"
    } else if s >= 45.0 {
        "P2"
    } else if s >= 20.0 {
        "P3"
    } else {
        "P4"
    };
    (s, p)
}

pub fn apply(findings: &mut [Finding], intel: &Intel, internal_hosts: &HashSet<String>) {
    for f in findings.iter_mut() {
        let epss = f
            .cves
            .iter()
            .filter_map(|c| intel.epss.get(c))
            .cloned()
            .fold(None, |m: Option<f64>, e| Some(m.map_or(e, |m| m.max(e))));
        let kev = f.cves.iter().any(|c| intel.kev.contains(c));
        let (s, p) = score(f, epss, kev, internal_hosts.contains(&f.host));
        f.epss = epss;
        f.kev = kev;
        f.score = Some((s * 10.0).round() / 10.0);
        f.priority = Some(p.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Severity, sample};

    #[test]
    fn kev_and_epss_raise_priority() {
        let mut f = sample(
            "api.lab.test",
            "/",
            "CVE-2021-44228",
            Severity::Critical,
            "nuclei",
        );
        f.cves = vec!["CVE-2021-44228".into()];
        assert_eq!(score(&f, Some(0.97), true, false).1, "P1");
        let low = sample("shop.lab.test", "/", "missing csp", Severity::Medium, "zap");
        assert_eq!(score(&low, None, false, false).1, "P3"); // 5.5 -> 33
        assert_eq!(score(&low, None, false, true).1, "P3"); // 43, still under P2
        let high = sample(
            "db.lab.test",
            "/",
            "exposed postgres",
            Severity::High,
            "nmap",
        );
        assert_eq!(score(&high, None, false, true).1, "P2"); // 47.4 + 10
    }

    #[test]
    fn decodes_the_cisa_kev_shape() {
        let kev: Kev = serde_json::from_str(
            r#"{"title":"CISA Catalog","count":1,"vulnerabilities":[{"cveID":"CVE-2021-44228","vendorProject":"Apache"}]}"#,
        )
        .unwrap();
        assert_eq!(kev.vulnerabilities[0].cve_id, "CVE-2021-44228");
    }
}
