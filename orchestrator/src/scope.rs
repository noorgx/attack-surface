//! Scope enforcement. Every target is checked twice: the name against allowed domain suffixes before
//! resolution, and every resolved address against allowed networks before any packet is sent.
//! Out-of-scope targets are dropped and logged, never scanned.
use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Debug)]
pub struct Scope {
    pub networks: Vec<IpNet>,
    pub domains: Vec<String>,
}

impl Scope {
    pub fn parse(networks: &str, domains: &str) -> anyhow::Result<Self> {
        Ok(Self {
            networks: networks
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::parse)
                .collect::<Result<_, _>>()?,
            domains: domains
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|d| d.trim().trim_start_matches('.').to_lowercase())
                .collect(),
        })
    }

    pub fn ip_allowed(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|n| n.contains(&ip))
    }

    /// The name itself or a subdomain of an allowed domain. "evil-lab.test" does not match "lab.test".
    pub fn name_allowed(&self, name: &str) -> bool {
        let n = name.trim_end_matches('.').to_lowercase();
        self.domains
            .iter()
            .any(|d| n == *d || n.ends_with(&format!(".{d}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_ips() {
        let s = Scope::parse("10.30.0.0/24", "lab.test").unwrap();
        assert!(
            s.name_allowed("shop.lab.test")
                && s.name_allowed("lab.test")
                && s.name_allowed("SHOP.LAB.TEST.")
        );
        assert!(
            !s.name_allowed("evil-lab.test")
                && !s.name_allowed("lab.test.attacker.com")
                && !s.name_allowed("example.com")
        );
        assert!(s.ip_allowed("10.30.0.30".parse().unwrap()));
        assert!(
            !s.ip_allowed("10.30.1.1".parse().unwrap())
                && !s.ip_allowed("8.8.8.8".parse().unwrap())
        );
    }
}
