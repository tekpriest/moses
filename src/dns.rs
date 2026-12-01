use std::{
    collections::BTreeSet,
    net::{IpAddr, ToSocketAddrs},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::domain::DomainPattern;

#[cfg(target_os = "macos")]
mod macos;
pub mod pushed;
pub mod scoped;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolutionPlan {
    QueryExact(String),
    ObserveWildcard(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainResolution {
    pub domain: String,
    pub addresses: Vec<IpAddr>,
    pub resolved_at_unix_seconds: u64,
    pub dns_ttl_seconds: Option<u32>,
}

impl DomainResolution {
    pub fn refresh_due(&self, now_unix_seconds: u64, refresh_interval_seconds: u64) -> bool {
        now_unix_seconds
            >= self
                .resolved_at_unix_seconds
                .saturating_add(self.refresh_after_seconds(refresh_interval_seconds))
    }

    pub fn refresh_after_seconds(&self, refresh_interval_seconds: u64) -> u64 {
        self.dns_ttl_seconds
            .map_or(refresh_interval_seconds, |ttl| {
                u64::from(ttl).min(refresh_interval_seconds)
            })
    }
}

pub fn plan_resolution(value: &str) -> Result<ResolutionPlan> {
    let pattern = DomainPattern::parse(value)?;
    let normalized = pattern.as_str();
    if normalized.starts_with("*.") {
        Ok(ResolutionPlan::ObserveWildcard(normalized))
    } else {
        Ok(ResolutionPlan::QueryExact(normalized))
    }
}

/// Resolve an exact name through the operating system resolver.
///
/// This follows macOS resolver selection and CNAME-to-address resolution, but does not expose
/// the CNAME chain or DNS TTL and does not prove which interface carried the DNS query.
pub async fn resolve_with_system_resolver(domain: &str) -> Result<DomainResolution> {
    let domain = match plan_resolution(domain)? {
        ResolutionPlan::QueryExact(domain) => domain,
        ResolutionPlan::ObserveWildcard(pattern) => {
            bail!(
                "cannot resolve wildcard pattern {pattern}; an actual queried hostname is required"
            )
        }
    };
    let lookup = domain.clone();
    let addresses = tokio::task::spawn_blocking(move || {
        (lookup.as_str(), 0)
            .to_socket_addrs()
            .map(|results| results.map(|result| result.ip()).collect::<Vec<_>>())
    })
    .await
    .context("system DNS lookup task failed")?
    .with_context(|| format!("system resolver failed for {domain}"))?;
    let resolved_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    build_resolution(&domain, addresses, resolved_at)
}

/// Resolve an exact name using the macOS system resolver, scoped to one interface.
///
/// A nonzero interface index is passed to DNS-SD so a query cannot fall back to the primary
/// physical interface. This requires a resolver usable from the requested interface.
pub async fn resolve_via_interface(domain: &str, interface: &str) -> Result<DomainResolution> {
    let domain = match plan_resolution(domain)? {
        ResolutionPlan::QueryExact(domain) => domain,
        ResolutionPlan::ObserveWildcard(pattern) => {
            bail!(
                "cannot resolve wildcard pattern {pattern}; an actual queried hostname is required"
            )
        }
    };

    #[cfg(target_os = "macos")]
    {
        let query_name = format!("{domain}.");
        let interface = interface.to_owned();
        let (addresses, ttl) =
            tokio::task::spawn_blocking(move || macos::resolve(&query_name, &interface))
                .await
                .context("interface-scoped DNS lookup task failed")??;
        let resolved_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut resolution = build_resolution(&domain, addresses, resolved_at)?;
        resolution.dns_ttl_seconds = Some(ttl);
        Ok(resolution)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = interface;
        bail!("interface-scoped DNS resolution is supported only on macOS")
    }
}

fn build_resolution(
    domain: &str,
    addresses: impl IntoIterator<Item = IpAddr>,
    resolved_at_unix_seconds: u64,
) -> Result<DomainResolution> {
    let plan = plan_resolution(domain)?;
    let ResolutionPlan::QueryExact(domain) = plan else {
        bail!("wildcard patterns cannot be converted into a DNS address set");
    };
    let addresses = addresses
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        bail!("system resolver returned no IPv4 or IPv6 addresses for {domain}");
    }
    Ok(DomainResolution {
        domain,
        addresses,
        resolved_at_unix_seconds,
        dns_ttl_seconds: None,
    })
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{DomainResolution, ResolutionPlan, build_resolution, plan_resolution};

    #[test]
    fn wildcard_patterns_require_observed_hostnames_instead_of_subnet_expansion() {
        assert_eq!(
            plan_resolution("*.company.com").unwrap(),
            ResolutionPlan::ObserveWildcard("*.company.com".to_owned())
        );
        assert_eq!(
            plan_resolution("API.Company.com").unwrap(),
            ResolutionPlan::QueryExact("api.company.com".to_owned())
        );
    }

    #[test]
    fn resolution_records_deduplicate_and_preserve_both_address_families() {
        let resolution = build_resolution(
            "Api.Company.com",
            [
                "192.0.2.10".parse::<IpAddr>().unwrap(),
                "2001:db8::10".parse().unwrap(),
                "192.0.2.10".parse().unwrap(),
            ],
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(resolution.domain, "api.company.com");
        assert_eq!(resolution.addresses.len(), 2);
        assert_eq!(resolution.resolved_at_unix_seconds, 1_700_000_000);
        assert_eq!(resolution.dns_ttl_seconds, None);
        assert_eq!(resolution.refresh_after_seconds(300), 300);
        assert!(!resolution.refresh_due(1_700_000_299, 300));
        assert!(resolution.refresh_due(1_700_000_300, 300));
    }

    #[test]
    fn resolver_ttl_shortens_but_never_extends_the_configured_refresh_interval() {
        let mut resolution = DomainResolution {
            domain: "api.company.com".to_owned(),
            addresses: vec!["192.0.2.10".parse::<IpAddr>().unwrap()],
            resolved_at_unix_seconds: 1_700_000_000,
            dns_ttl_seconds: Some(60),
        };
        assert_eq!(resolution.refresh_after_seconds(300), 60);
        assert!(!resolution.refresh_due(1_700_000_059, 300));
        assert!(resolution.refresh_due(1_700_000_060, 300));

        resolution.dns_ttl_seconds = Some(900);
        assert_eq!(resolution.refresh_after_seconds(300), 300);
        resolution.dns_ttl_seconds = Some(0);
        assert!(resolution.refresh_due(1_700_000_000, 300));
    }

    #[test]
    fn empty_resolution_is_an_error_not_an_empty_direct_route_policy() {
        assert!(build_resolution("api.company.com", [], 1_700_000_000).is_err());
        assert!(build_resolution("*.company.com", [], 1_700_000_000).is_err());
    }
}
