use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::{Context, Result, bail};

use crate::{dns::DomainResolution, dns::ResolutionPlan, dns::plan_resolution};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRouteIntent {
    pub address: IpAddr,
    pub domains: Vec<String>,
}

pub fn plan_host_routes(resolutions: &[DomainResolution]) -> Result<Vec<HostRouteIntent>> {
    let mut owners_by_address: BTreeMap<IpAddr, BTreeSet<String>> = BTreeMap::new();
    for resolution in resolutions {
        let domain = match plan_resolution(&resolution.domain)
            .with_context(|| format!("invalid resolved domain {}", resolution.domain))?
        {
            ResolutionPlan::QueryExact(domain) => domain,
            ResolutionPlan::ObserveWildcard(pattern) => {
                bail!("cannot create route intents for unresolved wildcard {pattern}")
            }
        };
        if resolution.addresses.is_empty() {
            bail!("resolved domain {domain} has no addresses; refusing to create route intents");
        }
        for address in &resolution.addresses {
            owners_by_address
                .entry(*address)
                .or_default()
                .insert(domain.clone());
        }
    }

    Ok(owners_by_address
        .into_iter()
        .map(|(address, domains)| HostRouteIntent {
            address,
            domains: domains.into_iter().collect(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use crate::dns::DomainResolution;

    use super::plan_host_routes;

    fn resolution(domain: &str, addresses: &[&str]) -> DomainResolution {
        DomainResolution {
            domain: domain.to_owned(),
            addresses: addresses
                .iter()
                .map(|address| address.parse().unwrap())
                .collect(),
            resolved_at_unix_seconds: 1_700_000_000,
            dns_ttl_seconds: None,
        }
    }

    #[test]
    fn shared_addresses_produce_one_host_intent_with_all_domain_owners() {
        let plans = plan_host_routes(&[
            resolution("api.company.com", &["192.0.2.10"]),
            resolution("grafana.company.com", &["192.0.2.10", "2001:db8::10"]),
        ])
        .unwrap();
        assert_eq!(plans.len(), 2);
        let shared = plans
            .iter()
            .find(|plan| plan.address == "192.0.2.10".parse::<IpAddr>().unwrap())
            .unwrap();
        assert_eq!(
            shared.domains,
            vec!["api.company.com", "grafana.company.com"]
        );
    }

    #[test]
    fn planner_rejects_empty_answers_and_unresolved_wildcards() {
        assert!(plan_host_routes(&[resolution("api.company.com", &[])]).is_err());
        assert!(plan_host_routes(&[resolution("*.company.com", &["192.0.2.10"])]).is_err());
    }
}
