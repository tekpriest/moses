use std::{net::IpAddr, path::Path};

use anyhow::{Context, Result, bail};

use crate::{
    config::Config,
    dns::{
        DomainResolution, ResolutionPlan, plan_resolution, resolve_via_interface,
        resolve_with_system_resolver,
    },
    network::NetworkInfo,
    routing::{
        HostRouteIntent, MacRouteBackend, RouteBackend, RouteReconcileReport, ensure_host_routes,
        plan_host_routes, reconcile_host_routes,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub resolved_domains: usize,
    pub routes: RouteReconcileReport,
    pub next_refresh_after_seconds: u64,
}

#[allow(async_fn_in_trait)]
pub trait DomainResolver {
    async fn resolve(
        &self,
        domain: &str,
        interface: &str,
        prevent_dns_leaks: bool,
    ) -> Result<DomainResolution>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MacDomainResolver;

impl DomainResolver for MacDomainResolver {
    async fn resolve(
        &self,
        domain: &str,
        interface: &str,
        prevent_dns_leaks: bool,
    ) -> Result<DomainResolution> {
        if prevent_dns_leaks {
            resolve_via_interface(domain, interface).await
        } else {
            resolve_with_system_resolver(domain).await
        }
    }
}

pub async fn reconcile_configured_domains<R: DomainResolver, B: RouteBackend>(
    config: &Config,
    network: &NetworkInfo,
    runtime_dir: &Path,
    resolver: &R,
    route_backend: &B,
) -> Result<SyncReport> {
    reconcile_configured_domains_for_servers(
        config,
        network,
        runtime_dir,
        &config.dns.vpn_servers,
        resolver,
        route_backend,
    )
    .await
}

pub async fn reconcile_configured_domains_for_servers<R: DomainResolver, B: RouteBackend>(
    config: &Config,
    network: &NetworkInfo,
    runtime_dir: &Path,
    nameservers: &[IpAddr],
    resolver: &R,
    route_backend: &B,
) -> Result<SyncReport> {
    if !config.routing.ipv4 && !config.routing.ipv6 {
        bail!("at least one of routing.ipv4 or routing.ipv6 must be enabled");
    }

    let mut resolutions = Vec::with_capacity(config.domains.include.len());
    for configured in &config.domains.include {
        let domain = match plan_resolution(configured)
            .with_context(|| format!("invalid configured domain {configured:?}"))?
        {
            ResolutionPlan::QueryExact(domain) => domain,
            ResolutionPlan::ObserveWildcard(pattern) => {
                bail!(
                    "cannot synchronize wildcard {pattern}: Moses has no hostname observation source yet; configure exact hostnames"
                )
            }
        };
        let mut resolution = resolver
            .resolve(
                &domain,
                &network.vpn_interface,
                config.dns.prevent_dns_leaks,
            )
            .await
            .with_context(|| format!("DNS resolution failed for configured domain {domain}"))?;
        if resolution.domain != domain {
            bail!(
                "resolver returned {} for configured domain {domain}; refusing mismatched route ownership",
                resolution.domain
            );
        }
        if config.routing.ipv4
            && !network.vpn_ipv4_supported
            && resolution.addresses.iter().any(IpAddr::is_ipv4)
        {
            bail!(
                "{domain} has IPv4 answers but the VPN interface has no verified IPv4 address; no new routes were installed"
            );
        }
        if config.routing.ipv6
            && !network.vpn_ipv6_supported
            && resolution.addresses.iter().any(IpAddr::is_ipv6)
        {
            bail!(
                "{domain} has IPv6 answers but the VPN interface has no verified IPv6 address; refusing a direct-path fallback"
            );
        }
        resolution.addresses.retain(|address| match address {
            IpAddr::V4(_) => config.routing.ipv4,
            IpAddr::V6(_) => config.routing.ipv6,
        });
        if resolution.addresses.is_empty() {
            bail!(
                "DNS returned no addresses in enabled IP families for {domain}; existing routes were left unchanged"
            );
        }
        resolutions.push(resolution);
    }

    let next_refresh_after_seconds = resolutions
        .iter()
        .map(|resolution| resolution.refresh_after_seconds(config.general.dns_refresh_interval))
        .min()
        .unwrap_or(config.general.dns_refresh_interval)
        .max(1);
    let mut desired: Vec<HostRouteIntent> = plan_host_routes(&resolutions)?;
    let resolved_domains = resolutions
        .iter()
        .map(|resolution| resolution.domain.clone())
        .collect::<Vec<_>>();
    desired.extend(vpn_dns_route_intents(
        config,
        network,
        &resolved_domains,
        nameservers,
    )?);
    let registry_path = runtime_dir.join("routes.toml");
    let routes = reconcile_host_routes(
        &registry_path,
        route_backend,
        &desired,
        &network.vpn_interface,
    )
    .await?;
    Ok(SyncReport {
        resolved_domains: resolutions.len(),
        routes,
        next_refresh_after_seconds,
    })
}

pub async fn prepare_vpn_dns_routes<B: RouteBackend>(
    config: &Config,
    network: &NetworkInfo,
    runtime_dir: &Path,
    route_backend: &B,
) -> Result<RouteReconcileReport> {
    prepare_vpn_dns_routes_for_servers(
        config,
        network,
        runtime_dir,
        &config.dns.vpn_servers,
        route_backend,
    )
    .await
}

pub async fn prepare_vpn_dns_routes_for_servers<B: RouteBackend>(
    config: &Config,
    network: &NetworkInfo,
    runtime_dir: &Path,
    nameservers: &[IpAddr],
    route_backend: &B,
) -> Result<RouteReconcileReport> {
    let domains = config
        .domains
        .include
        .iter()
        .map(|value| match plan_resolution(value) {
            Ok(ResolutionPlan::QueryExact(domain)) => Ok(domain),
            Ok(ResolutionPlan::ObserveWildcard(pattern)) => Err(anyhow::anyhow!(
                "cannot prepare VPN DNS for wildcard {pattern}; configure exact hostnames"
            )),
            Err(error) => Err(error),
        })
        .collect::<Result<Vec<_>>>()?;
    let desired = vpn_dns_route_intents(config, network, &domains, nameservers)?;
    if desired.is_empty() {
        return Ok(RouteReconcileReport::default());
    }

    ensure_host_routes(
        &runtime_dir.join("routes.toml"),
        route_backend,
        &desired,
        &network.vpn_interface,
    )
    .await
}

fn vpn_dns_route_intents(
    config: &Config,
    network: &NetworkInfo,
    domains: &[String],
    nameservers: &[IpAddr],
) -> Result<Vec<HostRouteIntent>> {
    if nameservers.is_empty() || domains.is_empty() {
        return Ok(Vec::new());
    }

    for address in nameservers {
        if *address == network.vpn_server
            || network.vpn_peer == Some(*address)
            || network.physical_gateway == Some(*address)
            || network.server_gateway == Some(*address)
        {
            bail!(
                "VPN DNS server {address} collides with the VPN endpoint or physical gateway; refusing to alter the OpenVPN transport path"
            );
        }
        let (enabled, supported) = if address.is_ipv4() {
            (config.routing.ipv4, network.vpn_ipv4_supported)
        } else {
            (config.routing.ipv6, network.vpn_ipv6_supported)
        };
        if !enabled || !supported {
            bail!(
                "VPN DNS server {address} requires enabled and verified {} routing; refusing a physical-path DNS fallback",
                if address.is_ipv4() { "IPv4" } else { "IPv6" }
            );
        }
    }

    Ok(nameservers
        .iter()
        .map(|address| HostRouteIntent {
            address: *address,
            domains: domains.to_vec(),
        })
        .collect())
}

pub async fn sync_configured_domains(
    config: &Config,
    network: &NetworkInfo,
    runtime_dir: &Path,
) -> Result<SyncReport> {
    sync_configured_domains_for_servers(config, network, runtime_dir, &config.dns.vpn_servers).await
}

pub async fn sync_configured_domains_for_servers(
    config: &Config,
    network: &NetworkInfo,
    runtime_dir: &Path,
    nameservers: &[IpAddr],
) -> Result<SyncReport> {
    reconcile_configured_domains_for_servers(
        config,
        network,
        runtime_dir,
        nameservers,
        &MacDomainResolver,
        &MacRouteBackend,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, net::IpAddr, sync::Mutex};

    use anyhow::{Result, bail};

    use crate::{
        config::Config,
        dns::DomainResolution,
        network::{NetworkInfo, RouteSummary},
        routing::{RouteBackend, owned_host_routes},
    };

    use super::{
        DomainResolver, prepare_vpn_dns_routes, reconcile_configured_domains,
        reconcile_configured_domains_for_servers,
    };

    struct FakeResolver {
        addresses: BTreeMap<String, Vec<IpAddr>>,
        failing_domain: Option<String>,
    }

    impl DomainResolver for FakeResolver {
        async fn resolve(
            &self,
            domain: &str,
            _interface: &str,
            _prevent_dns_leaks: bool,
        ) -> Result<DomainResolution> {
            if self.failing_domain.as_deref() == Some(domain) {
                bail!("mock DNS failure");
            }
            Ok(DomainResolution {
                domain: domain.to_owned(),
                addresses: self.addresses.get(domain).cloned().unwrap_or_default(),
                resolved_at_unix_seconds: 1_700_000_000,
                dns_ttl_seconds: Some(60),
            })
        }
    }

    #[derive(Default)]
    struct FakeRoutes {
        routes: Mutex<BTreeMap<IpAddr, String>>,
    }

    impl RouteBackend for FakeRoutes {
        async fn lookup(&self, address: IpAddr) -> Result<Option<RouteSummary>> {
            Ok(self
                .routes
                .lock()
                .unwrap()
                .get(&address)
                .map(|interface| RouteSummary {
                    interface: interface.clone(),
                    gateway: None,
                    gateway_description: None,
                }))
        }

        async fn add_host_route(&self, address: IpAddr, interface: &str) -> Result<()> {
            let mut routes = self.routes.lock().unwrap();
            if routes.contains_key(&address) {
                bail!("mock route conflict");
            }
            routes.insert(address, interface.to_owned());
            Ok(())
        }

        async fn delete_host_route(&self, address: IpAddr, _interface: &str) -> Result<()> {
            self.routes
                .lock()
                .unwrap()
                .remove(&address)
                .map(|_| ())
                .ok_or_else(|| anyhow::anyhow!("mock route missing"))
        }
    }

    fn test_network() -> NetworkInfo {
        NetworkInfo {
            vpn_interface: "utun4".to_owned(),
            vpn_peer: Some("10.8.0.1".parse().unwrap()),
            vpn_server: "198.51.100.10".parse().unwrap(),
            server_interface: "en0".to_owned(),
            server_gateway: Some("192.0.2.1".parse().unwrap()),
            server_gateway_description: Some("192.0.2.1".to_owned()),
            physical_interface: "en0".to_owned(),
            physical_gateway: Some("192.0.2.1".parse().unwrap()),
            ipv4_default_route: RouteSummary {
                interface: "en0".to_owned(),
                gateway: Some("192.0.2.1".parse().unwrap()),
                gateway_description: Some("192.0.2.1".to_owned()),
            },
            ipv6_default_route: None,
            vpn_ipv4_supported: true,
            vpn_ipv6_supported: true,
        }
    }

    fn fake_resolver(domain: &str, values: &[&str]) -> FakeResolver {
        FakeResolver {
            addresses: BTreeMap::from([(
                domain.to_owned(),
                values.iter().map(|value| value.parse().unwrap()).collect(),
            )]),
            failing_domain: None,
        }
    }

    #[tokio::test]
    async fn resolution_and_routing_reconcile_both_families() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        let resolver = fake_resolver("gitlab.com", &["192.0.2.12", "2001:db8::12"]);
        let backend = FakeRoutes::default();

        let report = reconcile_configured_domains(
            &config,
            &test_network(),
            directory.path(),
            &resolver,
            &backend,
        )
        .await
        .unwrap();

        assert_eq!(report.resolved_domains, 1);
        assert_eq!(report.routes.added.len(), 2);
        let owned = owned_host_routes(&directory.path().join("routes.toml")).unwrap();
        assert_eq!(owned.len(), 2);
        assert!(owned.iter().all(|route| route.interface == "utun4"));
    }

    #[tokio::test]
    async fn vpn_dns_server_gets_a_vpn_host_route_and_remains_in_reconciliation() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        config.dns.vpn_servers = vec!["10.8.0.53".parse().unwrap()];
        let resolver = fake_resolver("gitlab.com", &["192.0.2.12"]);
        let backend = FakeRoutes::default();

        let report = reconcile_configured_domains(
            &config,
            &test_network(),
            directory.path(),
            &resolver,
            &backend,
        )
        .await
        .unwrap();

        assert_eq!(report.routes.added.len(), 2);
        assert_eq!(
            backend
                .routes
                .lock()
                .unwrap()
                .get(&"10.8.0.53".parse().unwrap())
                .unwrap(),
            "utun4"
        );
        let owned = owned_host_routes(&directory.path().join("routes.toml")).unwrap();
        let dns_route = owned
            .iter()
            .find(|route| route.address == "10.8.0.53".parse::<IpAddr>().unwrap())
            .unwrap();
        assert_eq!(dns_route.domains, vec!["gitlab.com"]);
    }

    #[tokio::test]
    async fn pushed_dns_server_route_remains_owned_during_periodic_reconciliation() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        let nameservers = vec!["10.8.0.53".parse().unwrap()];
        let resolver = fake_resolver("gitlab.com", &["192.0.2.12"]);
        let backend = FakeRoutes::default();

        reconcile_configured_domains_for_servers(
            &config,
            &test_network(),
            directory.path(),
            &nameservers,
            &resolver,
            &backend,
        )
        .await
        .unwrap();
        let report = reconcile_configured_domains_for_servers(
            &config,
            &test_network(),
            directory.path(),
            &nameservers,
            &resolver,
            &backend,
        )
        .await
        .unwrap();

        assert!(report.routes.removed.is_empty());
        assert_eq!(backend.routes.lock().unwrap().len(), 2);
        assert!(
            owned_host_routes(&directory.path().join("routes.toml"))
                .unwrap()
                .iter()
                .any(|route| route.address == nameservers[0])
        );
    }

    #[tokio::test]
    async fn vpn_dns_route_fails_closed_when_its_family_is_not_verified() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        config.dns.vpn_servers = vec!["2001:db8::53".parse().unwrap()];
        let backend = FakeRoutes::default();
        let mut network = test_network();
        network.vpn_ipv6_supported = false;

        assert!(
            prepare_vpn_dns_routes(&config, &network, directory.path(), &backend)
                .await
                .is_err()
        );
        assert!(backend.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn vpn_dns_route_refuses_to_override_transport_or_physical_gateway() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        config.dns.vpn_servers = vec!["198.51.100.10".parse().unwrap()];
        let backend = FakeRoutes::default();

        assert!(
            prepare_vpn_dns_routes(&config, &test_network(), directory.path(), &backend)
                .await
                .is_err()
        );
        assert!(backend.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dns_failure_does_not_remove_previous_routes() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        let backend = FakeRoutes::default();
        let resolver = fake_resolver("gitlab.com", &["192.0.2.12"]);
        reconcile_configured_domains(
            &config,
            &test_network(),
            directory.path(),
            &resolver,
            &backend,
        )
        .await
        .unwrap();

        let failing_resolver = FakeResolver {
            addresses: BTreeMap::new(),
            failing_domain: Some("gitlab.com".to_owned()),
        };
        assert!(
            reconcile_configured_domains(
                &config,
                &test_network(),
                directory.path(),
                &failing_resolver,
                &backend,
            )
            .await
            .is_err()
        );
        assert_eq!(backend.routes.lock().unwrap().len(), 1);
        assert_eq!(
            owned_host_routes(&directory.path().join("routes.toml"))
                .unwrap()
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn changed_dns_answers_add_new_routes_and_remove_stale_owned_routes() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        let backend = FakeRoutes::default();
        let original = fake_resolver("gitlab.com", &["192.0.2.12"]);
        reconcile_configured_domains(
            &config,
            &test_network(),
            directory.path(),
            &original,
            &backend,
        )
        .await
        .unwrap();

        let changed = fake_resolver("gitlab.com", &["192.0.2.13"]);
        let report = reconcile_configured_domains(
            &config,
            &test_network(),
            directory.path(),
            &changed,
            &backend,
        )
        .await
        .unwrap();
        assert_eq!(
            report.routes.added,
            vec!["192.0.2.13".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            report.routes.removed,
            vec!["192.0.2.12".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(backend.routes.lock().unwrap().len(), 1);
        assert_eq!(
            owned_host_routes(&directory.path().join("routes.toml")).unwrap()[0].address,
            "192.0.2.13".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn wildcard_failure_does_not_touch_the_route_backend() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("*.company.com").unwrap();
        let resolver = fake_resolver("company.com", &["192.0.2.12"]);
        let backend = FakeRoutes::default();

        assert!(
            reconcile_configured_domains(
                &config,
                &test_network(),
                directory.path(),
                &resolver,
                &backend,
            )
            .await
            .is_err()
        );
        assert!(backend.routes.lock().unwrap().is_empty());
        assert!(!directory.path().join("routes.toml").exists());
    }

    #[tokio::test]
    async fn disabled_address_family_is_not_silently_reported_as_routed() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("gitlab.com").unwrap();
        config.routing.ipv4 = false;
        let resolver = fake_resolver("gitlab.com", &["192.0.2.12"]);
        let backend = FakeRoutes::default();

        assert!(
            reconcile_configured_domains(
                &config,
                &test_network(),
                directory.path(),
                &resolver,
                &backend,
            )
            .await
            .is_err()
        );
        assert!(backend.routes.lock().unwrap().is_empty());
    }
}
