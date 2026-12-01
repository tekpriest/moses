use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use tokio::{process::Command, time::timeout};

use crate::{
    config::{create_private_dir, private_file},
    dns::{DomainResolution, ResolutionPlan, plan_resolution},
    network::RouteSummary,
};

const ROUTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const ROUTE_REGISTRY_VERSION: u32 = 1;
const ROUTE_JOURNAL_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRouteIntent {
    pub address: IpAddr,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedHostRoute {
    pub address: IpAddr,
    pub interface: String,
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub gateway_description: Option<String>,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteReconcileReport {
    pub added: Vec<IpAddr>,
    pub removed: Vec<IpAddr>,
    pub unchanged: Vec<IpAddr>,
    pub ownership_lost: Vec<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouteRegistryStatus {
    pub last_successful_sync_unix_seconds: Option<u64>,
    pub routes: Vec<OwnedHostRoute>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteVerification {
    pub expected: OwnedHostRoute,
    pub observed: Option<RouteSummary>,
    pub matches: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct RouteRegistry {
    version: u32,
    routes: Vec<OwnedHostRoute>,
    #[serde(default)]
    last_successful_sync_unix_seconds: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RouteJournal {
    version: u32,
    pending: PendingRouteMutation,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum PendingRouteMutation {
    Add {
        address: IpAddr,
        interface: String,
        domains: Vec<String>,
    },
    Delete {
        route: OwnedHostRoute,
    },
}

impl Default for RouteRegistry {
    fn default() -> Self {
        Self {
            version: ROUTE_REGISTRY_VERSION,
            routes: Vec::new(),
            last_successful_sync_unix_seconds: None,
        }
    }
}

#[allow(async_fn_in_trait)]
pub trait RouteBackend {
    async fn lookup(&self, address: IpAddr) -> Result<Option<RouteSummary>>;
    async fn add_host_route(&self, address: IpAddr, interface: &str) -> Result<()>;
    async fn delete_host_route(&self, address: IpAddr, interface: &str) -> Result<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MacRouteBackend;

impl RouteBackend for MacRouteBackend {
    async fn lookup(&self, address: IpAddr) -> Result<Option<RouteSummary>> {
        let mut arguments = vec!["-n", "get"];
        if address.is_ipv6() {
            arguments.push("-inet6");
        }
        let address_text = address.to_string();
        arguments.push(&address_text);
        let output = run_route_command(&arguments).await?;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            if error.contains("not in table")
                || error.contains("Network is unreachable")
                || error.contains("No route to host")
            {
                return Ok(None);
            }
            bail!("could not inspect route to {address}: {}", error.trim());
        }
        parse_route_summary(&String::from_utf8_lossy(&output.stdout))
            .map(Some)
            .with_context(|| format!("could not parse route to {address}"))
    }

    async fn add_host_route(&self, address: IpAddr, interface: &str) -> Result<()> {
        validate_interface_name(interface)?;
        let address_text = address.to_string();
        let mut arguments = vec!["add"];
        if address.is_ipv6() {
            arguments.push("-inet6");
        }
        arguments.extend(["-host", &address_text, "-interface", interface]);
        run_route_mutation(&arguments, "add", address).await
    }

    async fn delete_host_route(&self, address: IpAddr, interface: &str) -> Result<()> {
        validate_interface_name(interface)?;
        let address_text = address.to_string();
        let mut arguments = vec!["delete"];
        if address.is_ipv6() {
            arguments.push("-inet6");
        }
        arguments.extend(["-host", &address_text, "-interface", interface]);
        run_route_mutation(&arguments, "delete", address).await
    }
}

pub async fn reconcile_host_routes<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
    desired: &[HostRouteIntent],
    interface: &str,
) -> Result<RouteReconcileReport> {
    validate_interface_name(interface)?;
    let desired_by_address = desired_route_map(desired)?;
    let _lock = acquire_route_lock(registry_path)?;
    let mut registry = read_registry(registry_path)?;
    let mut report = recover_pending_route_journal(registry_path, backend, &mut registry).await?;
    let existing_routes = registry.routes.clone();

    install_desired_routes(
        registry_path,
        backend,
        &desired_by_address,
        interface,
        &mut registry,
        &mut report,
    )
    .await?;

    for mut owned in existing_routes {
        let desired_domains = desired_by_address.get(&owned.address);
        let keep = desired_domains.is_some() && owned.interface == interface;
        match backend.lookup(owned.address).await? {
            Some(current)
                if current.interface == owned.interface
                    && current.gateway == owned.gateway
                    && current.gateway_description == owned.gateway_description
                    && keep =>
            {
                if let Some(domains) = desired_domains {
                    owned.domains = domains.iter().cloned().collect();
                }
                if let Some(record) = registry
                    .routes
                    .iter_mut()
                    .find(|record| record.address == owned.address)
                {
                    record.domains = owned.domains;
                }
                report.unchanged.push(owned.address);
            }
            Some(current)
                if current.interface == owned.interface
                    && current.gateway == owned.gateway
                    && current.gateway_description == owned.gateway_description
                    && desired_domains.is_some() =>
            {
                bail!(
                    "route for {} is still owned on {}, refusing to move it to {} while the existing route is active",
                    owned.address,
                    owned.interface,
                    interface
                );
            }
            Some(current)
                if current.interface == owned.interface
                    && current.gateway == owned.gateway
                    && current.gateway_description == owned.gateway_description =>
            {
                let deleted =
                    delete_owned_route_with_journal(registry_path, backend, &owned).await?;
                registry
                    .routes
                    .retain(|record| record.address != owned.address);
                if deleted {
                    report.removed.push(owned.address);
                } else {
                    report.ownership_lost.push(owned.address);
                }
                write_registry(registry_path, &registry)?;
                clear_route_journal(registry_path)?;
                continue;
            }
            Some(_) => {
                registry
                    .routes
                    .retain(|record| record.address != owned.address);
                report.ownership_lost.push(owned.address);
            }
            None => {
                registry
                    .routes
                    .retain(|record| record.address != owned.address);
                report.removed.push(owned.address);
            }
        }
        write_registry(registry_path, &registry)?;
    }

    install_desired_routes(
        registry_path,
        backend,
        &desired_by_address,
        interface,
        &mut registry,
        &mut report,
    )
    .await?;

    registry.last_successful_sync_unix_seconds = Some(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    write_registry(registry_path, &registry)?;
    Ok(report)
}

pub async fn ensure_host_routes<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
    desired: &[HostRouteIntent],
    interface: &str,
) -> Result<RouteReconcileReport> {
    validate_interface_name(interface)?;
    let desired_by_address = desired_route_map(desired)?;
    let _lock = acquire_route_lock(registry_path)?;
    let mut registry = read_registry(registry_path)?;
    let mut report = recover_pending_route_journal(registry_path, backend, &mut registry).await?;

    for (address, domains) in desired_by_address {
        if let Some(index) = registry
            .routes
            .iter()
            .position(|route| route.address == address)
        {
            let owned = registry.routes[index].clone();
            match backend.lookup(address).await? {
                Some(current)
                    if current.interface == owned.interface
                        && current.gateway == owned.gateway
                        && current.gateway_description == owned.gateway_description
                        && owned.interface == interface =>
                {
                    registry.routes[index].domains = domains.into_iter().collect();
                    report.unchanged.push(address);
                    write_registry(registry_path, &registry)?;
                    continue;
                }
                Some(current)
                    if current.interface == owned.interface
                        && current.gateway == owned.gateway
                        && current.gateway_description == owned.gateway_description =>
                {
                    bail!(
                        "route for {address} is still owned on {}, refusing to move it to {interface}",
                        owned.interface
                    );
                }
                Some(_) => {
                    bail!(
                        "route for {address} no longer matches Moses ownership; refusing to replace it"
                    );
                }
                None => {
                    registry.routes.remove(index);
                    write_registry(registry_path, &registry)?;
                }
            }
        }

        let domains = domains.into_iter().collect::<Vec<_>>();
        let owned =
            add_owned_route_with_journal(registry_path, backend, address, interface, domains)
                .await?;
        registry.routes.push(owned);
        write_registry(registry_path, &registry)?;
        clear_route_journal(registry_path)?;
        report.added.push(address);
    }
    Ok(report)
}

async fn install_desired_routes<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
    desired_by_address: &BTreeMap<IpAddr, BTreeSet<String>>,
    interface: &str,
    registry: &mut RouteRegistry,
    report: &mut RouteReconcileReport,
) -> Result<()> {
    for (address, domains) in desired_by_address {
        if registry
            .routes
            .iter()
            .any(|route| route.address == *address)
        {
            continue;
        }

        let domains = domains.iter().cloned().collect::<Vec<_>>();
        let owned =
            add_owned_route_with_journal(registry_path, backend, *address, interface, domains)
                .await?;
        registry.routes.push(owned);
        write_registry(registry_path, registry)?;
        clear_route_journal(registry_path)?;
        report.added.push(*address);
    }
    Ok(())
}

pub async fn remove_owned_host_routes<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
) -> Result<RouteReconcileReport> {
    let _lock = acquire_route_lock(registry_path)?;
    let mut registry = read_registry(registry_path)?;
    let mut report = recover_pending_route_journal(registry_path, backend, &mut registry).await?;
    for owned in registry.routes.clone() {
        match backend.lookup(owned.address).await? {
            Some(current)
                if current.interface == owned.interface
                    && current.gateway == owned.gateway
                    && current.gateway_description == owned.gateway_description =>
            {
                let deleted =
                    delete_owned_route_with_journal(registry_path, backend, &owned).await?;
                if deleted {
                    report.removed.push(owned.address);
                } else {
                    report.ownership_lost.push(owned.address);
                }
                registry
                    .routes
                    .retain(|record| record.address != owned.address);
                write_registry(registry_path, &registry)?;
                clear_route_journal(registry_path)?;
                continue;
            }
            Some(_) => {
                report.ownership_lost.push(owned.address);
                registry
                    .routes
                    .retain(|record| record.address != owned.address);
            }
            None => {
                report.removed.push(owned.address);
                registry
                    .routes
                    .retain(|record| record.address != owned.address);
            }
        }
        write_registry(registry_path, &registry)?;
    }
    Ok(report)
}

pub fn owned_host_routes(registry_path: &Path) -> Result<Vec<OwnedHostRoute>> {
    Ok(read_registry(registry_path)?.routes)
}

pub fn route_registry_status(registry_path: &Path) -> Result<RouteRegistryStatus> {
    let registry = read_registry(registry_path)?;
    Ok(RouteRegistryStatus {
        last_successful_sync_unix_seconds: registry.last_successful_sync_unix_seconds,
        routes: registry.routes,
    })
}

pub async fn verify_owned_host_routes<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
) -> Result<Vec<RouteVerification>> {
    let registry = read_registry(registry_path)?;
    let mut verified = Vec::with_capacity(registry.routes.len());
    for expected in registry.routes {
        let observed = backend.lookup(expected.address).await?;
        let matches = observed.as_ref().is_some_and(|observed| {
            observed.interface == expected.interface
                && observed.gateway == expected.gateway
                && observed.gateway_description == expected.gateway_description
        });
        verified.push(RouteVerification {
            expected,
            observed,
            matches,
        });
    }
    Ok(verified)
}

pub fn route_recovery_needed(registry_path: &Path) -> Result<bool> {
    for path in [
        registry_path.to_path_buf(),
        route_journal_path(registry_path)?,
    ] {
        match fs::symlink_metadata(&path) {
            Ok(_) => return Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("could not inspect route recovery file {}", path.display())
                });
            }
        }
    }
    Ok(false)
}

pub async fn recover_host_route_journal<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
) -> Result<RouteReconcileReport> {
    let _lock = acquire_route_lock(registry_path)?;
    let mut registry = read_registry(registry_path)?;
    recover_pending_route_journal(registry_path, backend, &mut registry).await
}

async fn recover_pending_route_journal<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
    registry: &mut RouteRegistry,
) -> Result<RouteReconcileReport> {
    let Some(journal) = read_route_journal(registry_path)? else {
        return Ok(RouteReconcileReport::default());
    };
    if journal.version != ROUTE_JOURNAL_VERSION {
        bail!(
            "unsupported Moses route journal version {}",
            journal.version
        );
    }
    validate_pending_route_mutation(&journal.pending)?;

    let mut report = RouteReconcileReport::default();
    let mut registry_changed = false;
    match journal.pending {
        PendingRouteMutation::Add {
            address,
            interface,
            domains,
        } => match backend.lookup(address).await? {
            None => {}
            Some(current) if current.interface == interface => {
                let recovered = OwnedHostRoute {
                    address,
                    interface,
                    gateway: current.gateway,
                    gateway_description: current.gateway_description.clone(),
                    domains,
                };
                match registry
                    .routes
                    .iter_mut()
                    .find(|route| route.address == address)
                {
                    Some(existing) if route_signature_matches(existing, &current) => {
                        if existing.domains != recovered.domains {
                            existing.domains = recovered.domains;
                            registry_changed = true;
                        }
                    }
                    Some(_) => bail!(
                        "pending route add for {address} conflicts with its existing ownership record; journal retained"
                    ),
                    None => {
                        registry.routes.push(recovered);
                        registry_changed = true;
                        report.added.push(address);
                    }
                }
            }
            Some(_) => report.ownership_lost.push(address),
        },
        PendingRouteMutation::Delete { route } => {
            if let Some(existing) = registry
                .routes
                .iter()
                .find(|existing| existing.address == route.address)
                && existing != &route
            {
                bail!(
                    "pending route delete for {} conflicts with its ownership record; journal retained",
                    route.address
                );
            }
            match backend.lookup(route.address).await? {
                None => {
                    report.removed.push(route.address);
                    registry_changed = registry
                        .routes
                        .iter()
                        .any(|entry| entry.address == route.address);
                    registry
                        .routes
                        .retain(|entry| entry.address != route.address);
                }
                Some(current) if route_signature_matches(&route, &current) => {
                    backend
                        .delete_host_route(route.address, &route.interface)
                        .await
                        .with_context(|| {
                            format!("could not resume deletion of route {}", route.address)
                        })?;
                    match backend.lookup(route.address).await? {
                        None => {
                            report.removed.push(route.address);
                            registry
                                .routes
                                .retain(|entry| entry.address != route.address);
                            registry_changed = true;
                        }
                        Some(current) if route_signature_matches(&route, &current) => {
                            bail!(
                                "route delete for {} did not take effect; journal retained",
                                route.address
                            );
                        }
                        Some(_) => {
                            report.ownership_lost.push(route.address);
                            registry
                                .routes
                                .retain(|entry| entry.address != route.address);
                            registry_changed = true;
                        }
                    }
                }
                Some(_) => {
                    report.ownership_lost.push(route.address);
                    registry
                        .routes
                        .retain(|entry| entry.address != route.address);
                    registry_changed = true;
                }
            }
        }
    }
    if registry_changed {
        write_registry(registry_path, registry)?;
    }
    clear_route_journal(registry_path)?;
    Ok(report)
}

async fn add_owned_route_with_journal<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
    address: IpAddr,
    interface: &str,
    domains: Vec<String>,
) -> Result<OwnedHostRoute> {
    if backend.lookup(address).await?.is_some() {
        bail!("route for {address} appeared before Moses could add it; refusing to replace it");
    }
    write_route_journal(
        registry_path,
        &PendingRouteMutation::Add {
            address,
            interface: interface.to_owned(),
            domains: domains.clone(),
        },
    )?;
    backend
        .add_host_route(address, interface)
        .await
        .with_context(|| {
            format!("could not add host route for {address}; existing routes are never replaced")
        })?;
    match backend.lookup(address).await? {
        Some(current) if current.interface == interface => Ok(OwnedHostRoute {
            address,
            interface: interface.to_owned(),
            gateway: current.gateway,
            gateway_description: current.gateway_description,
            domains,
        }),
        current => bail!(
            "route add for {address} did not verify on {interface} (observed {current:?}); route journal retained for recovery"
        ),
    }
}

async fn delete_owned_route_with_journal<B: RouteBackend>(
    registry_path: &Path,
    backend: &B,
    route: &OwnedHostRoute,
) -> Result<bool> {
    let Some(current) = backend.lookup(route.address).await? else {
        return Ok(true);
    };
    if !route_signature_matches(route, &current) {
        return Ok(false);
    }
    write_route_journal(
        registry_path,
        &PendingRouteMutation::Delete {
            route: route.clone(),
        },
    )?;
    backend
        .delete_host_route(route.address, &route.interface)
        .await
        .with_context(|| format!("could not remove owned host route {}", route.address))?;
    match backend.lookup(route.address).await? {
        None => Ok(true),
        Some(current) if route_signature_matches(route, &current) => {
            bail!(
                "route delete for {} did not take effect; journal retained",
                route.address
            )
        }
        Some(_) => Ok(false),
    }
}

fn route_signature_matches(route: &OwnedHostRoute, current: &RouteSummary) -> bool {
    current.interface == route.interface
        && current.gateway == route.gateway
        && current.gateway_description == route.gateway_description
}

fn validate_pending_route_mutation(mutation: &PendingRouteMutation) -> Result<()> {
    match mutation {
        PendingRouteMutation::Add {
            interface, domains, ..
        } => {
            validate_interface_name(interface)?;
            if domains.is_empty() {
                bail!("Moses route journal add has no domain owners");
            }
            let mut unique = BTreeSet::new();
            for domain in domains {
                match plan_resolution(domain)? {
                    ResolutionPlan::QueryExact(parsed) if parsed == *domain => {}
                    _ => bail!("Moses route journal contains invalid owner {domain:?}"),
                }
                if !unique.insert(domain) {
                    bail!("Moses route journal contains duplicate owner {domain:?}");
                }
            }
        }
        PendingRouteMutation::Delete { route } => validate_owned_route(route)?,
    }
    Ok(())
}

fn validate_owned_route(route: &OwnedHostRoute) -> Result<()> {
    validate_interface_name(&route.interface)?;
    if route.domains.is_empty() {
        bail!("Moses route journal delete has no domain owners");
    }
    for domain in &route.domains {
        if !matches!(plan_resolution(domain)?, ResolutionPlan::QueryExact(_)) {
            bail!("Moses route journal contains invalid owner {domain:?}");
        }
    }
    Ok(())
}

fn route_journal_path(registry_path: &Path) -> Result<PathBuf> {
    let file_name = registry_path
        .file_name()
        .context("Moses route registry path has no file name")?;
    let parent = registry_path
        .parent()
        .context("Moses route registry path has no parent directory")?;
    Ok(parent.join(format!("{}.journal", file_name.to_string_lossy())))
}

fn read_route_journal(registry_path: &Path) -> Result<Option<RouteJournal>> {
    let path = route_journal_path(registry_path)?;
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("could not inspect Moses route journal"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("Moses route journal is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("Moses route journal permissions are broader than 0600");
        }
    }
    let contents = fs::read_to_string(&path).context("could not read Moses route journal")?;
    toml::from_str(&contents)
        .map(Some)
        .context("Moses route journal has invalid TOML")
}

fn write_route_journal(registry_path: &Path, pending: &PendingRouteMutation) -> Result<()> {
    validate_pending_route_mutation(pending)?;
    let path = route_journal_path(registry_path)?;
    let parent = path
        .parent()
        .context("Moses route journal path has no parent directory")?;
    create_private_dir(parent)?;
    if let Ok(metadata) = fs::symlink_metadata(&path)
        && (metadata.file_type().is_symlink() || !metadata.is_file())
    {
        bail!("Moses route journal is not a regular file");
    }
    let temporary = parent.join(format!(
        ".route-journal-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let journal = RouteJournal {
        version: ROUTE_JOURNAL_VERSION,
        pending: match pending {
            PendingRouteMutation::Add {
                address,
                interface,
                domains,
            } => PendingRouteMutation::Add {
                address: *address,
                interface: interface.clone(),
                domains: domains.clone(),
            },
            PendingRouteMutation::Delete { route } => PendingRouteMutation::Delete {
                route: route.clone(),
            },
        },
    };
    let contents = toml::to_string(&journal).context("could not serialize Moses route journal")?;
    let result = (|| -> Result<()> {
        let mut file = private_file(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, &path).context("could not atomically update Moses route journal")?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn clear_route_journal(registry_path: &Path) -> Result<()> {
    let path = route_journal_path(registry_path)?;
    match fs::remove_file(&path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                File::open(parent)?.sync_all()?;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!("could not remove Moses route journal {}", path.display())
            });
        }
    }
    Ok(())
}

fn desired_route_map(desired: &[HostRouteIntent]) -> Result<BTreeMap<IpAddr, BTreeSet<String>>> {
    let mut result = BTreeMap::new();
    for intent in desired {
        if intent.domains.is_empty() {
            bail!(
                "host route for {} has no configured domain owner",
                intent.address
            );
        }
        let mut domains = BTreeSet::new();
        for value in &intent.domains {
            match plan_resolution(value)
                .with_context(|| format!("invalid route owner {value:?}"))?
            {
                ResolutionPlan::QueryExact(domain) => {
                    domains.insert(domain);
                }
                ResolutionPlan::ObserveWildcard(pattern) => {
                    bail!("unresolved wildcard {pattern} cannot own a host route")
                }
            }
        }
        if domains.is_empty() {
            bail!(
                "host route for {} has no valid domain owner",
                intent.address
            );
        }
        result
            .entry(intent.address)
            .or_insert_with(BTreeSet::new)
            .extend(domains);
    }
    Ok(result)
}

fn read_registry(path: &Path) -> Result<RouteRegistry> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RouteRegistry::default());
        }
        Err(error) => return Err(error).context("could not inspect Moses route registry"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("Moses route registry is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("Moses route registry permissions are broader than 0600");
        }
    }
    let contents = fs::read_to_string(path).context("could not read Moses route registry")?;
    let registry: RouteRegistry =
        toml::from_str(&contents).context("Moses route registry has invalid TOML")?;
    if registry.version != ROUTE_REGISTRY_VERSION {
        bail!(
            "unsupported Moses route registry version {}",
            registry.version
        );
    }
    let mut addresses = BTreeSet::new();
    for route in &registry.routes {
        validate_interface_name(&route.interface)?;
        if !addresses.insert(route.address) {
            bail!(
                "Moses route registry contains duplicate destination {}",
                route.address
            );
        }
        for domain in &route.domains {
            if !matches!(plan_resolution(domain)?, ResolutionPlan::QueryExact(_)) {
                bail!("Moses route registry contains invalid owner {domain:?}");
            }
        }
    }
    Ok(registry)
}

fn acquire_route_lock(registry_path: &Path) -> Result<File> {
    let parent = registry_path
        .parent()
        .context("Moses route registry path has no parent directory")?;
    create_private_dir(parent)?;
    let mut name = registry_path
        .file_name()
        .context("Moses route registry path has no file name")?
        .to_os_string();
    name.push(".lock");
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("Moses route lock is not a regular file");
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("could not inspect Moses route lock"),
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(&path)
        .with_context(|| format!("could not open Moses route lock {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if file.metadata()?.permissions().mode() & 0o077 != 0 {
            bail!("Moses route lock permissions are broader than 0600");
        }
    }
    match file.try_lock_exclusive() {
        Ok(()) => Ok(file),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
            bail!("another Moses process is reconciling domain routes")
        }
        Err(error) => Err(error).context("could not acquire Moses route lock"),
    }
}

fn write_registry(path: &Path, registry: &RouteRegistry) -> Result<()> {
    let parent = path
        .parent()
        .context("Moses route registry path has no parent directory")?;
    create_private_dir(parent)?;
    let temporary = parent.join(format!(
        ".routes-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let contents = toml::to_string(registry).context("could not serialize Moses route registry")?;
    let result = (|| -> Result<()> {
        let mut file = private_file(&temporary)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, path).context("could not atomically update Moses route registry")?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn validate_interface_name(interface: &str) -> Result<()> {
    if interface.is_empty()
        || interface.len() > 32
        || interface.starts_with('-')
        || !interface
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        bail!("invalid network interface name {interface:?}");
    }
    Ok(())
}

fn parse_route_summary(output: &str) -> Result<RouteSummary> {
    let mut interface = None;
    let mut gateway = None;
    let mut gateway_description = None;
    for line in output.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("interface:") {
            interface = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("gateway:") {
            let raw_value = value.trim();
            gateway_description = Some(raw_value.to_owned());
            let value = raw_value.split_once('%').map_or(raw_value, |(ip, _)| ip);
            gateway = value.parse().ok();
        }
    }
    let interface = interface.context("route output did not include an interface")?;
    validate_interface_name(&interface)?;
    Ok(RouteSummary {
        interface,
        gateway,
        gateway_description,
    })
}

async fn run_route_command(arguments: &[&str]) -> Result<std::process::Output> {
    timeout(
        ROUTE_COMMAND_TIMEOUT,
        Command::new("/sbin/route")
            .arg("-n")
            .args(arguments)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .context("timed out executing macOS route command")?
    .context("could not execute /sbin/route")
}

async fn run_route_mutation(arguments: &[&str], operation: &str, address: IpAddr) -> Result<()> {
    let output = run_route_command(arguments).await?;
    if !output.status.success() {
        bail!(
            "route {operation} failed for {address}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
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
    use std::{collections::BTreeMap, net::IpAddr, sync::Mutex};

    use anyhow::{Result, bail};

    use crate::dns::DomainResolution;

    use super::{
        HostRouteIntent, PendingRouteMutation, RouteBackend, owned_host_routes,
        parse_route_summary, plan_host_routes, reconcile_host_routes, recover_host_route_journal,
        remove_owned_host_routes, route_journal_path, verify_owned_host_routes,
        write_route_journal,
    };

    type FakeRouteMap = BTreeMap<IpAddr, (String, Option<IpAddr>, Option<String>)>;

    #[derive(Default)]
    struct FakeRoutes {
        routes: Mutex<FakeRouteMap>,
        deleted_routes: Mutex<Vec<(IpAddr, String)>>,
        fail_after_add: Mutex<bool>,
        fail_after_delete: Mutex<bool>,
    }

    impl FakeRoutes {
        fn insert(&self, address: IpAddr, interface: &str) {
            self.insert_with_gateway(address, interface, None);
        }

        fn insert_with_gateway(&self, address: IpAddr, interface: &str, gateway: Option<IpAddr>) {
            let description = gateway.map(|gateway| gateway.to_string());
            self.insert_with_signature(address, interface, gateway, description);
        }

        fn insert_with_signature(
            &self,
            address: IpAddr,
            interface: &str,
            gateway: Option<IpAddr>,
            description: Option<String>,
        ) {
            self.routes
                .lock()
                .unwrap()
                .insert(address, (interface.to_owned(), gateway, description));
        }

        fn interface(&self, address: IpAddr) -> Option<String> {
            self.routes
                .lock()
                .unwrap()
                .get(&address)
                .map(|(interface, _, _)| interface.clone())
        }
    }

    impl RouteBackend for FakeRoutes {
        async fn lookup(&self, address: IpAddr) -> Result<Option<crate::network::RouteSummary>> {
            Ok(self.routes.lock().unwrap().get(&address).map(
                |(interface, gateway, description)| crate::network::RouteSummary {
                    interface: interface.clone(),
                    gateway: *gateway,
                    gateway_description: description.clone(),
                },
            ))
        }

        async fn add_host_route(&self, address: IpAddr, interface: &str) -> Result<()> {
            let mut routes = self.routes.lock().unwrap();
            if routes.contains_key(&address) {
                bail!("route already exists");
            }
            routes.insert(address, (interface.to_owned(), None, None));
            if std::mem::take(&mut *self.fail_after_add.lock().unwrap()) {
                bail!("simulated interruption after route add");
            }
            Ok(())
        }

        async fn delete_host_route(&self, address: IpAddr, interface: &str) -> Result<()> {
            let removed = self
                .routes
                .lock()
                .unwrap()
                .remove(&address)
                .map(|_| ())
                .ok_or_else(|| anyhow::anyhow!("route does not exist"));
            if removed.is_ok() {
                self.deleted_routes
                    .lock()
                    .unwrap()
                    .push((address, interface.to_owned()));
                if std::mem::take(&mut *self.fail_after_delete.lock().unwrap()) {
                    bail!("simulated interruption after route delete");
                }
            }
            removed
        }
    }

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

    #[test]
    fn mac_route_output_parser_requires_an_interface_and_preserves_gateway() {
        let route =
            parse_route_summary("route to: 192.0.2.10\ngateway: 192.0.2.1\ninterface: en0\n")
                .unwrap();
        assert_eq!(route.interface, "en0");
        assert_eq!(route.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(route.gateway_description.as_deref(), Some("192.0.2.1"));
        let link_route = parse_route_summary("gateway: link#17\ninterface: utun4\n").unwrap();
        assert_eq!(link_route.gateway, None);
        assert_eq!(link_route.gateway_description.as_deref(), Some("link#17"));
        assert!(parse_route_summary("gateway: 192.0.2.1\n").is_err());
        assert!(parse_route_summary("interface: -bad\n").is_err());
    }

    #[tokio::test]
    async fn reconciliation_tracks_shared_host_routes_and_removes_only_owned_routes() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = plan_host_routes(&[
            resolution("api.company.com", &["192.0.2.10"]),
            resolution("grafana.company.com", &["192.0.2.10"]),
        ])
        .unwrap();

        let report = reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();
        assert_eq!(report.added, vec![address]);
        let owned = owned_host_routes(&registry).unwrap();
        assert_eq!(owned.len(), 1);
        assert_eq!(
            owned[0].domains,
            vec!["api.company.com", "grafana.company.com"]
        );
        assert_eq!(backend.interface(address).as_deref(), Some("utun4"));

        let remaining_owner = [HostRouteIntent {
            address,
            domains: vec!["grafana.company.com".to_owned()],
        }];
        let report = reconcile_host_routes(&registry, &backend, &remaining_owner, "utun4")
            .await
            .unwrap();
        assert_eq!(report.unchanged, vec![address]);
        assert_eq!(
            owned_host_routes(&registry).unwrap()[0].domains,
            vec!["grafana.company.com"]
        );

        let report = reconcile_host_routes(&registry, &backend, &[], "utun4")
            .await
            .unwrap();
        assert_eq!(report.removed, vec![address]);
        assert!(owned_host_routes(&registry).unwrap().is_empty());
        assert_eq!(backend.interface(address), None);
        assert_eq!(
            *backend.deleted_routes.lock().unwrap(),
            vec![(address, "utun4".to_owned())]
        );
    }

    #[tokio::test]
    async fn route_conflicts_are_not_replaced_or_claimed_as_moses_owned() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        backend.insert(address, "en0");
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];

        assert!(
            reconcile_host_routes(&registry, &backend, &desired, "utun4")
                .await
                .is_err()
        );
        assert_eq!(backend.interface(address).as_deref(), Some("en0"));
        assert!(owned_host_routes(&registry).unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_replacement_keeps_the_previous_owned_route() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let previous = "192.0.2.10".parse().unwrap();
        let replacement = "192.0.2.11".parse().unwrap();

        reconcile_host_routes(
            &registry,
            &backend,
            &[HostRouteIntent {
                address: previous,
                domains: vec!["api.company.com".to_owned()],
            }],
            "utun4",
        )
        .await
        .unwrap();
        backend.insert(replacement, "en0");

        assert!(
            reconcile_host_routes(
                &registry,
                &backend,
                &[HostRouteIntent {
                    address: replacement,
                    domains: vec!["api.company.com".to_owned()],
                }],
                "utun4",
            )
            .await
            .is_err()
        );

        assert_eq!(backend.interface(previous).as_deref(), Some("utun4"));
        assert_eq!(backend.interface(replacement).as_deref(), Some("en0"));
        assert_eq!(owned_host_routes(&registry).unwrap()[0].address, previous);
    }

    #[tokio::test]
    async fn active_owned_route_is_not_moved_between_vpn_interfaces() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];

        reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();
        assert!(
            reconcile_host_routes(&registry, &backend, &desired, "utun5")
                .await
                .is_err()
        );

        assert_eq!(backend.interface(address).as_deref(), Some("utun4"));
        assert_eq!(owned_host_routes(&registry).unwrap()[0].interface, "utun4");
        assert!(backend.deleted_routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn route_replaced_on_another_interface_is_never_deleted() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];
        reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();

        backend.insert(address, "en0");
        let report = reconcile_host_routes(&registry, &backend, &[], "utun4")
            .await
            .unwrap();
        assert_eq!(report.ownership_lost, vec![address]);
        assert_eq!(backend.interface(address).as_deref(), Some("en0"));
        assert!(owned_host_routes(&registry).unwrap().is_empty());
    }

    #[tokio::test]
    async fn route_replaced_with_a_different_gateway_is_never_deleted() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];
        reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();

        backend.insert_with_signature(address, "utun4", None, Some("link#19".to_owned()));
        let report = reconcile_host_routes(&registry, &backend, &[], "utun4")
            .await
            .unwrap();
        assert_eq!(report.ownership_lost, vec![address]);
        assert_eq!(backend.interface(address).as_deref(), Some("utun4"));
        assert!(owned_host_routes(&registry).unwrap().is_empty());
    }

    #[tokio::test]
    async fn recovery_adopts_a_route_added_before_registry_commit_and_is_idempotent() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let journal = route_journal_path(&registry).unwrap();
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];
        *backend.fail_after_add.lock().unwrap() = true;

        assert!(
            reconcile_host_routes(&registry, &backend, &desired, "utun4")
                .await
                .is_err()
        );
        assert_eq!(backend.interface(address).as_deref(), Some("utun4"));
        assert!(owned_host_routes(&registry).unwrap().is_empty());
        assert!(journal.exists());

        let report = recover_host_route_journal(&registry, &backend)
            .await
            .unwrap();
        assert_eq!(report.added, vec![address]);
        assert_eq!(owned_host_routes(&registry).unwrap()[0].address, address);
        assert!(!journal.exists());
        assert_eq!(
            recover_host_route_journal(&registry, &backend)
                .await
                .unwrap(),
            Default::default()
        );
    }

    #[tokio::test]
    async fn recovery_finishes_a_route_delete_interrupted_before_registry_commit() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let journal = route_journal_path(&registry).unwrap();
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];
        reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();
        *backend.fail_after_delete.lock().unwrap() = true;

        assert!(remove_owned_host_routes(&registry, &backend).await.is_err());
        assert_eq!(backend.interface(address), None);
        assert_eq!(owned_host_routes(&registry).unwrap().len(), 1);
        assert!(journal.exists());

        let report = recover_host_route_journal(&registry, &backend)
            .await
            .unwrap();
        assert_eq!(report.removed, vec![address]);
        assert!(owned_host_routes(&registry).unwrap().is_empty());
        assert!(!journal.exists());
        assert_eq!(
            recover_host_route_journal(&registry, &backend)
                .await
                .unwrap(),
            Default::default()
        );
    }

    #[tokio::test]
    async fn journal_recovery_does_not_delete_a_route_whose_signature_changed() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];
        reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();
        let owned = owned_host_routes(&registry).unwrap().remove(0);
        write_route_journal(&registry, &PendingRouteMutation::Delete { route: owned }).unwrap();
        backend.insert(address, "en0");

        let report = recover_host_route_journal(&registry, &backend)
            .await
            .unwrap();
        assert_eq!(report.ownership_lost, vec![address]);
        assert_eq!(backend.interface(address).as_deref(), Some("en0"));
        assert!(owned_host_routes(&registry).unwrap().is_empty());
    }

    #[tokio::test]
    async fn verification_reports_routes_that_no_longer_match_the_registry() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let address = "192.0.2.10".parse().unwrap();
        let desired = [HostRouteIntent {
            address,
            domains: vec!["api.company.com".to_owned()],
        }];
        reconcile_host_routes(&registry, &backend, &desired, "utun4")
            .await
            .unwrap();
        assert!(verify_owned_host_routes(&registry, &backend).await.unwrap()[0].matches);

        backend.insert(address, "en0");
        let verification = verify_owned_host_routes(&registry, &backend)
            .await
            .unwrap()
            .remove(0);
        assert!(!verification.matches);
        assert_eq!(verification.observed.unwrap().interface, "en0");
    }

    #[tokio::test]
    async fn unresolved_wildcard_owners_are_rejected_before_backend_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let registry = directory.path().join("routes.toml");
        let backend = FakeRoutes::default();
        let desired = [HostRouteIntent {
            address: "192.0.2.10".parse().unwrap(),
            domains: vec!["*.company.com".to_owned()],
        }];

        assert!(
            reconcile_host_routes(&registry, &backend, &desired, "utun4")
                .await
                .is_err()
        );
        assert!(backend.routes.lock().unwrap().is_empty());
        assert!(owned_host_routes(&registry).unwrap().is_empty());
    }
}
