use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use crate::{
    config::{Config, default_config_path, expand_home},
    connection,
    dns::{ResolutionPlan, plan_resolution, scoped::ScopedResolverState},
    network,
    openvpn::OpenVpnBinary,
    profile,
    routing::{MacRouteBackend, route_registry_status, verify_owned_host_routes},
    sync,
};

#[derive(Debug, Parser)]
#[command(
    name = "moses",
    version,
    about = "Manage OpenVPN profiles and domain routing on macOS"
)]
struct Cli {
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,
    #[arg(long, global = true, value_name = "PATH")]
    runtime_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Connect,
    Disconnect,
    Recover,
    Reconnect,
    Status,
    Add {
        domains: Vec<String>,
    },
    Remove {
        domains: Vec<String>,
    },
    List,
    Sync,
    Import {
        profile: PathBuf,
    },
    Profile {
        #[command(subcommand)]
        command: ProfileCommand,
    },
}

#[derive(Debug, Subcommand)]
enum ProfileCommand {
    Show,
    Validate,
}

pub async fn run() -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("Moses currently supports macOS only");
    }

    let cli = Cli::parse();
    let config_path = match cli.config {
        Some(path) => expand_home(&path)?,
        None => default_config_path()?,
    };
    let runtime_dir = match cli.runtime_dir {
        Some(path) => expand_home(&path)?,
        None => connection::default_runtime_dir()?,
    };
    let mut config = Config::load(&config_path)?;
    init_logging(&config.general.log_level);

    match cli.command {
        Command::Import { profile: source } => {
            let source = expand_home(&source)?;
            let config_dir = config_path
                .parent()
                .context("configuration path has no parent directory")?;
            let imported = profile::import(&source, config_dir)?;
            config.openvpn.profile = Some(imported.clone());
            config.save(&config_path)?;
            println!("Imported profile: {}", imported.display());
            println!(
                "The source file was not modified; external profile assets are copied with mode 0600."
            );
        }
        Command::Profile { command } => match command {
            ProfileCommand::Show | ProfileCommand::Validate => {
                let path = configured_profile(&config, &config_path)?;
                let summary = profile::validate(&path)?;
                println!("Profile: {}", summary.path.display());
                println!("Validation: valid OpenVPN configuration syntax");
                println!("Size: {} bytes", summary.bytes);
                println!("Directives: {}", summary.directives);
                println!("Embedded blocks: {}", summary.embedded_blocks);
                println!("Referenced files: {}", summary.external_files);
                println!("Sensitive profile contents are not displayed.");
                match profile::validate_for_managed_connection(&path) {
                    Ok(()) => println!("Moses connection policy: compatible"),
                    Err(error) => println!("Moses connection policy: incompatible ({error})"),
                }
            }
        },
        Command::Add { domains } => {
            if domains.is_empty() {
                bail!("provide at least one domain to add");
            }
            for domain in domains {
                if config.add_domain(&domain)? {
                    println!("Added {}", domain);
                } else {
                    println!("Already configured: {}", domain);
                }
            }
            config.save(&config_path)?;
        }
        Command::Remove { domains } => {
            if domains.is_empty() {
                bail!("provide at least one domain to remove");
            }
            for domain in domains {
                if config.remove_domain(&domain)? {
                    println!("Removed {}", domain);
                } else {
                    println!("Not configured: {}", domain);
                }
            }
            config.save(&config_path)?;
        }
        Command::List => {
            for domain in &config.domains.include {
                println!("{domain}");
            }
        }
        Command::Status => {
            match connection::status(&runtime_dir).await? {
                Some(status) => {
                    let dns_configuration_matches =
                        scoped_dns_matches_config(status.dns.as_ref(), status.pushed_dns, &config)?;
                    println!("OpenVPN process: running (PID {})", status.pid);
                    println!("Connection state: {}", status.state);
                    println!("Profile: {}", status.profile.display());
                    if let Some(network) = status.network {
                        println!("VPN interface: {}", network.vpn_interface);
                        println!("VPN peer: {}", display_optional_ip(network.vpn_peer));
                        println!(
                            "VPN address families: IPv4 {}, IPv6 {}",
                            if network.vpn_ipv4_supported {
                                "available"
                            } else {
                                "unavailable"
                            },
                            if network.vpn_ipv6_supported {
                                "available"
                            } else {
                                "unavailable"
                            }
                        );
                        println!(
                            "VPN server endpoint: {} via {} (gateway {})",
                            network.vpn_server,
                            network.server_interface,
                            display_optional_ip(network.server_gateway)
                        );
                        println!(
                            "Physical interface: {} (gateway {})",
                            network.physical_interface,
                            display_optional_ip(network.physical_gateway)
                        );
                        println!(
                            "IPv4 default route: {}",
                            display_route(&network.ipv4_default_route)
                        );
                        println!(
                            "IPv6 default route: {}",
                            network
                                .ipv6_default_route
                                .as_ref()
                                .map(display_route)
                                .unwrap_or_else(|| "none observed".to_owned())
                        );
                    } else {
                        println!("Network discovery: unavailable in runtime state");
                    }
                    if let Some(dns) = status.dns {
                        println!(
                            "Scoped VPN DNS: {} ({})",
                            dns.nameservers()
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", "),
                            if status.pushed_dns {
                                "captured from OpenVPN"
                            } else {
                                "explicitly configured"
                            }
                        );
                        println!(
                            "DNS resolver scopes: {}",
                            dns.domains().collect::<Vec<_>>().join(", ")
                        );
                    } else {
                        println!("Scoped VPN DNS: not managed by Moses");
                    }
                    if !dns_configuration_matches {
                        println!(
                            "DNS configuration drift: disconnect and connect again to apply the configured scopes"
                        );
                    }
                }
                None => println!("OpenVPN process: not managed by Moses"),
            }
            println!(
                "Configured profile: {}",
                display_optional_path(config.openvpn.profile.as_deref())
            );
            println!("Configured domains: {}", config.domains.include.len());
            println!(
                "DNS policy: {}",
                if config.dns.prevent_dns_leaks {
                    "queries scoped to the VPN interface"
                } else {
                    "system resolver (DNS leak prevention disabled)"
                }
            );
            let route_state = route_registry_status(&runtime_dir.join("routes.toml"))?;
            println!(
                "Last successful synchronization: {}",
                route_state.last_successful_sync_unix_seconds.map_or_else(
                    || "never".to_owned(),
                    |timestamp| format!("Unix time {timestamp}")
                )
            );
            println!(
                "IPv4 domain routes: {}",
                route_state
                    .routes
                    .iter()
                    .filter(|route| route.address.is_ipv4())
                    .count()
            );
            println!(
                "IPv6 domain routes: {}",
                route_state
                    .routes
                    .iter()
                    .filter(|route| route.address.is_ipv6())
                    .count()
            );
            if route_state.routes.is_empty() {
                println!("Installed domain routes: none");
            } else {
                for route in route_state.routes {
                    println!(
                        "{} via {} for {}",
                        route.address,
                        route.interface,
                        route.domains.join(", ")
                    );
                }
            }
            let verified_routes =
                verify_owned_host_routes(&runtime_dir.join("routes.toml"), &MacRouteBackend)
                    .await?;
            let inconsistencies = verified_routes
                .iter()
                .filter(|verification| !verification.matches)
                .collect::<Vec<_>>();
            println!("Routing inconsistencies: {}", inconsistencies.len());
            for verification in inconsistencies {
                println!(
                    "{} expected on {} but observed {:?}",
                    verification.expected.address,
                    verification.expected.interface,
                    verification.observed
                );
            }
        }
        Command::Connect => {
            require_admin_privileges().await?;
            let profile_path = configured_profile(&config, &config_path)?;
            let binary = OpenVpnBinary::discover(&config.openvpn.binary).await?;
            println!(
                "Using OpenVPN {} at {}",
                binary.version,
                binary.path.display()
            );
            connection::connect(&binary, &profile_path, &runtime_dir, &config).await?;
        }
        Command::Disconnect => {
            require_admin_privileges().await?;
            if connection::disconnect(&runtime_dir, config.routing.restore_on_disconnect).await? {
                println!("Managed OpenVPN connection stopped");
            } else {
                println!("No managed OpenVPN connection is active");
            }
        }
        Command::Recover => {
            require_admin_privileges().await?;
            if connection::recover(&runtime_dir, config.routing.restore_on_disconnect).await? {
                println!("Orphaned OpenVPN process stopped and stale Moses state removed");
            } else {
                println!("No stale Moses runtime state found");
            }
        }
        Command::Reconnect => {
            connection::reconnect(&runtime_dir).await?;
            println!("Requested an OpenVPN reconnect");
        }
        Command::Sync => {
            require_admin_privileges().await?;
            let status = connection::status(&runtime_dir)
                .await?
                .context("no managed OpenVPN connection is active; run `moses connect` first")?;
            if !scoped_dns_matches_config(status.dns.as_ref(), status.pushed_dns, &config)? {
                bail!(
                    "configured VPN DNS servers or domains differ from the active DNS scopes; disconnect and run `moses connect` to apply them before syncing"
                );
            }
            if status.state != "CONNECTED" {
                bail!("OpenVPN is not in CONNECTED state; refusing domain-route synchronization");
            }
            let network_info = status
                .network
                .context("managed connection has no verified network snapshot")?;
            let dns_nameservers = status
                .dns
                .as_ref()
                .map(ScopedResolverState::nameservers)
                .unwrap_or_default()
                .to_vec();
            network::verify_active(&network_info).await?;
            if !config.dns.prevent_dns_leaks {
                eprintln!(
                    "WARNING: DNS leak prevention is disabled; the system resolver may send configured-domain lookups outside the VPN."
                );
            }
            let report = sync::sync_configured_domains_for_servers(
                &config,
                &network_info,
                &runtime_dir,
                &dns_nameservers,
            )
            .await?;
            println!("Resolved {} configured domains", report.resolved_domains);
            println!("Added {} host routes", report.routes.added.len());
            println!(
                "Removed {} stale Moses-owned host routes",
                report.routes.removed.len()
            );
            if !report.routes.ownership_lost.is_empty() {
                eprintln!(
                    "WARNING: ownership changed for {} routes; those routes were left untouched",
                    report.routes.ownership_lost.len()
                );
            }
        }
    }

    Ok(())
}

fn scoped_dns_matches_config(
    active: Option<&ScopedResolverState>,
    active_is_pushed: bool,
    config: &Config,
) -> Result<bool> {
    if config.domains.include.is_empty() {
        return Ok(active.is_none() && !active_is_pushed);
    }

    let mut configured_domains = Vec::with_capacity(config.domains.include.len());
    for domain in &config.domains.include {
        match plan_resolution(domain)? {
            ResolutionPlan::QueryExact(domain) => configured_domains.push(domain),
            ResolutionPlan::ObserveWildcard(_) => return Ok(false),
        }
    }
    configured_domains.sort();
    let Some(active) = active else {
        return Ok(config.dns.vpn_servers.is_empty() && !active_is_pushed);
    };
    let mut active_domains = active.domains().map(str::to_owned).collect::<Vec<_>>();
    active_domains.sort();
    let nameservers_match = if config.dns.vpn_servers.is_empty() {
        config.dns.preserve_vpn_dns && active_is_pushed
    } else {
        !active_is_pushed && active.nameservers() == config.dns.vpn_servers.as_slice()
    };
    Ok(active_domains == configured_domains && nameservers_match)
}

async fn require_admin_privileges() -> Result<()> {
    let output = tokio::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .await
        .context(
            "could not check effective user ID; run `moses connect` with administrator privileges",
        )?;
    if !output.status.success() {
        bail!(
            "could not check effective user ID; run `moses connect` with administrator privileges"
        );
    }
    let uid = parse_effective_uid(&output.stdout)?;
    if uid != 0 {
        bail!(
            "creating a macOS OpenVPN tunnel requires administrator privileges. Moses does not elevate itself; retry with `sudo`. Default config and runtime paths are resolved for the invoking user."
        );
    }
    Ok(())
}

fn parse_effective_uid(output: &[u8]) -> Result<u32> {
    std::str::from_utf8(output)
        .context("`id -u` returned invalid output")?
        .trim()
        .parse()
        .context("`id -u` returned an invalid effective user ID")
}

fn configured_profile(config: &Config, config_path: &Path) -> Result<PathBuf> {
    let profile = config
        .openvpn
        .profile
        .as_ref()
        .context("no OpenVPN profile configured; import one with `moses import <path>`")?;
    let profile = expand_home(profile)?;
    if profile.is_absolute() {
        Ok(profile)
    } else {
        Ok(config_path
            .parent()
            .context("configuration path has no parent directory")?
            .join(profile))
    }
}

fn display_optional_path(path: Option<&Path>) -> String {
    path.map(|path| path.display().to_string())
        .unwrap_or_else(|| "none".to_owned())
}

fn display_optional_ip(address: Option<std::net::IpAddr>) -> String {
    address
        .map(|address| address.to_string())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn display_route(route: &crate::network::RouteSummary) -> String {
    format!(
        "{} via {}",
        route.interface,
        display_optional_ip(route.gateway)
    )
}

fn init_logging(level: &str) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use crate::{config::Config, dns::scoped};

    use super::{parse_effective_uid, scoped_dns_matches_config};

    #[test]
    fn parses_effective_uid_output() {
        assert_eq!(parse_effective_uid(b"0\n").unwrap(), 0);
        assert_eq!(parse_effective_uid(b"501\n").unwrap(), 501);
        assert!(parse_effective_uid(b"not a uid\n").is_err());
    }

    #[test]
    fn detects_scoped_dns_configuration_drift() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("api.company.com").unwrap();
        config.dns.vpn_servers = vec!["10.20.0.53".parse::<IpAddr>().unwrap()];
        let state = scoped::prepare(
            &config.domains.include,
            &config.dns.vpn_servers,
            &directory.path().join("resolver"),
        )
        .unwrap()
        .unwrap();

        assert!(scoped_dns_matches_config(Some(&state), false, &config).unwrap());
        config.add_domain("grafana.company.com").unwrap();
        assert!(!scoped_dns_matches_config(Some(&state), false, &config).unwrap());
        config.remove_domain("grafana.company.com").unwrap();
        config.dns.vpn_servers = vec!["10.20.0.54".parse().unwrap()];
        assert!(!scoped_dns_matches_config(Some(&state), false, &config).unwrap());
    }

    #[test]
    fn accepts_captured_dns_only_when_the_active_source_is_pushed() {
        let directory = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.add_domain("api.company.com").unwrap();
        let servers = vec!["10.20.0.53".parse::<IpAddr>().unwrap()];
        let state = scoped::prepare(
            &config.domains.include,
            &servers,
            &directory.path().join("resolver"),
        )
        .unwrap()
        .unwrap();

        assert!(scoped_dns_matches_config(Some(&state), true, &config).unwrap());
        assert!(!scoped_dns_matches_config(Some(&state), false, &config).unwrap());
        config.dns.preserve_vpn_dns = false;
        assert!(!scoped_dns_matches_config(Some(&state), true, &config).unwrap());
    }
}
