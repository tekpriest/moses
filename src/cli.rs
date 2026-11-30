use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use crate::{
    config::{Config, default_config_path, expand_home},
    connection,
    openvpn::OpenVpnBinary,
    profile,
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
                    println!("OpenVPN process: running (PID {})", status.pid);
                    println!("Connection state: {}", status.state);
                    println!("Profile: {}", status.profile.display());
                    if let Some(network) = status.network {
                        println!("VPN interface: {}", network.vpn_interface);
                        println!("VPN peer: {}", display_optional_ip(network.vpn_peer));
                        println!(
                            "VPN server endpoint: {} via {}",
                            network.vpn_server, network.server_interface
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
                }
                None => println!("OpenVPN process: not managed by Moses"),
            }
            println!(
                "Configured profile: {}",
                display_optional_path(config.openvpn.profile.as_deref())
            );
            println!("Configured domains: {}", config.domains.include.len());
            println!("Domain routes and DNS policy: not implemented yet");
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
            connection::connect(
                &binary,
                &profile_path,
                &runtime_dir,
                config.openvpn.persist_tun,
            )
            .await?;
        }
        Command::Disconnect => {
            if connection::disconnect(&runtime_dir).await? {
                println!("Managed OpenVPN connection stopped");
            } else {
                println!("No managed OpenVPN connection is active");
            }
        }
        Command::Recover => {
            if connection::recover(&runtime_dir).await? {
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
            bail!("DNS and domain-route synchronization are not implemented yet")
        }
    }

    Ok(())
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
    use super::parse_effective_uid;

    #[test]
    fn parses_effective_uid_output() {
        assert_eq!(parse_effective_uid(b"0\n").unwrap(), 0);
        assert_eq!(parse_effective_uid(b"501\n").unwrap(), 501);
        assert!(parse_effective_uid(b"not a uid\n").is_err());
    }
}
