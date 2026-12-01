use std::{
    env,
    fs::{self, OpenOptions},
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::domain::DomainPattern;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub general: GeneralConfig,
    pub openvpn: OpenVpnConfig,
    pub routing: RoutingConfig,
    pub dns: DnsConfig,
    pub domains: DomainConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    pub log_level: String,
    pub dns_refresh_interval: u64,
    pub interface_detection: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenVpnConfig {
    pub binary: PathBuf,
    pub profile: Option<PathBuf>,
    pub management_port: u16,
    pub persist_tun: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub ipv4: bool,
    pub ipv6: bool,
    pub strict: bool,
    pub restore_on_disconnect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub mode: String,
    pub preserve_vpn_dns: bool,
    pub prevent_dns_leaks: bool,
    pub vpn_servers: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DomainConfig {
    pub include: Vec<String>,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            log_level: "info".to_owned(),
            dns_refresh_interval: 300,
            interface_detection: "auto".to_owned(),
        }
    }
}

impl Default for OpenVpnConfig {
    fn default() -> Self {
        Self {
            binary: PathBuf::from("openvpn"),
            profile: None,
            management_port: 0,
            persist_tun: true,
        }
    }
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            ipv4: true,
            ipv6: true,
            strict: true,
            restore_on_disconnect: true,
        }
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            mode: "system".to_owned(),
            preserve_vpn_dns: true,
            prevent_dns_leaks: true,
            vpn_servers: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let config = match fs::read_to_string(path) {
            Ok(contents) => toml::from_str(&contents)
                .with_context(|| format!("invalid Moses config at {}", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(error) => {
                return Err(error).with_context(|| format!("could not read {}", path.display()));
            }
        };
        config.validate()?;
        Ok(config)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let parent = path
            .parent()
            .context("configuration path has no parent directory")?;
        fs::create_dir_all(parent)
            .with_context(|| format!("could not create {}", parent.display()))?;
        if default_config_path().is_ok_and(|default_path| default_path == path) {
            create_private_dir(parent)?;
        }

        let contents = toml::to_string_pretty(self).context("could not serialize config")?;
        let temporary = parent.join(format!(".config.toml.tmp-{}", std::process::id()));
        let write_result = (|| -> Result<()> {
            let mut file = private_file(&temporary)?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            fs::rename(&temporary, path)
                .with_context(|| format!("could not replace config at {}", path.display()))?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        write_result
    }

    pub fn validate(&self) -> Result<()> {
        if self.openvpn.management_port != 0 {
            bail!(
                "openvpn.management_port must be 0; Moses uses a private Unix-domain management socket"
            );
        }
        if self.general.dns_refresh_interval == 0 {
            bail!("general.dns_refresh_interval must be greater than zero");
        }
        if !matches!(
            self.general.log_level.as_str(),
            "trace" | "debug" | "info" | "warn" | "error"
        ) {
            bail!("general.log_level must be trace, debug, info, warn, or error");
        }
        if self.general.interface_detection != "auto" {
            bail!("general.interface_detection currently supports only 'auto'");
        }
        if self.dns.mode != "system" {
            bail!("dns.mode currently supports only 'system'");
        }
        if !self.dns.vpn_servers.is_empty()
            && (!self.dns.preserve_vpn_dns || !self.dns.prevent_dns_leaks)
        {
            bail!(
                "dns.vpn_servers requires dns.preserve_vpn_dns and dns.prevent_dns_leaks to be enabled"
            );
        }
        let mut dns_servers = std::collections::BTreeSet::new();
        for address in &self.dns.vpn_servers {
            let invalid = match address {
                IpAddr::V4(address) => {
                    address.is_unspecified()
                        || address.is_loopback()
                        || address.is_multicast()
                        || address.is_broadcast()
                        || address.is_link_local()
                }
                IpAddr::V6(address) => {
                    address.is_unspecified()
                        || address.is_loopback()
                        || address.is_multicast()
                        || address.segments()[0] & 0xffc0 == 0xfe80
                }
            };
            if invalid {
                bail!("dns.vpn_servers contains unusable address {address}");
            }
            if !dns_servers.insert(address) {
                bail!("dns.vpn_servers contains duplicate address {address}");
            }
        }
        let mut canonical_domains = Vec::new();
        for domain in &self.domains.include {
            let parsed = DomainPattern::parse(domain)
                .with_context(|| format!("invalid configured domain {domain:?}"))?;
            if canonical_domains.contains(&parsed.as_str()) {
                bail!("duplicate configured domain {domain:?}");
            }
            canonical_domains.push(parsed.as_str());
        }
        Ok(())
    }

    pub fn add_domain(&mut self, value: &str) -> Result<bool> {
        let parsed = DomainPattern::parse(value)?;
        let canonical = parsed.as_str();
        if self
            .domains
            .include
            .iter()
            .filter_map(|domain| DomainPattern::parse(domain).ok())
            .any(|domain| domain.as_str() == canonical)
        {
            return Ok(false);
        }
        self.domains.include.push(canonical);
        Ok(true)
    }

    pub fn remove_domain(&mut self, value: &str) -> Result<bool> {
        let canonical = DomainPattern::parse(value)?.as_str();
        let original_len = self.domains.include.len();
        self.domains.include.retain(|domain| {
            DomainPattern::parse(domain)
                .map(|parsed| parsed.as_str() != canonical)
                .unwrap_or(true)
        });
        Ok(self.domains.include.len() != original_len)
    }
}

pub fn default_config_path() -> Result<PathBuf> {
    let home = user_home_dir()?;
    let xdg_config_home = env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    config_path_for(&home, xdg_config_home.as_deref())
}

fn config_path_for(home: &Path, xdg_config_home: Option<&Path>) -> Result<PathBuf> {
    let config_home = match xdg_config_home {
        Some(path) if path.is_absolute() => path.to_path_buf(),
        Some(_) => bail!("XDG_CONFIG_HOME must be an absolute path"),
        None => home.join(".config"),
    };
    Ok(config_home.join("moses/config.toml"))
}

pub fn user_home_dir() -> Result<PathBuf> {
    if let Some(sudo_user) = env::var_os("SUDO_USER") {
        let sudo_user = sudo_user.to_str().context("SUDO_USER is not valid UTF-8")?;
        if sudo_user.is_empty() || sudo_user.contains('/') || sudo_user == "." || sudo_user == ".."
        {
            bail!("SUDO_USER is not a valid local account name");
        }
        let record = format!("/Users/{sudo_user}");
        let output = Command::new("/usr/bin/dscl")
            .arg(".")
            .arg("-read")
            .arg(record)
            .arg("NFSHomeDirectory")
            .output()
            .context("could not look up the invoking user's home directory with dscl")?;
        if !output.status.success() {
            bail!(
                "could not resolve SUDO_USER's home directory; use --config and --runtime-dir to specify paths"
            );
        }
        return parse_dscl_home(&output.stdout);
    }

    dirs::home_dir().context("could not determine the current user's home directory")
}

fn parse_dscl_home(output: &[u8]) -> Result<PathBuf> {
    let output =
        std::str::from_utf8(output).context("dscl returned invalid home-directory output")?;
    let home = output
        .lines()
        .find_map(|line| line.strip_prefix("NFSHomeDirectory: "))
        .context("dscl did not return the invoking user's home directory")?;
    let home = PathBuf::from(home);
    if !home.is_absolute() {
        bail!("dscl returned a non-absolute home directory");
    }
    Ok(home)
}

pub fn expand_home(path: &Path) -> Result<PathBuf> {
    let text = path.to_string_lossy();
    if text == "~" || text.starts_with("~/") {
        let home = user_home_dir()?;
        if text == "~" {
            return Ok(home);
        }
        return Ok(home.join(&text[2..]));
    }
    Ok(path.to_path_buf())
}

pub fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("could not create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub fn private_file(path: &Path) -> Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("could not safely create {}", path.display()))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{Config, config_path_for, parse_dscl_home};

    #[test]
    fn defaults_match_documented_safe_baseline() {
        let config = Config::default();
        assert_eq!(config.general.dns_refresh_interval, 300);
        assert!(config.routing.strict);
        assert!(config.routing.ipv4 && config.routing.ipv6);
        assert_eq!(config.openvpn.binary.to_string_lossy(), "openvpn");
        config.validate().unwrap();
    }

    #[test]
    fn rejects_invalid_and_duplicate_configured_domains() {
        let mut config = Config::default();
        config.domains.include = vec!["api.company.com".into(), "API.company.com".into()];
        assert!(config.validate().is_err());
        config.domains.include = vec!["not a domain".into()];
        assert!(config.validate().is_err());
        config.general.dns_refresh_interval = 0;
        assert!(config.validate().is_err());

        config = Config::default();
        config.openvpn.management_port = 7505;
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_explicit_vpn_dns_servers_and_required_policy() {
        let mut config = Config::default();
        config.dns.vpn_servers = vec!["10.20.0.53".parse().unwrap()];
        config.validate().unwrap();

        config.dns.vpn_servers = vec!["127.0.0.1".parse().unwrap()];
        assert!(config.validate().is_err());
        config.dns.vpn_servers = vec!["fe80::53".parse().unwrap()];
        assert!(config.validate().is_err());
        config.dns.vpn_servers = vec!["10.20.0.53".parse().unwrap(); 2];
        assert!(config.validate().is_err());
        config.dns.vpn_servers = vec!["10.20.0.53".parse().unwrap()];
        config.dns.prevent_dns_leaks = false;
        assert!(config.validate().is_err());
    }

    #[test]
    fn saves_and_reloads_configuration() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("nested/config.toml");
        let mut config = Config::default();
        config.add_domain("*.company.com").unwrap();
        config.save(&path).unwrap();
        let loaded = Config::load(&path).unwrap();
        assert_eq!(loaded.domains.include, vec!["*.company.com"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn custom_config_path_does_not_change_parent_directory_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let custom_directory = directory.path().join("moses");
        std::fs::create_dir(&custom_directory).unwrap();
        let path = custom_directory.join("config.toml");
        let config = Config::default();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&custom_directory, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            config.save(&path).unwrap();
            assert_eq!(
                std::fs::metadata(&custom_directory)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o755
            );
        }

        #[cfg(not(unix))]
        config.save(&path).unwrap();
    }

    #[test]
    fn configuration_path_uses_xdg_directory_or_dot_config_fallback() {
        let home = std::path::Path::new("/Users/alice");
        assert_eq!(
            config_path_for(home, None).unwrap(),
            home.join(".config/moses/config.toml")
        );
        assert_eq!(
            config_path_for(home, Some(std::path::Path::new("/custom/xdg"))).unwrap(),
            std::path::Path::new("/custom/xdg/moses/config.toml")
        );
        assert!(config_path_for(home, Some(std::path::Path::new("relative"))).is_err());
    }

    #[test]
    fn parses_invoking_users_home_from_directory_service_output() {
        assert_eq!(
            parse_dscl_home(b"NFSHomeDirectory: /Users/alice\n").unwrap(),
            std::path::PathBuf::from("/Users/alice")
        );
        assert!(parse_dscl_home(b"NFSHomeDirectory: relative\n").is_err());
        assert!(parse_dscl_home(b"Record not found\n").is_err());
    }

    #[test]
    fn add_and_remove_domains_are_case_insensitive() {
        let mut config = Config::default();
        assert!(config.add_domain("Grafana.Company.com").unwrap());
        assert!(!config.add_domain("grafana.company.com").unwrap());
        assert!(config.remove_domain("GRAFANA.company.com").unwrap());
        assert!(config.domains.include.is_empty());
        assert!(!config.remove_domain("grafana.company.com").unwrap());
    }
}
