use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::domain::DomainPattern;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedResolverState {
    directory_was_absent: bool,
    resolvers: Vec<ScopedResolver>,
}

impl ScopedResolverState {
    pub fn domains(&self) -> impl Iterator<Item = &str> {
        self.resolvers
            .iter()
            .map(|resolver| resolver.domain.as_str())
    }

    pub fn nameservers(&self) -> &[IpAddr] {
        self.resolvers
            .first()
            .map_or(&[], |resolver| resolver.nameservers.as_slice())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ScopedResolver {
    domain: String,
    nameservers: Vec<IpAddr>,
    lease_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub removed: Vec<String>,
    pub ownership_lost: Vec<String>,
}

pub fn system_resolver_dir() -> &'static Path {
    Path::new("/etc/resolver")
}

pub fn prepare(
    domains: &[String],
    nameservers: &[IpAddr],
    resolver_dir: &Path,
) -> Result<Option<ScopedResolverState>> {
    if domains.is_empty() || nameservers.is_empty() {
        return Ok(None);
    }
    validate_nameservers(nameservers)?;

    let directory_was_absent = match fs::symlink_metadata(resolver_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!(
                "DNS resolver directory {} is not a real directory",
                resolver_dir.display()
            );
        }
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "could not inspect DNS resolver directory {}",
                    resolver_dir.display()
                )
            });
        }
    };

    let lease_id = new_lease_id();
    let mut resolvers = Vec::with_capacity(domains.len());
    for value in domains {
        let pattern = DomainPattern::parse(value)
            .with_context(|| format!("invalid DNS resolver domain {value:?}"))?;
        let domain = pattern.as_str();
        if domain.starts_with("*.") {
            bail!("wildcard DNS resolver scopes are not supported; configure exact hostnames");
        }
        let path = resolver_dir.join(&domain);
        match fs::symlink_metadata(&path) {
            Ok(_) => bail!(
                "resolver configuration {} already exists; Moses will not overwrite it",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("could not inspect resolver file {}", path.display())
                });
            }
        }
        if resolvers
            .iter()
            .any(|resolver: &ScopedResolver| resolver.domain == domain)
        {
            bail!("duplicate DNS resolver domain {domain}");
        }
        resolvers.push(ScopedResolver {
            domain,
            nameservers: nameservers.to_vec(),
            lease_id: lease_id.clone(),
        });
    }

    Ok(Some(ScopedResolverState {
        directory_was_absent,
        resolvers,
    }))
}

pub fn apply(state: &ScopedResolverState, resolver_dir: &Path) -> Result<()> {
    validate_state(state)?;
    let result = apply_files(state, resolver_dir);
    if let Err(error) = result {
        return match restore(state, resolver_dir) {
            Ok(report) if report.ownership_lost.is_empty() => {
                Err(error).context("DNS resolver apply failed; created settings were rolled back")
            }
            Ok(report) => bail!(
                "{error:#}; rollback left externally changed resolver settings untouched: {}",
                report.ownership_lost.join(", ")
            ),
            Err(rollback_error) => bail!(
                "{error:#}; DNS resolver rollback also failed: {rollback_error:#}; run `moses recover`"
            ),
        };
    }
    Ok(())
}

pub fn restore(state: &ScopedResolverState, resolver_dir: &Path) -> Result<RestoreReport> {
    validate_state(state)?;
    let mut report = RestoreReport::default();
    let directory_metadata = match fs::symlink_metadata(resolver_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!(
                "DNS resolver directory {} is not a real directory",
                resolver_dir.display()
            );
        }
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "could not inspect DNS resolver directory {}",
                    resolver_dir.display()
                )
            });
        }
    };
    for resolver in &state.resolvers {
        let staging = staging_path(resolver_dir, resolver);
        match fs::symlink_metadata(&staging) {
            Ok(metadata)
                if !metadata.file_type().is_symlink()
                    && metadata.is_file()
                    && fs::read(&staging).ok().as_deref()
                        == Some(resolver_contents(resolver).as_bytes()) =>
            {
                fs::remove_file(&staging).with_context(|| {
                    format!(
                        "could not remove DNS resolver staging file {}",
                        staging.display()
                    )
                })?;
            }
            Ok(_) => report.ownership_lost.push(resolver.domain.clone()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "could not inspect DNS resolver staging file {}",
                        staging.display()
                    )
                });
            }
        }

        if directory_metadata.is_none() {
            continue;
        }
        let path = resolver_dir.join(&resolver.domain);
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "could not inspect Moses DNS resolver file {}",
                        path.display()
                    )
                });
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            report.ownership_lost.push(resolver.domain.clone());
            continue;
        }
        let contents = fs::read(&path)
            .with_context(|| format!("could not read DNS resolver file {}", path.display()))?;
        if contents == resolver_contents(resolver).as_bytes() {
            fs::remove_file(&path).with_context(|| {
                format!("could not remove DNS resolver file {}", path.display())
            })?;
            report.removed.push(resolver.domain.clone());
        } else {
            report.ownership_lost.push(resolver.domain.clone());
        }
    }

    if directory_metadata.is_some() {
        File::open(resolver_dir)
            .and_then(|directory| directory.sync_all())
            .with_context(|| {
                format!(
                    "could not sync DNS resolver directory {}",
                    resolver_dir.display()
                )
            })?;
    }
    if let Some(parent) = resolver_dir.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .with_context(|| format!("could not sync DNS resolver parent {}", parent.display()))?;
    }
    if state.directory_was_absent {
        match fs::remove_dir(resolver_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "could not remove empty DNS resolver directory {}",
                        resolver_dir.display()
                    )
                });
            }
        }
    }
    Ok(report)
}

fn apply_files(state: &ScopedResolverState, resolver_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(resolver_dir) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            bail!(
                "DNS resolver directory {} is not a real directory",
                resolver_dir.display()
            );
        }
        Ok(_) if state.directory_was_absent => {
            bail!("DNS resolver directory appeared after Moses prepared its DNS transaction");
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !state.directory_was_absent {
                bail!(
                    "DNS resolver directory disappeared after Moses prepared its DNS transaction"
                );
            }
            fs::create_dir(resolver_dir).with_context(|| {
                format!(
                    "could not create DNS resolver directory {}",
                    resolver_dir.display()
                )
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(resolver_dir, fs::Permissions::from_mode(0o755))?;
            }
        }
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "could not inspect DNS resolver directory {}",
                    resolver_dir.display()
                )
            });
        }
    }

    for resolver in &state.resolvers {
        let path = resolver_dir.join(&resolver.domain);
        match fs::symlink_metadata(&path) {
            Ok(metadata)
                if !metadata.file_type().is_symlink()
                    && metadata.is_file()
                    && fs::read(&path).ok().as_deref()
                        == Some(resolver_contents(resolver).as_bytes()) =>
            {
                continue;
            }
            Ok(_) => bail!(
                "resolver configuration {} appeared or changed; refusing to overwrite it",
                path.display()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("could not inspect resolver file {}", path.display())
                });
            }
        }

        let staging = staging_path(resolver_dir, resolver);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
        }
        let mut file = options.open(&staging).with_context(|| {
            format!(
                "could not create DNS resolver staging file {}",
                staging.display()
            )
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.write_all(resolver_contents(resolver).as_bytes())
            .and_then(|()| file.sync_all())
            .with_context(|| {
                format!(
                    "could not write DNS resolver staging file {}",
                    staging.display()
                )
            })?;
        fs::hard_link(&staging, &path).with_context(|| {
            format!(
                "could not atomically install DNS resolver file {}; it may have appeared concurrently",
                path.display()
            )
        })?;
        fs::remove_file(&staging).with_context(|| {
            format!(
                "could not remove DNS resolver staging file {}",
                staging.display()
            )
        })?;
    }
    File::open(resolver_dir)
        .and_then(|directory| directory.sync_all())
        .with_context(|| {
            format!(
                "could not sync DNS resolver directory {}",
                resolver_dir.display()
            )
        })?;
    Ok(())
}

fn validate_state(state: &ScopedResolverState) -> Result<()> {
    if state.resolvers.is_empty() {
        bail!("DNS resolver journal contains no resolver entries");
    }
    let mut domains: Vec<&str> = Vec::new();
    let first = &state.resolvers[0];
    for resolver in &state.resolvers {
        let parsed = DomainPattern::parse(&resolver.domain)?;
        if parsed.as_str() != resolver.domain || resolver.domain.starts_with("*.") {
            bail!("DNS resolver journal contains an invalid domain scope");
        }
        if domains.contains(&resolver.domain.as_str()) {
            bail!("DNS resolver journal contains a duplicate domain scope");
        }
        domains.push(resolver.domain.as_str());
        if resolver.lease_id.is_empty()
            || !resolver
                .lease_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            bail!("DNS resolver journal contains an invalid lease identifier");
        }
        if resolver.nameservers != first.nameservers || resolver.lease_id != first.lease_id {
            bail!("DNS resolver journal contains inconsistent ownership data");
        }
        validate_nameservers(&resolver.nameservers)?;
    }
    Ok(())
}

pub(super) fn validate_nameservers(nameservers: &[IpAddr]) -> Result<()> {
    if nameservers.is_empty() {
        bail!("at least one VPN DNS server must be configured");
    }
    for address in nameservers {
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
            bail!("VPN DNS server {address} is not a usable unicast address");
        }
    }
    Ok(())
}

fn resolver_contents(resolver: &ScopedResolver) -> String {
    let mut contents = format!("# Moses-managed resolver lease {}\n", resolver.lease_id);
    for nameserver in &resolver.nameservers {
        contents.push_str(&format!("nameserver {nameserver}\n"));
    }
    contents
}

fn staging_path(resolver_dir: &Path, resolver: &ScopedResolver) -> PathBuf {
    resolver_dir.parent().unwrap_or(resolver_dir).join(format!(
        ".moses-resolver-{}-{}.tmp",
        resolver.lease_id, resolver.domain
    ))
}

fn new_lease_id() -> String {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{timestamp}", std::process::id())
}

#[cfg(test)]
mod tests {
    use std::{fs, net::IpAddr};

    use super::{apply, prepare, resolver_contents, restore, staging_path};

    fn servers() -> Vec<IpAddr> {
        vec![
            "10.20.0.53".parse().unwrap(),
            "2001:db8::53".parse().unwrap(),
        ]
    }

    #[test]
    fn applies_scoped_resolvers_and_removes_only_unchanged_owned_files() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        let domains = vec!["api.company.com".to_owned()];
        let state = prepare(&domains, &servers(), &resolver_dir)
            .unwrap()
            .unwrap();

        apply(&state, &resolver_dir).unwrap();
        let path = resolver_dir.join("api.company.com");
        let contents = fs::read_to_string(&path).unwrap();
        assert!(contents.contains("nameserver 10.20.0.53\n"));
        assert!(contents.contains("nameserver 2001:db8::53\n"));

        let report = restore(&state, &resolver_dir).unwrap();
        assert_eq!(report.removed, vec!["api.company.com"]);
        assert!(report.ownership_lost.is_empty());
        assert!(!path.exists());
        assert!(!resolver_dir.exists());
    }

    #[test]
    fn refuses_to_overwrite_an_existing_resolver_file() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        fs::create_dir(&resolver_dir).unwrap();
        let path = resolver_dir.join("api.company.com");
        fs::write(&path, "nameserver 192.0.2.53\n").unwrap();

        assert!(prepare(&["api.company.com".to_owned()], &servers(), &resolver_dir).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "nameserver 192.0.2.53\n");
    }

    #[test]
    fn leaves_resolver_settings_that_changed_after_apply_untouched() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        let state = prepare(&["api.company.com".to_owned()], &servers(), &resolver_dir)
            .unwrap()
            .unwrap();
        apply(&state, &resolver_dir).unwrap();
        let path = resolver_dir.join("api.company.com");
        fs::write(&path, "nameserver 192.0.2.53\n").unwrap();

        let report = restore(&state, &resolver_dir).unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(report.ownership_lost, vec!["api.company.com"]);
        assert_eq!(fs::read_to_string(path).unwrap(), "nameserver 192.0.2.53\n");
    }

    #[test]
    fn partial_apply_rolls_back_files_written_by_moses() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        fs::create_dir(&resolver_dir).unwrap();
        let state = prepare(
            &[
                "api.company.com".to_owned(),
                "grafana.company.com".to_owned(),
            ],
            &servers(),
            &resolver_dir,
        )
        .unwrap()
        .unwrap();
        fs::create_dir(resolver_dir.join("grafana.company.com")).unwrap();

        assert!(apply(&state, &resolver_dir).is_err());
        assert!(!resolver_dir.join("api.company.com").exists());
        assert!(resolver_dir.join("grafana.company.com").is_dir());
    }

    #[test]
    fn recovery_is_idempotent_when_a_resolver_file_was_already_removed() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        let state = prepare(&["api.company.com".to_owned()], &servers(), &resolver_dir)
            .unwrap()
            .unwrap();
        apply(&state, &resolver_dir).unwrap();
        fs::remove_file(resolver_dir.join("api.company.com")).unwrap();

        assert!(
            restore(&state, &resolver_dir)
                .unwrap()
                .ownership_lost
                .is_empty()
        );
        assert!(!resolver_dir.exists());
    }

    #[test]
    fn recovery_cleans_installed_and_staged_resolvers_after_interruption() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        fs::create_dir(&resolver_dir).unwrap();
        let state = prepare(
            &[
                "api.company.com".to_owned(),
                "grafana.company.com".to_owned(),
            ],
            &servers(),
            &resolver_dir,
        )
        .unwrap()
        .unwrap();
        let installed = &state.resolvers[0];
        let staged = &state.resolvers[1];
        fs::write(
            resolver_dir.join(&installed.domain),
            resolver_contents(installed),
        )
        .unwrap();
        let staged_path = staging_path(&resolver_dir, staged);
        fs::write(&staged_path, resolver_contents(staged)).unwrap();

        let report = restore(&state, &resolver_dir).unwrap();
        assert_eq!(report.removed, vec![installed.domain.clone()]);
        assert!(report.ownership_lost.is_empty());
        assert!(!resolver_dir.join(&installed.domain).exists());
        assert!(!resolver_dir.join(&staged.domain).exists());
        assert!(!staged_path.exists());

        let repeated = restore(&state, &resolver_dir).unwrap();
        assert!(repeated.removed.is_empty());
        assert!(repeated.ownership_lost.is_empty());
    }

    #[test]
    fn refuses_wildcard_resolver_scopes_and_invalid_domain_paths() {
        let temporary = tempfile::tempdir().unwrap();
        let resolver_dir = temporary.path().join("resolver");
        assert!(prepare(&["*.company.com".to_owned()], &servers(), &resolver_dir).is_err());
        assert!(prepare(&["../company.com".to_owned()], &servers(), &resolver_dir).is_err());
    }
}
