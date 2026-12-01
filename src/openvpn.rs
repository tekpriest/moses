use std::{
    env,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{process::Command, time::timeout};

const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVpnBinary {
    pub path: PathBuf,
    pub version: String,
}

impl OpenVpnBinary {
    pub async fn discover(configured: &Path) -> Result<Self> {
        let path = locate_binary(configured)?;
        Self::verify(path).await
    }

    pub async fn verify(path: PathBuf) -> Result<Self> {
        if !path.is_file() || !is_executable(&path) {
            bail!(
                "OpenVPN binary is not an executable file: {}",
                path.display()
            );
        }

        let output = timeout(
            VERSION_TIMEOUT,
            Command::new(&path)
                .arg("--version")
                .kill_on_drop(true)
                .output(),
        )
        .await
        .context("timed out while checking the OpenVPN version")?
        .with_context(|| format!("could not execute OpenVPN at {}", path.display()))?;

        if !output.status.success() {
            bail!(
                "OpenVPN --version failed with exit status {}",
                output.status
            );
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let version = parse_openvpn_version(&stdout)
            .or_else(|| parse_openvpn_version(&stderr))
            .context("executable did not identify itself as OpenVPN 2.x")?;
        if !supports_pull_filters(&version) {
            bail!(
                "OpenVPN {version} is too old; Moses requires OpenVPN 2.4 or newer for safe pushed-DNS handling"
            );
        }

        Ok(Self { path, version })
    }
}

fn locate_binary(configured: &Path) -> Result<PathBuf> {
    if configured.components().count() > 1 || configured.is_absolute() {
        if configured.is_file() && is_executable(configured) {
            return Ok(configured.to_path_buf());
        }
        bail!(
            "configured OpenVPN binary is not executable: {}",
            configured.display()
        );
    }

    if let Some(path) = env::var_os("PATH") {
        for directory in env::split_paths(&path) {
            let candidate = directory.join(configured);
            if candidate.is_file() && is_executable(&candidate) {
                return Ok(candidate);
            }
        }
    }

    for candidate in [
        PathBuf::from("/opt/homebrew/sbin/openvpn"),
        PathBuf::from("/usr/local/sbin/openvpn"),
        PathBuf::from("/opt/homebrew/bin/openvpn"),
        PathBuf::from("/usr/local/bin/openvpn"),
    ] {
        if candidate.is_file() && is_executable(&candidate) {
            return Ok(candidate);
        }
    }

    bail!(
        "OpenVPN 2.4 or newer was not found; install it and set openvpn.binary in the Moses config"
    )
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs_permissions(path).is_some_and(|permissions| permissions.mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

#[cfg(unix)]
fn fs_permissions(path: &Path) -> Option<std::fs::Permissions> {
    std::fs::metadata(path)
        .ok()
        .map(|metadata| metadata.permissions())
}

fn parse_openvpn_version(output: &str) -> Option<String> {
    for line in output.lines() {
        let Some(remainder) = line.trim().strip_prefix("OpenVPN ") else {
            continue;
        };
        let version = remainder.split_whitespace().next()?;
        let mut parts = version.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts.next()?.parse::<u32>().ok()?;
        let patch = parts.next()?.parse::<u32>().ok()?;
        if parts.next().is_none() && major == 2 {
            return Some(format!("{major}.{minor}.{patch}"));
        }
    }
    None
}

fn supports_pull_filters(version: &str) -> bool {
    let mut parts = version
        .split('.')
        .filter_map(|part| part.parse::<u32>().ok());
    matches!((parts.next(), parts.next()), (Some(2), Some(minor)) if minor >= 4)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::{OpenVpnBinary, parse_openvpn_version, supports_pull_filters};

    #[test]
    fn parses_only_openvpn_two_versions() {
        assert_eq!(
            parse_openvpn_version("OpenVPN 2.6.12 arm64-apple-darwin"),
            Some("2.6.12".into())
        );
        assert_eq!(parse_openvpn_version("OpenVPN 3.0.0"), None);
        assert_eq!(parse_openvpn_version("not OpenVPN 2.6.12"), None);
        assert!(!supports_pull_filters("2.3.18"));
        assert!(supports_pull_filters("2.4.0"));
        assert!(supports_pull_filters("2.7.9"));
    }

    #[tokio::test]
    async fn verifies_binary_using_an_isolated_mock_executable() {
        let directory = tempfile::tempdir().unwrap();
        let executable = directory.path().join("openvpn-mock");
        fs::write(
            &executable,
            "#!/bin/sh\nprintf '%s\\n' 'OpenVPN 2.6.12 test-build'\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

        let verified = OpenVpnBinary::verify(executable.clone()).await.unwrap();
        assert_eq!(verified.path, executable);
        assert_eq!(verified.version, "2.6.12");
    }
}
