use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions},
    io::Write,
    net::IpAddr,
    path::Path,
};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::scoped::validate_nameservers;

pub const OPENVPN_UP_HOOK_ENV: &str = "MOSES_INTERNAL_OPENVPN_UP_HOOK";
pub const PUSHED_DNS_CAPTURE_ENV: &str = "MOSES_PUSHED_DNS_CAPTURE";
pub const OPENVPN_UP_HOOK_VALUE: &str = "capture-pushed-dns-v1";
const CAPTURE_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushedDnsCapture {
    version: u32,
    nameservers: Vec<IpAddr>,
}

pub fn is_openvpn_up_hook() -> bool {
    env::var_os(OPENVPN_UP_HOOK_ENV)
        .is_some_and(|value| value == std::ffi::OsStr::new(OPENVPN_UP_HOOK_VALUE))
}

pub fn capture_from_environment() -> Result<()> {
    let path =
        env::var_os(PUSHED_DNS_CAPTURE_ENV).context("OpenVPN DNS capture path is missing")?;
    let mut options = BTreeMap::new();
    for (key, value) in env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        let Some(index) = key.strip_prefix("foreign_option_") else {
            continue;
        };
        let index = index
            .parse::<u32>()
            .context("OpenVPN supplied a malformed pushed-option index")?;
        let value = value
            .into_string()
            .map_err(|_| anyhow::anyhow!("OpenVPN supplied a non-text pushed option"))?;
        if options.insert(index, value).is_some() {
            bail!("OpenVPN supplied duplicate pushed-option indexes");
        }
    }

    let nameservers = parse_pushed_dns(options.values().map(String::as_str))?;
    write_capture(Path::new(&path), &nameservers)
}

pub fn read_capture(path: &Path) -> Result<Vec<IpAddr>> {
    validate_parent(path)?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("could not inspect pushed DNS capture {}", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("pushed DNS capture is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("pushed DNS capture permissions are broader than 0600");
        }
    }
    let contents = fs::read_to_string(path)
        .with_context(|| format!("could not read pushed DNS capture {}", path.display()))?;
    let capture: PushedDnsCapture =
        toml::from_str(&contents).context("pushed DNS capture has an invalid format")?;
    if capture.version != CAPTURE_VERSION {
        bail!("unsupported pushed DNS capture version {}", capture.version);
    }
    validate_capture_nameservers(&capture.nameservers)?;
    Ok(capture.nameservers)
}

pub fn remove_capture_if_present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            read_capture(path)?;
            fs::remove_file(path).with_context(|| {
                format!("could not remove pushed DNS capture {}", path.display())
            })?;
            if let Some(parent) = path.parent() {
                File::open(parent)?.sync_all()?;
            }
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error)
            .with_context(|| format!("could not inspect pushed DNS capture {}", path.display())),
    }
}

pub fn openvpn_command(path: &Path) -> Result<String> {
    let path = path
        .to_str()
        .context("Moses executable path is not valid UTF-8 for OpenVPN's up hook")?;
    Ok(format!(
        "\"{}\"",
        path.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn parse_pushed_dns<'a>(options: impl Iterator<Item = &'a str>) -> Result<Vec<IpAddr>> {
    let mut nameservers = Vec::new();
    let mut seen = BTreeSet::new();
    for option in options {
        let mut fields = option.split_ascii_whitespace();
        let Some(directive) = fields.next() else {
            continue;
        };
        let Some(kind) = fields.next() else {
            continue;
        };
        if !directive.eq_ignore_ascii_case("dhcp-option")
            || !(kind.eq_ignore_ascii_case("DNS") || kind.eq_ignore_ascii_case("DNS6"))
        {
            continue;
        }
        let Some(address) = fields.next() else {
            bail!("OpenVPN pushed a DNS option without a server address");
        };
        if fields.next().is_some() {
            bail!("OpenVPN pushed a DNS option with unexpected extra fields");
        }
        let address = address
            .parse::<IpAddr>()
            .context("OpenVPN pushed a DNS option with an invalid server address")?;
        if seen.insert(address) {
            nameservers.push(address);
        }
    }
    validate_capture_nameservers(&nameservers)?;
    Ok(nameservers)
}

fn validate_capture_nameservers(nameservers: &[IpAddr]) -> Result<()> {
    if nameservers.is_empty() {
        return Ok(());
    }
    validate_nameservers(nameservers)?;
    let unique = nameservers.iter().collect::<BTreeSet<_>>();
    if unique.len() != nameservers.len() {
        bail!("pushed DNS capture contains duplicate server addresses");
    }
    Ok(())
}

fn write_capture(path: &Path, nameservers: &[IpAddr]) -> Result<()> {
    validate_parent(path)?;
    validate_capture_nameservers(nameservers)?;
    let capture = PushedDnsCapture {
        version: CAPTURE_VERSION,
        nameservers: nameservers.to_vec(),
    };
    let contents = toml::to_string(&capture).context("could not serialize pushed DNS capture")?;
    match fs::symlink_metadata(path) {
        Ok(_) if read_capture(path)?.as_slice() == nameservers => return Ok(()),
        Ok(_) => bail!("pushed DNS capture already exists with different contents"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!("could not inspect pushed DNS capture {}", path.display())
            });
        }
    }

    let parent = path
        .parent()
        .context("pushed DNS capture path has no parent directory")?;
    let temporary = parent.join(format!(".pushed-dns-{}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temporary).with_context(|| {
        format!(
            "could not create pushed DNS staging file {}",
            temporary.display()
        )
    })?;
    let result = (|| -> Result<()> {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::hard_link(&temporary, path).with_context(|| {
            format!(
                "could not atomically install pushed DNS capture {}",
                path.display()
            )
        })?;
        fs::remove_file(&temporary)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn validate_parent(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("pushed DNS capture path has no parent directory")?;
    let metadata = fs::symlink_metadata(parent).with_context(|| {
        format!(
            "could not inspect pushed DNS directory {}",
            parent.display()
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("pushed DNS capture directory is not a real directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("pushed DNS capture directory permissions are broader than 0700");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, net::IpAddr};

    use super::{
        openvpn_command, parse_pushed_dns, read_capture, remove_capture_if_present, write_capture,
    };

    fn private_tempdir() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        directory
    }

    #[test]
    fn captures_only_validated_dns_and_dns6_pushes() {
        let options = [
            "route 10.0.0.0 255.0.0.0",
            "dhcp-option DNS 10.20.0.53",
            "dhcp-option DOMAIN company.example",
            "dhcp-option DNS6 2001:db8::53",
            "dhcp-option DNS 10.20.0.53",
        ];
        assert_eq!(
            parse_pushed_dns(options.into_iter()).unwrap(),
            vec![
                "10.20.0.53".parse::<IpAddr>().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn invalid_or_unusable_pushed_dns_fails_closed() {
        assert!(parse_pushed_dns(["dhcp-option DNS not-an-address"].into_iter()).is_err());
        assert!(parse_pushed_dns(["dhcp-option DNS 127.0.0.1"].into_iter()).is_err());
        assert!(parse_pushed_dns(["dhcp-option DNS"].into_iter()).is_err());
    }

    #[test]
    fn capture_is_private_atomic_and_removed_only_when_valid() {
        let directory = private_tempdir();
        let path = directory.path().join("pushed-dns.toml");
        let servers = vec!["10.20.0.53".parse().unwrap()];

        write_capture(&path, &servers).unwrap();
        assert_eq!(read_capture(&path).unwrap(), servers);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(remove_capture_if_present(&path).unwrap());
        assert!(!remove_capture_if_present(&path).unwrap());
    }

    #[test]
    fn capture_does_not_replace_existing_or_changed_files() {
        let directory = private_tempdir();
        let path = directory.path().join("pushed-dns.toml");
        let original = vec!["10.20.0.53".parse().unwrap()];
        write_capture(&path, &original).unwrap();
        assert!(write_capture(&path, &["10.20.0.54".parse().unwrap()]).is_err());

        fs::write(&path, "externally changed").unwrap();
        assert!(remove_capture_if_present(&path).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "externally changed");
    }

    #[test]
    fn openvpn_command_quotes_paths_without_shell_expansion() {
        assert_eq!(
            openvpn_command(std::path::Path::new("/Applications/Moses App/moses")).unwrap(),
            "\"/Applications/Moses App/moses\""
        );
    }
}
