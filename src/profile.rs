use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use anyhow::{Context, Result, bail};

use crate::config::{create_private_dir, private_file};

static IMPORT_COUNTER: AtomicU64 = AtomicU64::new(0);

const FILE_DIRECTIVES: &[&str] = &[
    "askpass",
    "auth-user-pass",
    "ca",
    "cert",
    "crl-verify",
    "dh",
    "extra-certs",
    "key",
    "pkcs12",
    "secret",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
];

const INLINE_BLOCKS: &[&str] = &[
    "ca",
    "cert",
    "crl-verify",
    "dh",
    "extra-certs",
    "key",
    "pkcs12",
    "secret",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSummary {
    pub path: PathBuf,
    pub bytes: u64,
    pub directives: usize,
    pub embedded_blocks: usize,
    pub external_files: usize,
}

#[derive(Debug, Clone)]
struct Token {
    value: String,
    start: usize,
    end: usize,
}

pub fn validate(path: &Path) -> Result<ProfileSummary> {
    let path = path
        .canonicalize()
        .with_context(|| format!("could not access profile {}", path.display()))?;
    let contents = fs::read_to_string(&path)
        .with_context(|| format!("could not read profile {}", path.display()))?;
    let (directives, embedded_blocks) = validate_text(&contents)
        .with_context(|| format!("invalid OpenVPN profile {}", path.display()))?;
    let mut visited = HashSet::new();
    let mut external_files = 0;
    validate_dependencies(&path, &mut visited, &mut external_files)?;

    Ok(ProfileSummary {
        path,
        bytes: contents.len() as u64,
        directives,
        embedded_blocks,
        external_files,
    })
}

pub fn validate_for_managed_connection(path: &Path) -> Result<()> {
    validate(path)?;
    let mut visited = HashSet::new();
    validate_managed_directives(path, &mut visited)
}

pub fn import(source: &Path, config_dir: &Path) -> Result<PathBuf> {
    let source = source
        .canonicalize()
        .with_context(|| format!("could not access source profile {}", source.display()))?;
    let metadata = fs::metadata(&source)?;
    if !metadata.is_file() {
        bail!(
            "OpenVPN profile is not a regular file: {}",
            source.display()
        );
    }
    validate(&source)?;

    let file_name = source
        .file_name()
        .context("profile path has no file name")?
        .to_os_string();
    let stem = source
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("profile");
    let safe_stem = safe_component(stem);
    let profiles = config_dir.join("profiles");
    create_private_dir(&profiles)?;
    let final_dir = profiles.join(safe_stem);
    if final_dir.exists() {
        bail!(
            "managed profile already exists at {}; refusing to overwrite it",
            final_dir.display()
        );
    }

    let counter = IMPORT_COUNTER.fetch_add(1, Ordering::Relaxed);
    let staging = profiles.join(format!(".import-{}-{counter}", std::process::id()));
    fs::create_dir(&staging).with_context(|| {
        format!(
            "could not create profile staging directory {}",
            staging.display()
        )
    })?;
    create_private_dir(&staging)?;

    let staged_profile = staging.join(&file_name);
    let final_profile = final_dir.join(&file_name);
    let result = (|| -> Result<()> {
        let mut importer = Importer {
            staging_dir: staging.clone(),
            final_dir: final_dir.clone(),
            materialized: HashMap::new(),
            next_asset: 0,
        };
        let canonical = source.canonicalize()?;
        importer
            .materialized
            .insert(canonical.clone(), final_profile.clone());
        let contents = importer.rewrite_profile(&canonical, &staged_profile, &final_profile)?;
        write_private(&staged_profile, contents.as_bytes())?;
        fs::rename(&staging, &final_dir).with_context(|| {
            format!("could not finalize managed profile {}", final_dir.display())
        })?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    Ok(final_profile)
}

struct Importer {
    staging_dir: PathBuf,
    final_dir: PathBuf,
    materialized: HashMap<PathBuf, PathBuf>,
    next_asset: u64,
}

impl Importer {
    fn rewrite_profile(
        &mut self,
        source: &Path,
        staged: &Path,
        final_path: &Path,
    ) -> Result<String> {
        let contents = fs::read_to_string(source)
            .with_context(|| format!("could not read OpenVPN config {}", source.display()))?;
        validate_text(&contents)
            .with_context(|| format!("invalid OpenVPN config {}", source.display()))?;
        let mut output = String::with_capacity(contents.len());
        let mut inline_block: Option<String> = None;

        for line_with_ending in contents.split_inclusive('\n') {
            let line = line_with_ending.trim_end_matches(['\n', '\r']);
            let ending = &line_with_ending[line.len()..];
            let trimmed = line.trim();
            if let Some(block) = &inline_block {
                if trimmed.eq_ignore_ascii_case(&format!("</{block}>")) {
                    inline_block = None;
                }
                output.push_str(line);
                output.push_str(ending);
                continue;
            }
            if is_inline_start(trimmed) {
                inline_block = Some(trimmed[1..trimmed.len() - 1].to_ascii_lowercase());
                output.push_str(line);
                output.push_str(ending);
                continue;
            }

            let tokens = tokenize(line)?;
            let Some(directive) = tokens.first() else {
                output.push_str(line);
                output.push_str(ending);
                continue;
            };
            let directive_name = directive.value.to_ascii_lowercase();
            let is_config = directive_name == "config";
            let is_file = FILE_DIRECTIVES.contains(&directive_name.as_str());
            if !is_config && !is_file {
                output.push_str(line);
                output.push_str(ending);
                continue;
            }
            if tokens.len() < 2 {
                output.push_str(line);
                output.push_str(ending);
                continue;
            }
            if is_config && tokens.len() != 2 {
                bail!(
                    "unsupported extra arguments on 'config' directive in {}",
                    source.display()
                );
            }
            let reference = &tokens[1].value;
            if reference.eq_ignore_ascii_case("inline")
                || (directive_name == "auth-user-pass" && reference.eq_ignore_ascii_case("stdin"))
            {
                output.push_str(line);
                output.push_str(ending);
                continue;
            }

            let source_reference = resolve_reference(source, reference)?;
            let managed_reference = if is_config {
                self.materialize_config(&source_reference)?
            } else {
                self.materialize_asset(&source_reference)?
            };
            let replacement = quote_config_path(&managed_reference);
            output.push_str(&line[..tokens[1].start]);
            output.push_str(&replacement);
            output.push_str(&line[tokens[1].end..]);
            output.push_str(ending);
        }

        let _ = (staged, final_path);
        Ok(output)
    }

    fn materialize_config(&mut self, source: &Path) -> Result<PathBuf> {
        let canonical = source.canonicalize().with_context(|| {
            format!(
                "could not access referenced OpenVPN config {}",
                source.display()
            )
        })?;
        if let Some(path) = self.materialized.get(&canonical) {
            return Ok(path.clone());
        }
        ensure_regular_file(&canonical)?;
        let (staged_path, final_path) = self.allocate_asset(&canonical)?;
        self.materialized
            .insert(canonical.clone(), final_path.clone());
        let contents = self.rewrite_profile(&canonical, &staged_path, &final_path)?;
        write_private(&staged_path, contents.as_bytes())?;
        Ok(final_path)
    }

    fn materialize_asset(&mut self, source: &Path) -> Result<PathBuf> {
        let canonical = source.canonicalize().with_context(|| {
            format!(
                "could not access referenced OpenVPN file {}",
                source.display()
            )
        })?;
        if let Some(path) = self.materialized.get(&canonical) {
            return Ok(path.clone());
        }
        ensure_regular_file(&canonical)?;
        let (staged_path, final_path) = self.allocate_asset(&canonical)?;
        self.materialized
            .insert(canonical.clone(), final_path.clone());
        let bytes = fs::read(&canonical).with_context(|| {
            format!(
                "could not read referenced OpenVPN file {}",
                canonical.display()
            )
        })?;
        write_private(&staged_path, &bytes)?;
        Ok(final_path)
    }

    fn allocate_asset(&mut self, source: &Path) -> Result<(PathBuf, PathBuf)> {
        let assets = PathBuf::from("assets");
        let asset_name = source
            .file_name()
            .and_then(|value| value.to_str())
            .map(safe_component)
            .unwrap_or_else(|| "asset".to_owned());
        let relative = assets.join(format!("{}-{asset_name}", self.next_asset));
        self.next_asset += 1;
        let staged = self.staging_dir.join(&relative);
        let final_path = self.final_dir.join(relative);
        if let Some(parent) = staged.parent() {
            create_private_dir(parent)?;
        }
        Ok((staged, final_path))
    }
}

fn validate_dependencies(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    count: &mut usize,
) -> Result<()> {
    let canonical = path.canonicalize().with_context(|| {
        format!(
            "could not access referenced OpenVPN file {}",
            path.display()
        )
    })?;
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }
    ensure_regular_file(&canonical)?;
    let contents = fs::read_to_string(&canonical)
        .with_context(|| format!("could not read OpenVPN config {}", canonical.display()))?;
    validate_text(&contents)
        .with_context(|| format!("invalid OpenVPN config {}", canonical.display()))?;

    let mut inline_block: Option<String> = None;
    for line in contents.lines() {
        let trimmed = line.trim();
        if let Some(block) = &inline_block {
            if trimmed.eq_ignore_ascii_case(&format!("</{block}>")) {
                inline_block = None;
            }
            continue;
        }
        if is_inline_start(trimmed) {
            inline_block = Some(trimmed[1..trimmed.len() - 1].to_ascii_lowercase());
            continue;
        }
        let tokens = tokenize(line)?;
        let Some(directive) = tokens.first() else {
            continue;
        };
        let name = directive.value.to_ascii_lowercase();
        if name != "config" && !FILE_DIRECTIVES.contains(&name.as_str()) {
            continue;
        }
        if tokens.len() < 2 {
            continue;
        }
        let reference = &tokens[1].value;
        if reference.eq_ignore_ascii_case("inline")
            || (name == "auth-user-pass" && reference.eq_ignore_ascii_case("stdin"))
        {
            continue;
        }
        let referenced_path = resolve_reference(&canonical, reference)?;
        ensure_regular_file(&referenced_path)?;
        *count += 1;
        if name == "config" {
            if tokens.len() != 2 {
                bail!(
                    "unsupported extra arguments on 'config' directive in {}",
                    canonical.display()
                );
            }
            validate_dependencies(&referenced_path, visited, count)?;
        }
    }
    Ok(())
}

fn validate_managed_directives(path: &Path, visited: &mut HashSet<PathBuf>) -> Result<()> {
    let canonical = path.canonicalize().with_context(|| {
        format!(
            "could not access referenced OpenVPN file {}",
            path.display()
        )
    })?;
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }
    let contents = fs::read_to_string(&canonical)
        .with_context(|| format!("could not read OpenVPN config {}", canonical.display()))?;
    let mut inline_block: Option<String> = None;
    for (index, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(block) = &inline_block {
            if trimmed.eq_ignore_ascii_case(&format!("</{block}>")) {
                inline_block = None;
            }
            continue;
        }
        if is_inline_start(trimmed) {
            inline_block = Some(trimmed[1..trimmed.len() - 1].to_ascii_lowercase());
            continue;
        }
        let tokens = tokenize(line)?;
        let Some(directive) = tokens.first() else {
            continue;
        };
        let name = directive.value.to_ascii_lowercase();
        if managed_connection_forbidden_directive(&name) {
            bail!(
                "OpenVPN directive '{name}' in {} at line {} is not allowed for managed connections",
                canonical.display(),
                index + 1
            );
        }
        if name == "config" && tokens.len() >= 2 {
            let included = resolve_reference(&canonical, &tokens[1].value)?;
            validate_managed_directives(&included, visited)?;
        }
    }
    Ok(())
}

fn managed_connection_forbidden_directive(name: &str) -> bool {
    matches!(
        name,
        "route"
            | "route-ipv6"
            | "route-gateway"
            | "route-ipv6-gateway"
            | "redirect-gateway"
            | "redirect-private"
            | "route-nopull"
            | "pull-filter"
            | "up"
            | "up-restart"
            | "down"
            | "route-up"
            | "route-pre-down"
            | "ipchange"
            | "tls-verify"
            | "tls-crypt-v2-verify"
            | "auth-user-pass-verify"
            | "client-connect"
            | "client-disconnect"
            | "learn-address"
            | "plugin"
            | "iproute"
            | "management"
            | "management-client"
            | "management-client-user"
            | "management-client-group"
            | "management-hold"
            | "management-query-passwords"
            | "management-query-remote"
            | "management-query-proxy"
            | "script-security"
            | "setenv"
            | "setenv-safe"
            | "daemon"
            | "writepid"
            | "log"
            | "log-append"
            | "syslog"
            | "status"
            | "status-version"
            | "cd"
    )
}

fn validate_text(contents: &str) -> Result<(usize, usize)> {
    if contents.trim().is_empty() {
        bail!("profile is empty");
    }
    let mut block: Option<String> = None;
    let mut directives = 0;
    let mut embedded_blocks = 0;
    for (index, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(open) = &block {
            if trimmed.starts_with("<") && trimmed.ends_with(">") {
                let expected = format!("</{open}>");
                if trimmed.eq_ignore_ascii_case(&expected) {
                    block = None;
                    continue;
                }
                bail!("nested or mismatched inline block at line {}", index + 1);
            }
            continue;
        }
        if is_inline_start(trimmed) {
            block = Some(trimmed[1..trimmed.len() - 1].to_ascii_lowercase());
            embedded_blocks += 1;
            continue;
        }
        if trimmed.starts_with("</") && trimmed.ends_with('>') {
            let name = &trimmed[2..trimmed.len() - 1];
            if INLINE_BLOCKS.contains(&name.to_ascii_lowercase().as_str()) {
                bail!("unmatched inline block terminator at line {}", index + 1);
            }
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let tokens =
            tokenize(line).with_context(|| format!("malformed quoting at line {}", index + 1))?;
        if tokens.is_empty() {
            continue;
        }
        let name = tokens[0].value.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "remote" | "dev" | "proto" | "ca" | "cert" | "key"
        ) && tokens.len() < 2
        {
            bail!(
                "directive '{name}' is missing an argument at line {}",
                index + 1
            );
        }
        directives += 1;
    }
    if let Some(open) = block {
        bail!("unterminated inline block <{open}>");
    }
    Ok((directives, embedded_blocks))
}

fn tokenize(line: &str) -> Result<Vec<Token>> {
    let mut result = Vec::new();
    let mut index = 0;
    while index < line.len() {
        while index < line.len() && line.as_bytes()[index].is_ascii_whitespace() {
            index += 1;
        }
        if index == line.len() {
            break;
        }
        let start = index;
        let mut value = String::new();
        let mut quote = None;
        while index < line.len() {
            let byte = line.as_bytes()[index];
            if let Some(quote_byte) = quote {
                if byte == quote_byte {
                    quote = None;
                    index += 1;
                } else if quote_byte == b'"' && byte == b'\\' && index + 1 < line.len() {
                    index += 1;
                    let next = line[index..]
                        .chars()
                        .next()
                        .context("invalid quoted argument")?;
                    value.push(next);
                    index += next.len_utf8();
                } else {
                    let character = line[index..].chars().next().context("invalid argument")?;
                    value.push(character);
                    index += character.len_utf8();
                }
            } else if byte.is_ascii_whitespace() {
                break;
            } else if byte == b'\'' || byte == b'"' {
                quote = Some(byte);
                index += 1;
            } else {
                let character = line[index..].chars().next().context("invalid argument")?;
                value.push(character);
                index += character.len_utf8();
            }
        }
        if quote.is_some() {
            bail!("unterminated quoted argument");
        }
        result.push(Token {
            value,
            start,
            end: index,
        });
    }
    Ok(result)
}

fn resolve_reference(profile: &Path, reference: &str) -> Result<PathBuf> {
    let referenced = PathBuf::from(reference);
    let referenced = if reference == "~" || reference.starts_with("~/") {
        let home =
            dirs::home_dir().context("could not determine the current user's home directory")?;
        if reference == "~" {
            home
        } else {
            home.join(&reference[2..])
        }
    } else if referenced.is_absolute() {
        referenced
    } else {
        profile
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(referenced)
    };
    Ok(referenced)
}

fn ensure_regular_file(path: &Path) -> Result<()> {
    let metadata = fs::metadata(path)
        .with_context(|| format!("referenced OpenVPN file does not exist: {}", path.display()))?;
    if !metadata.is_file() {
        bail!(
            "referenced OpenVPN path is not a regular file: {}",
            path.display()
        );
    }
    Ok(())
}

fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    let mut file = private_file(path)?;
    use std::io::Write;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

fn quote_config_path(path: &Path) -> String {
    let value = path
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    format!("\"{value}\"")
}

fn is_inline_start(value: &str) -> bool {
    if !value.starts_with('<')
        || !value.ends_with('>')
        || value.starts_with("</")
        || value.len() <= 2
        || value[1..value.len() - 1].contains(['<', '>', ' ', '\t'])
    {
        return false;
    }
    INLINE_BLOCKS.contains(&value[1..value.len() - 1].to_ascii_lowercase().as_str())
}

fn safe_component(value: &str) -> String {
    let sanitized: String = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '-' || character == '_' {
                character
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if sanitized.is_empty() {
        "profile".to_owned()
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use super::{import, validate, validate_for_managed_connection};

    #[test]
    fn validates_profile_syntax_and_inline_material_without_printing_it() {
        let directory = tempfile::tempdir().unwrap();
        let profile = directory.path().join("company.ovpn");
        fs::write(
            &profile,
            "client\nremote vpn.company.com 1194\n<ca>\nPRIVATE-CERT-MATERIAL\n</ca>\n",
        )
        .unwrap();
        let summary = validate(&profile).unwrap();
        assert_eq!(summary.embedded_blocks, 1);
        assert_eq!(summary.directives, 2);
        assert!(!format!("{summary:?}").contains("PRIVATE-CERT-MATERIAL"));
    }

    #[test]
    fn rejects_unterminated_blocks_and_missing_dependencies() {
        let directory = tempfile::tempdir().unwrap();
        let malformed = directory.path().join("bad.ovpn");
        fs::write(&malformed, "<key>\nSECRET\n").unwrap();
        assert!(validate(&malformed).is_err());

        let missing = directory.path().join("missing.ovpn");
        fs::write(&missing, "client\nca absent.pem\n").unwrap();
        assert!(validate(&missing).is_err());
    }

    #[test]
    fn managed_connection_rejects_profile_routes_and_command_hooks() {
        let directory = tempfile::tempdir().unwrap();
        let profile = directory.path().join("company.ovpn");
        fs::write(&profile, "client\nredirect-gateway def1\n").unwrap();
        assert!(validate(&profile).is_ok());
        assert!(validate_for_managed_connection(&profile).is_err());

        fs::write(&profile, "client\nup \"./configure-network.sh\"\n").unwrap();
        assert!(validate_for_managed_connection(&profile).is_err());

        for unsafe_policy in [
            "route-nopull",
            "pull-filter ignore route",
            "script-security 2",
            "setenv MOSES_INTERNAL_OPENVPN_UP_HOOK attacker-controlled",
            "up-restart",
        ] {
            fs::write(&profile, format!("client\n{unsafe_policy}\n")).unwrap();
            assert!(
                validate_for_managed_connection(&profile).is_err(),
                "{unsafe_policy}"
            );
        }
    }

    #[test]
    fn managed_connection_checks_nested_configs_but_ignores_inline_contents() {
        let directory = tempfile::tempdir().unwrap();
        let profile = directory.path().join("company.ovpn");
        let nested = directory.path().join("nested.conf");
        fs::write(&nested, "route 10.0.0.0 255.0.0.0\n").unwrap();
        fs::write(
            &profile,
            "client\n<ca>\nroute fake directive data\n</ca>\nconfig nested.conf\n",
        )
        .unwrap();

        assert!(validate(&profile).is_ok());
        assert!(validate_for_managed_connection(&profile).is_err());

        fs::write(&profile, "client\n<ca>\nroute fake directive data\n</ca>\n").unwrap();
        assert!(validate_for_managed_connection(&profile).is_ok());
    }

    #[test]
    fn import_copies_external_assets_and_never_changes_original() {
        let source_dir = tempfile::tempdir().unwrap();
        let managed = tempfile::tempdir().unwrap();
        let certificate = source_dir.path().join("ca.pem");
        let original_certificate = b"certificate bytes";
        fs::write(&certificate, original_certificate).unwrap();
        let source_profile = source_dir.path().join("company.ovpn");
        let original_profile = "client\nca ca.pem\nremote vpn.company.com 1194\n";
        fs::write(&source_profile, original_profile).unwrap();

        let imported = import(&source_profile, managed.path()).unwrap();
        let imported_text = fs::read_to_string(&imported).unwrap();
        assert!(imported_text.contains("assets/0-ca-pem"));
        assert_eq!(
            fs::read_to_string(&source_profile).unwrap(),
            original_profile
        );
        assert_eq!(
            fs::read(imported.parent().unwrap().join("assets/0-ca-pem")).unwrap(),
            original_certificate
        );
        assert_eq!(validate(&imported).unwrap().external_files, 1);
        assert_eq!(
            fs::metadata(&imported).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn import_accepts_quoted_fragments_in_file_arguments() {
        let source_dir = tempfile::tempdir().unwrap();
        let managed = tempfile::tempdir().unwrap();
        fs::write(source_dir.path().join("ca.pem"), "certificate bytes").unwrap();
        let source = source_dir.path().join("company.ovpn");
        fs::write(&source, "client\nca \"ca\".pem\n").unwrap();

        let imported = import(&source, managed.path()).unwrap();
        let contents = fs::read_to_string(imported).unwrap();
        assert!(contents.contains("ca \""));
        assert!(contents.contains("assets/0-ca-pem\""));
        assert!(fs::read(managed.path().join("profiles/company/assets/0-ca-pem")).is_ok());
    }

    #[test]
    fn preserves_unknown_directives_and_nested_config_dependencies() {
        let source_dir = tempfile::tempdir().unwrap();
        let managed = tempfile::tempdir().unwrap();
        fs::write(source_dir.path().join("key.pem"), "private key data").unwrap();
        fs::write(
            source_dir.path().join("extra.conf"),
            "key key.pem\ncustom-option value\n",
        )
        .unwrap();
        let source = source_dir.path().join("company.ovpn");
        fs::write(
            &source,
            "client\nconfig extra.conf\nunknown-valid-option x\n",
        )
        .unwrap();

        let imported = import(&source, managed.path()).unwrap();
        let contents = fs::read_to_string(imported).unwrap();
        assert!(contents.contains("unknown-valid-option x"));
        assert!(contents.contains("config \""));
        let nested = fs::read_dir(managed.path().join("profiles/company/assets"))
            .unwrap()
            .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect::<Vec<_>>();
        assert!(
            nested
                .iter()
                .any(|content| content.contains("custom-option value"))
        );
        assert!(nested.iter().any(|content| content.contains("key \"")));
    }

    #[test]
    fn copies_external_files_inside_connection_sections() {
        let source_dir = tempfile::tempdir().unwrap();
        let managed = tempfile::tempdir().unwrap();
        fs::write(source_dir.path().join("client.key"), "private key data").unwrap();
        let source = source_dir.path().join("company.ovpn");
        fs::write(
            &source,
            "client\n<connection>\nremote vpn.company.com 1194\nkey client.key\n</connection>\n",
        )
        .unwrap();

        let imported = import(&source, managed.path()).unwrap();
        let contents = fs::read_to_string(imported).unwrap();
        assert!(contents.contains("<connection>\nremote vpn.company.com 1194\nkey \""));
        assert!(contents.contains("</connection>"));
    }
}
