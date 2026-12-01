use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::Write,
    net::IpAddr,
    path::{Path, PathBuf},
    process::ExitStatus,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixStream, unix::OwnedWriteHalf},
    process::{Child, Command},
    time::{sleep, timeout},
};

use crate::{
    config::{Config, create_private_dir, user_home_dir},
    dns::{
        pushed,
        scoped::{self, ScopedResolverState},
    },
    network::{self, NetworkInfo},
    openvpn::OpenVpnBinary,
    profile,
    routing::{
        MacRouteBackend, RouteReconcileReport, recover_host_route_journal,
        remove_owned_host_routes, route_recovery_needed,
    },
    sync,
};

const MANAGEMENT_START_TIMEOUT: Duration = Duration::from_secs(15);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(15);
const MANAGEMENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionStatus {
    pub pid: u32,
    pub profile: PathBuf,
    pub state: String,
    pub network: Option<NetworkInfo>,
    pub dns: Option<ScopedResolverState>,
    pub pushed_dns: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RuntimeState {
    pid: u32,
    profile: PathBuf,
    socket: PathBuf,
    #[serde(default)]
    network: Option<NetworkInfo>,
    #[serde(default)]
    dns: Option<ScopedResolverState>,
    #[serde(default)]
    pushed_dns: bool,
}

struct RuntimePaths {
    directory: PathBuf,
    socket: PathBuf,
    state: PathBuf,
    lock: PathBuf,
    log: PathBuf,
    pushed_dns: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenVpnState {
    name: String,
    local_ipv4: Option<IpAddr>,
    local_ipv6: Option<IpAddr>,
    remote_endpoint: Option<IpAddr>,
}

struct ManagementClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: OwnedWriteHalf,
    pending_states: VecDeque<OpenVpnState>,
}

pub fn default_runtime_dir() -> Result<PathBuf> {
    let home = user_home_dir()?;
    Ok(home.join("Library/Application Support/Moses"))
}

pub async fn connect(
    binary: &OpenVpnBinary,
    profile_path: &Path,
    runtime_dir: &Path,
    config: &Config,
) -> Result<()> {
    profile::validate_for_managed_connection(profile_path)?;
    let profile_path = profile_path
        .canonicalize()
        .with_context(|| format!("could not access profile {}", profile_path.display()))?;
    let paths = runtime_paths(runtime_dir)?;
    create_private_dir(&paths.directory)?;
    let manager_lock = acquire_manager_lock(&paths)?;

    if read_runtime_state(&paths)?.is_some() {
        bail!(
            "Moses runtime state already exists in {}; inspect it with `moses status` or stop it with `moses disconnect`; stale state is not removed automatically",
            paths.directory.display()
        );
    }
    if path_exists(&paths.socket)? {
        bail!(
            "OpenVPN management socket exists without Moses state at {}; refusing to replace it",
            paths.socket.display()
        );
    }

    let capture_pushed_dns = config.dns.preserve_vpn_dns
        && config.dns.vpn_servers.is_empty()
        && !config.domains.include.is_empty();
    let pushed_dns_path = paths.directory.canonicalize()?.join("pushed-dns.toml");
    if capture_pushed_dns && path_exists(&paths.pushed_dns)? {
        bail!(
            "stale pushed DNS capture exists at {}; run `moses recover` before connecting",
            paths.pushed_dns.display()
        );
    }
    let openvpn_up_command = if capture_pushed_dns {
        Some(pushed::openvpn_command(&std::env::current_exe().context(
            "could not locate the Moses executable for OpenVPN's up hook",
        )?)?)
    } else {
        None
    };

    let mut state = RuntimeState {
        pid: 0,
        profile: profile_path.clone(),
        socket: paths.socket.clone(),
        network: None,
        dns: None,
        pushed_dns: false,
    };
    reserve_runtime_state(&paths, &state)?;

    let log = match open_private_log(&paths.log) {
        Ok(log) => log,
        Err(error) => {
            remove_runtime_state(&paths, &state)?;
            return Err(error);
        }
    };
    let stderr = match log.try_clone() {
        Ok(stderr) => stderr,
        Err(error) => {
            remove_runtime_state(&paths, &state)?;
            return Err(error)
                .with_context(|| format!("could not access OpenVPN log {}", paths.log.display()));
        }
    };
    let mut command = Command::new(&binary.path);
    command
        .arg("--config")
        .arg(&profile_path)
        .arg("--management")
        .arg(&paths.socket)
        .arg("unix")
        .arg("--management-hold")
        .arg("--pull-filter")
        .arg("ignore")
        .arg("route")
        .arg("--pull-filter")
        .arg("ignore")
        .arg("redirect-gateway")
        .arg("--pull-filter")
        .arg("ignore")
        .arg("redirect-private");
    if let Some(up_command) = &openvpn_up_command {
        command
            .arg("--script-security")
            .arg("2")
            .arg("--up")
            .arg(up_command)
            .env(pushed::OPENVPN_UP_HOOK_ENV, pushed::OPENVPN_UP_HOOK_VALUE)
            .env(pushed::PUSHED_DNS_CAPTURE_ENV, &pushed_dns_path);
    }
    if config.openvpn.persist_tun {
        command.arg("--persist-tun");
    }
    let mut child = match command
        .stdin(std::process::Stdio::inherit())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(stderr))
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            remove_runtime_state(&paths, &state)?;
            return Err(error).context("could not start the managed OpenVPN process");
        }
    };
    state.pid = child
        .id()
        .context("OpenVPN process did not expose a process ID")?;
    if let Err(error) = write_runtime_state(&paths, &state) {
        let _ = child.kill().await;
        let _ = child.wait().await;
        let _ = remove_runtime_state(&paths, &state);
        return Err(error);
    }

    let setup_result = async {
        let mut management = wait_for_management(&mut child, &paths.socket).await?;
        management.command("state on").await?;
        management.command("hold release").await?;
        let connected = timeout(CONNECTION_TIMEOUT, management.wait_for_connected())
            .await
            .context("timed out waiting for the OpenVPN tunnel to connect")??;
        Ok::<_, anyhow::Error>(connected)
    }
    .await;

    let connected = match setup_result {
        Ok(state) => state,
        Err(error) => {
            terminate_child(&mut child, &paths.socket).await?;
            remove_runtime_after_exit(&paths, &state).await?;
            return Err(error).with_context(|| {
                format!(
                    "OpenVPN did not establish the tunnel; private logs are at {}",
                    paths.log.display()
                )
            });
        }
    };

    state.network = match network::discover(
        connected.local_ipv4,
        connected.local_ipv6,
        connected.remote_endpoint,
    )
    .await
    {
        Ok(network) => Some(network),
        Err(error) => {
            terminate_child(&mut child, &paths.socket).await?;
            remove_runtime_after_exit(&paths, &state).await?;
            return Err(error)
                .context("could not safely discover the active VPN and physical interfaces");
        }
    };
    let (vpn_dns_servers, pushed_dns) = if !config.dns.vpn_servers.is_empty() {
        (config.dns.vpn_servers.clone(), false)
    } else if capture_pushed_dns {
        match pushed::read_capture(&paths.pushed_dns).and_then(|nameservers| {
            pushed::remove_capture_if_present(&paths.pushed_dns)?;
            Ok(nameservers)
        }) {
            Ok(nameservers) => {
                let was_pushed = !nameservers.is_empty();
                (nameservers, was_pushed)
            }
            Err(error) => {
                terminate_child(&mut child, &paths.socket).await?;
                remove_runtime_after_exit(&paths, &state).await?;
                return Err(error).context("could not safely capture OpenVPN-pushed DNS servers");
            }
        }
    } else {
        (Vec::new(), false)
    };
    state.pushed_dns = pushed_dns;
    state.dns = match scoped::prepare(
        &config.domains.include,
        &vpn_dns_servers,
        scoped::system_resolver_dir(),
    ) {
        Ok(dns) => dns,
        Err(error) => {
            terminate_child(&mut child, &paths.socket).await?;
            remove_runtime_after_exit(&paths, &state).await?;
            return Err(error).context("could not safely prepare scoped VPN DNS settings");
        }
    };
    if let Err(error) = write_runtime_state(&paths, &state) {
        terminate_child(&mut child, &paths.socket).await?;
        remove_runtime_after_exit(&paths, &state).await?;
        return Err(error);
    }

    let network_info = state
        .network
        .as_ref()
        .context("VPN network discovery did not produce an active interface")?;
    let initial_sync = async {
        network::verify_active(network_info).await?;
        if state.dns.is_some() {
            if let Some(dns_state) = &state.dns {
                sync::prepare_vpn_dns_routes_for_servers(
                    config,
                    network_info,
                    &paths.directory,
                    dns_state.nameservers(),
                    &MacRouteBackend,
                )
                .await?;
                scoped::apply(dns_state, scoped::system_resolver_dir())?;
            }
        }
        sync::sync_configured_domains_for_servers(
            config,
            network_info,
            &paths.directory,
            &vpn_dns_servers,
        )
        .await
    }
    .await;
    let next_refresh_after_seconds = match initial_sync {
        Ok(report) => {
            println!(
                "Synchronized {} configured domains; installed {} host routes",
                report.resolved_domains,
                report.routes.added.len()
            );
            report.next_refresh_after_seconds
        }
        Err(error) if config.routing.strict || state.dns.is_some() => {
            let dns_cleanup = cleanup_owned_dns(&state);
            if let Err(cleanup_error) = &dns_cleanup {
                eprintln!(
                    "WARNING: DNS cleanup failed after initial synchronization failure: {cleanup_error:#}; runtime state is retained for `moses recover`"
                );
            }
            if let Err(cleanup_error) =
                cleanup_owned_routes(&paths, config.routing.restore_on_disconnect).await
            {
                eprintln!(
                    "WARNING: route cleanup failed after strict synchronization failure: {cleanup_error:#}; run `moses recover` before reconnecting"
                );
            }
            terminate_child(&mut child, &paths.socket).await?;
            if dns_cleanup.is_ok() {
                remove_runtime_after_exit(&paths, &state).await?;
            }
            return Err(error).context(
                "initial DNS/route synchronization failed; the OpenVPN tunnel was stopped",
            );
        }
        Err(error) => {
            eprintln!("Initial domain synchronization failed: {error:#}");
            config.general.dns_refresh_interval
        }
    };

    println!(
        "OpenVPN connected (PID {}, state {}) on {} via {}.",
        state.pid,
        connected.name,
        state
            .network
            .as_ref()
            .map_or("unknown", |network| network.vpn_interface.as_str()),
        state
            .network
            .as_ref()
            .map_or("unknown", |network| network.physical_interface.as_str())
    );
    println!("OpenVPN logs: {}", paths.log.display());

    let exit_status = supervise(
        child,
        &paths,
        &mut state,
        manager_lock,
        config,
        next_refresh_after_seconds,
    )
    .await?;
    if !exit_status.success() {
        bail!(
            "managed OpenVPN exited with status {exit_status}; private logs are at {}",
            paths.log.display()
        );
    }
    Ok(())
}

pub async fn status(runtime_dir: &Path) -> Result<Option<ConnectionStatus>> {
    let paths = runtime_paths(runtime_dir)?;
    let Some(state) = read_runtime_state(&paths)? else {
        if path_exists(&paths.socket)? {
            bail!(
                "OpenVPN management socket exists without Moses runtime state at {}",
                paths.socket.display()
            );
        }
        return Ok(None);
    };
    let mut management = ManagementClient::connect(&state.socket).await?;
    let current = management
        .current_state()
        .await?
        .context("OpenVPN management interface returned no state")?;
    Ok(Some(ConnectionStatus {
        pid: state.pid,
        profile: state.profile,
        state: current.name,
        network: state.network,
        dns: state.dns,
        pushed_dns: state.pushed_dns,
    }))
}

pub async fn reconnect(runtime_dir: &Path) -> Result<()> {
    let paths = runtime_paths(runtime_dir)?;
    let state = read_runtime_state(&paths)?
        .context("no managed OpenVPN connection is recorded; run `moses connect` first")?;
    let mut management = ManagementClient::connect(&state.socket).await?;
    management.command("signal SIGUSR1").await?;
    Ok(())
}

pub async fn disconnect(runtime_dir: &Path, restore_routes: bool) -> Result<bool> {
    let paths = runtime_paths(runtime_dir)?;
    let Some(state) = read_runtime_state(&paths)? else {
        return Ok(false);
    };

    match ManagementClient::connect(&state.socket).await {
        Ok(mut management) => {
            management.command("signal SIGTERM").await?;
        }
        Err(error) => {
            if try_manager_lock(&paths)?.is_none() {
                return Err(error).context("could not contact the managed OpenVPN process");
            }
        }
    }

    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    loop {
        if read_runtime_state(&paths)?.is_none() {
            return Ok(true);
        }
        if let Some(lock) = try_manager_lock(&paths)? {
            if socket_is_unreachable(&state.socket).await? {
                cleanup_owned_dns(&state)?;
                cleanup_owned_routes(&paths, restore_routes).await?;
                remove_runtime_after_exit(&paths, &state).await?;
                drop(lock);
                return Ok(true);
            }
            drop(lock);
        }
        if Instant::now() >= deadline {
            bail!(
                "OpenVPN has not stopped; Moses left runtime state intact at {}",
                paths.state.display()
            );
        }
        sleep(LOCK_POLL_INTERVAL).await;
    }
}

pub async fn recover(runtime_dir: &Path, restore_routes: bool) -> Result<bool> {
    let paths = runtime_paths(runtime_dir)?;
    let Some(state) = read_runtime_state(&paths)? else {
        if path_exists(&paths.socket)? {
            bail!("OpenVPN management socket exists without Moses runtime state");
        }
        let mut recovered = false;
        if path_exists(&paths.pushed_dns)? {
            let _recovery_lock = try_manager_lock(&paths)?
                .context("a Moses supervisor is still active; do not recover its DNS capture");
            pushed::remove_capture_if_present(&paths.pushed_dns)?;
            recovered = true;
        }
        let routes_path = paths.directory.join("routes.toml");
        if route_recovery_needed(&routes_path)? {
            cleanup_owned_routes(&paths, restore_routes).await?;
            return Ok(true);
        }
        return Ok(recovered);
    };
    let _recovery_lock = try_manager_lock(&paths)?
        .context("a Moses supervisor is still active; use `moses disconnect` instead")?;

    match ManagementClient::connect(&state.socket).await {
        Ok(mut management) => {
            management.command("signal SIGTERM").await?;
        }
        Err(error) => {
            if !socket_is_unreachable(&state.socket).await? {
                return Err(error).context("could not safely contact orphaned OpenVPN process");
            }
        }
    }

    let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
    while !socket_is_unreachable(&state.socket).await? {
        if Instant::now() >= deadline {
            bail!(
                "orphaned OpenVPN process did not stop; state remains at {}",
                paths.state.display()
            );
        }
        sleep(LOCK_POLL_INTERVAL).await;
    }
    cleanup_owned_dns(&state)?;
    cleanup_owned_routes(&paths, restore_routes).await?;
    remove_runtime_after_exit(&paths, &state).await?;
    Ok(true)
}

fn runtime_paths(directory: &Path) -> Result<RuntimePaths> {
    if let Ok(metadata) = fs::symlink_metadata(directory)
        && metadata.file_type().is_symlink()
    {
        bail!("Moses runtime directory must not be a symbolic link");
    }
    let paths = RuntimePaths {
        directory: directory.to_path_buf(),
        socket: directory.join("openvpn.sock"),
        state: directory.join("active.toml"),
        lock: directory.join("manager.lock"),
        log: directory.join("openvpn.log"),
        pushed_dns: directory.join("pushed-dns.toml"),
    };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if paths.socket.as_os_str().as_bytes().len() >= 104 {
            bail!("Moses runtime path is too long for a macOS Unix-domain socket");
        }
    }
    Ok(paths)
}

fn acquire_manager_lock(paths: &RuntimePaths) -> Result<File> {
    create_private_dir(&paths.directory)?;
    let file = open_lock_file(paths)?;
    FileExt::try_lock_exclusive(&file)
        .with_context(|| "another Moses process currently supervises OpenVPN")?;
    Ok(file)
}

fn try_manager_lock(paths: &RuntimePaths) -> Result<Option<File>> {
    let file = open_lock_file(paths)?;
    match FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error).context("could not acquire Moses process lock"),
    }
}

fn open_lock_file(paths: &RuntimePaths) -> Result<File> {
    if path_exists(&paths.lock)? {
        let metadata = fs::symlink_metadata(&paths.lock)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            bail!("Moses process lock is not a regular file");
        }
    }
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(&paths.lock)
        .with_context(|| format!("could not open Moses process lock {}", paths.lock.display()))?;
    ensure_private_permissions(&file, &paths.lock)?;
    Ok(file)
}

fn open_private_log(path: &Path) -> Result<File> {
    if path_exists(path)? {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            bail!("OpenVPN log path is not a regular file");
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options
        .open(path)
        .with_context(|| format!("could not open private OpenVPN log {}", path.display()))?;
    ensure_private_permissions(&file, path)?;
    Ok(file)
}

fn ensure_private_permissions(file: &File, path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = file.metadata()?.permissions();
        if permissions.mode() & 0o077 != 0 {
            bail!("{} has permissions broader than 0600", path.display());
        }
    }
    Ok(())
}

fn reserve_runtime_state(paths: &RuntimePaths, state: &RuntimeState) -> Result<()> {
    let contents = toml::to_string(state).context("could not serialize Moses runtime state")?;
    let mut file = crate::config::private_file(&paths.state)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn write_runtime_state(paths: &RuntimePaths, state: &RuntimeState) -> Result<()> {
    let contents = toml::to_string(state).context("could not serialize Moses runtime state")?;
    let temporary = paths
        .directory
        .join(format!(".active-{}.tmp", std::process::id()));
    let mut created = false;
    let result = (|| -> Result<()> {
        let mut file = crate::config::private_file(&temporary)?;
        created = true;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, &paths.state)
            .with_context(|| format!("could not update runtime state {}", paths.state.display()))?;
        File::open(&paths.directory)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() && created {
        let _ = fs::remove_file(temporary);
    }
    result
}

fn read_runtime_state(paths: &RuntimePaths) -> Result<Option<RuntimeState>> {
    let metadata = match fs::symlink_metadata(&paths.state) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("could not inspect Moses runtime state"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("Moses runtime state is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            bail!("Moses runtime state permissions are too broad; expected mode 0600");
        }
    }
    let contents = fs::read_to_string(&paths.state)
        .with_context(|| format!("could not read runtime state {}", paths.state.display()))?;
    let state: RuntimeState = toml::from_str(&contents)
        .with_context(|| format!("invalid Moses runtime state {}", paths.state.display()))?;
    if state.socket != paths.socket {
        bail!("Moses runtime state refers to an unexpected management socket");
    }
    Ok(Some(state))
}

fn remove_runtime_state(paths: &RuntimePaths, expected: &RuntimeState) -> Result<()> {
    if read_runtime_state(paths)?
        .is_some_and(|state| state.pid == expected.pid && state.socket == expected.socket)
    {
        fs::remove_file(&paths.state)
            .with_context(|| format!("could not remove runtime state {}", paths.state.display()))?;
    }
    Ok(())
}

async fn remove_runtime_after_exit(paths: &RuntimePaths, expected: &RuntimeState) -> Result<()> {
    if socket_is_unreachable(&expected.socket).await? {
        remove_socket_file_if_present(&expected.socket)?;
        pushed::remove_capture_if_present(&paths.pushed_dns)?;
        remove_runtime_state(paths, expected)?;
    }
    Ok(())
}

async fn cleanup_owned_routes(
    paths: &RuntimePaths,
    restore_routes: bool,
) -> Result<RouteReconcileReport> {
    let registry_path = paths.directory.join("routes.toml");
    let mut report = recover_host_route_journal(&registry_path, &MacRouteBackend).await?;
    if restore_routes {
        let cleanup = remove_owned_host_routes(&registry_path, &MacRouteBackend).await?;
        report.added.extend(cleanup.added);
        report.removed.extend(cleanup.removed);
        report.unchanged.extend(cleanup.unchanged);
        report.ownership_lost.extend(cleanup.ownership_lost);
    }
    if !report.ownership_lost.is_empty() {
        eprintln!(
            "WARNING: {} route(s) changed ownership and were left untouched during cleanup",
            report.ownership_lost.len()
        );
    }
    Ok(report)
}

fn cleanup_owned_dns(state: &RuntimeState) -> Result<()> {
    let Some(dns_state) = &state.dns else {
        return Ok(());
    };
    let report = scoped::restore(dns_state, scoped::system_resolver_dir())?;
    if !report.ownership_lost.is_empty() {
        eprintln!(
            "WARNING: {} DNS resolver setting(s) changed ownership and were left untouched: {}",
            report.ownership_lost.len(),
            report.ownership_lost.join(", ")
        );
    }
    Ok(())
}

fn remove_socket_file_if_present(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileTypeExt;
                if metadata.file_type().is_socket() {
                    fs::remove_file(path).with_context(|| {
                        format!("could not remove stale socket {}", path.display())
                    })?;
                }
            }
            #[cfg(not(unix))]
            let _ = metadata;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("could not inspect OpenVPN management socket"),
    }
    Ok(())
}

fn path_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("could not inspect {}", path.display())),
    }
}

async fn socket_is_unreachable(path: &Path) -> Result<bool> {
    match UnixStream::connect(path).await {
        Ok(_) => Ok(false),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
            ) =>
        {
            Ok(true)
        }
        Err(error) => Err(error).with_context(|| {
            format!(
                "could not verify whether management socket {} is active",
                path.display()
            )
        }),
    }
}

async fn wait_for_management(child: &mut Child, socket: &Path) -> Result<ManagementClient> {
    let deadline = Instant::now() + MANAGEMENT_START_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            bail!("OpenVPN exited with status {status} before its management socket was ready");
        }
        if Instant::now() >= deadline {
            bail!("timed out waiting for OpenVPN's management socket");
        }
        if let Ok(management) = ManagementClient::connect(socket).await {
            return Ok(management);
        }
        sleep(LOCK_POLL_INTERVAL).await;
    }
}

async fn supervise(
    mut child: Child,
    paths: &RuntimePaths,
    state: &mut RuntimeState,
    manager_lock: File,
    config: &Config,
    next_refresh_after_seconds: u64,
) -> Result<ExitStatus> {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let refresh_interval = Duration::from_secs(next_refresh_after_seconds.max(1));
    let mut refresh_timer = Box::pin(sleep(refresh_interval));
    let status = loop {
        tokio::select! {
            result = child.wait() => break result.context("could not wait for OpenVPN")?,
            _ = tokio::signal::ctrl_c() => break terminate_child(&mut child, &paths.socket).await?,
            _ = terminate.recv() => break terminate_child(&mut child, &paths.socket).await?,
            _ = &mut refresh_timer => {
                let reconciliation = reconcile_active_connection(paths, state, config).await;
                match reconciliation {
                    Ok(next_refresh_after_seconds) => {
                        refresh_timer.as_mut().reset(
                            tokio::time::Instant::now()
                                + Duration::from_secs(next_refresh_after_seconds.max(1)),
                        );
                    }
                    Err(error) => {
                        eprintln!(
                            "Domain reconciliation failed: {error:#}. Existing recorded routes were retained where still verified; new or changed DNS addresses may not be routed."
                        );
                        refresh_timer.as_mut().reset(
                            tokio::time::Instant::now()
                                + Duration::from_secs(config.general.dns_refresh_interval.max(1)),
                        );
                    }
                }
            }
        }
    };
    cleanup_owned_dns(state)?;
    cleanup_owned_routes(paths, config.routing.restore_on_disconnect).await?;
    remove_runtime_after_exit(paths, state).await?;
    drop(manager_lock);
    Ok(status)
}

async fn reconcile_active_connection(
    paths: &RuntimePaths,
    state: &mut RuntimeState,
    config: &Config,
) -> Result<u64> {
    let mut management = ManagementClient::connect(&paths.socket).await?;
    let connected = management
        .current_state()
        .await?
        .context("OpenVPN management interface returned no current state")?;
    if connected.name != "CONNECTED" {
        bail!("OpenVPN is currently in {} state", connected.name);
    }
    let network = network::discover(
        connected.local_ipv4,
        connected.local_ipv6,
        connected.remote_endpoint,
    )
    .await?;
    network::verify_active(&network).await?;
    if state.network.as_ref() != Some(&network) {
        state.network = Some(network.clone());
        write_runtime_state(paths, state)?;
    }
    let dns_nameservers = state
        .dns
        .as_ref()
        .map(ScopedResolverState::nameservers)
        .unwrap_or_default();
    let report = sync::sync_configured_domains_for_servers(
        config,
        &network,
        &paths.directory,
        dns_nameservers,
    )
    .await?;
    Ok(report.next_refresh_after_seconds)
}

async fn terminate_child(child: &mut Child, socket: &Path) -> Result<ExitStatus> {
    if let Ok(mut management) = ManagementClient::connect(socket).await {
        let _ = management.command("signal SIGTERM").await;
    }
    match timeout(SHUTDOWN_TIMEOUT, child.wait()).await {
        Ok(Ok(status)) => Ok(status),
        _ => {
            child
                .kill()
                .await
                .context("could not terminate OpenVPN after its graceful shutdown timed out")?;
            child
                .wait()
                .await
                .context("could not wait for OpenVPN after termination")
        }
    }
}

impl ManagementClient {
    async fn connect(socket: &Path) -> Result<Self> {
        let stream = timeout(MANAGEMENT_IO_TIMEOUT, UnixStream::connect(socket))
            .await
            .context("timed out connecting to OpenVPN management socket")?
            .with_context(|| {
                format!(
                    "could not connect to management socket {}",
                    socket.display()
                )
            })?;
        let (reader, writer) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(reader),
            writer,
            pending_states: VecDeque::new(),
        };
        let greeting = client.read_line().await?;
        if !greeting.starts_with(">INFO:") {
            bail!("unexpected response from OpenVPN management interface");
        }
        Ok(client)
    }

    async fn command(&mut self, command: &str) -> Result<Vec<String>> {
        self.writer
            .write_all(format!("{command}\n").as_bytes())
            .await
            .context("could not write to OpenVPN management interface")?;
        self.writer
            .flush()
            .await
            .context("could not flush OpenVPN management command")?;

        let mut response = Vec::new();
        for _ in 0..256 {
            let line = self.read_line().await?;
            if line == "END" {
                response.push(line);
                return Ok(response);
            }
            if line.starts_with("SUCCESS:") {
                response.push(line);
                return Ok(response);
            }
            if line.starts_with("ERROR:") {
                bail!("OpenVPN management command failed: {}", line.trim());
            }
            if let Some(state) = parse_state_line(&line) {
                self.pending_states.push_back(state);
            }
            response.push(line);
        }
        bail!("OpenVPN management response exceeded the expected size");
    }

    async fn current_state(&mut self) -> Result<Option<OpenVpnState>> {
        let response = self.command("state").await?;
        Ok(response.iter().find_map(|line| parse_state_line(line)))
    }

    async fn wait_for_connected(&mut self) -> Result<OpenVpnState> {
        while let Some(state) = self.pending_states.pop_front() {
            if state.name == "CONNECTED" {
                return Ok(state);
            }
            if state.name == "EXITING" {
                bail!("OpenVPN exited before the tunnel was established");
            }
        }
        loop {
            let line = self.read_line().await?;
            if let Some(state) = parse_state_line(&line) {
                if state.name == "CONNECTED" {
                    return Ok(state);
                }
                if state.name == "EXITING" {
                    bail!("OpenVPN exited before the tunnel was established");
                }
            }
        }
    }

    async fn read_line(&mut self) -> Result<String> {
        let mut line = String::new();
        let bytes = timeout(MANAGEMENT_IO_TIMEOUT, self.reader.read_line(&mut line))
            .await
            .context("timed out waiting for OpenVPN management response")??;
        if bytes == 0 {
            bail!("OpenVPN management connection closed");
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_owned())
    }
}

fn parse_state_line(line: &str) -> Option<OpenVpnState> {
    let fields = line.strip_prefix(">STATE:")?.split(',').collect::<Vec<_>>();
    fields.first()?.parse::<u64>().ok()?;
    let name = fields.get(1)?.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|character| character.is_ascii_uppercase() || character == '_')
    {
        return None;
    }
    Some(OpenVpnState {
        name: name.to_owned(),
        local_ipv4: fields.get(3).and_then(|value| parse_ip(value)),
        remote_endpoint: fields.get(4).and_then(|value| parse_ip(value)),
        local_ipv6: fields.get(8).and_then(|value| parse_ip(value)),
    })
}

fn parse_ip(value: &str) -> Option<IpAddr> {
    value.trim().split('%').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path, time::Duration};

    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::UnixListener,
        time::timeout,
    };

    use super::{
        ManagementClient, OpenVpnState, acquire_manager_lock, parse_state_line, runtime_paths,
        try_manager_lock,
    };

    #[test]
    fn parses_openvpn_state_notifications_without_exposing_other_fields() {
        assert_eq!(
            parse_state_line(">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1,1194"),
            Some(OpenVpnState {
                name: "CONNECTED".to_owned(),
                local_ipv4: Some("10.8.0.2".parse().unwrap()),
                local_ipv6: None,
                remote_endpoint: Some("198.51.100.1".parse().unwrap()),
            })
        );
        assert_eq!(parse_state_line("SUCCESS: hold release succeeded"), None);
        assert_eq!(
            parse_state_line(
                ">STATE:1700000000,CONNECTED,SUCCESS,,2001:db8::10,1194,,,2001:db8::2%utun4"
            ),
            Some(OpenVpnState {
                name: "CONNECTED".to_owned(),
                local_ipv4: None,
                local_ipv6: Some("2001:db8::2".parse().unwrap()),
                remote_endpoint: Some("2001:db8::10".parse().unwrap()),
            })
        );
        assert_eq!(
            parse_state_line(">STATE:1700000000,CONNECTED"),
            Some(OpenVpnState {
                name: "CONNECTED".to_owned(),
                local_ipv4: None,
                local_ipv6: None,
                remote_endpoint: None,
            })
        );
    }

    #[test]
    fn process_lock_excludes_a_second_supervisor() {
        let directory = tempfile::tempdir().unwrap();
        let paths = runtime_paths(directory.path()).unwrap();
        let lock = acquire_manager_lock(&paths).unwrap();
        assert!(try_manager_lock(&paths).unwrap().is_none());
        drop(lock);
        assert!(try_manager_lock(&paths).unwrap().is_some());
    }

    #[tokio::test]
    async fn management_client_reads_state_and_sends_control_commands() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b">INFO:OpenVPN Management Interface Version 5\r\n")
                .await
                .unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut command = String::new();
            reader.read_line(&mut command).await.unwrap();
            assert_eq!(command.trim(), "state");
            write
                .write_all(
                    b">STATE:1700000000,CONNECTED,SUCCESS,10.8.0.2,198.51.100.1,1194\r\nEND\r\n",
                )
                .await
                .unwrap();
            command.clear();
            reader.read_line(&mut command).await.unwrap();
            assert_eq!(command.trim(), "signal SIGUSR1");
            write
                .write_all(b"SUCCESS: signal SIGUSR1 thrown\r\n")
                .await
                .unwrap();
        });

        let mut management = ManagementClient::connect(&socket).await.unwrap();
        assert_eq!(
            management.current_state().await.unwrap(),
            Some(OpenVpnState {
                name: "CONNECTED".to_owned(),
                local_ipv4: Some("10.8.0.2".parse().unwrap()),
                local_ipv6: None,
                remote_endpoint: Some("198.51.100.1".parse().unwrap()),
            })
        );
        management.command("signal SIGUSR1").await.unwrap();
        timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        assert!(Path::new(&socket).exists());
        fs::remove_file(socket).unwrap();
    }

    #[tokio::test]
    async fn management_client_keeps_state_events_received_with_command_replies() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("control.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b">INFO:OpenVPN Management Interface Version 5\r\n")
                .await
                .unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut command = String::new();
            reader.read_line(&mut command).await.unwrap();
            assert_eq!(command.trim(), "state on");
            write
                .write_all(b"SUCCESS: real-time state notification set to ON\r\n")
                .await
                .unwrap();
            command.clear();
            reader.read_line(&mut command).await.unwrap();
            assert_eq!(command.trim(), "hold release");
            write
                .write_all(
                    b">STATE:1700000000,CONNECTED,SUCCESS\r\nSUCCESS: hold release succeeded\r\n",
                )
                .await
                .unwrap();
        });

        let mut management = ManagementClient::connect(&socket).await.unwrap();
        management.command("state on").await.unwrap();
        management.command("hold release").await.unwrap();
        assert_eq!(
            management.wait_for_connected().await.unwrap(),
            OpenVpnState {
                name: "CONNECTED".to_owned(),
                local_ipv4: None,
                local_ipv6: None,
                remote_endpoint: None,
            }
        );
        timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
        fs::remove_file(socket).unwrap();
    }
}
