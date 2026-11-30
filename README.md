# Moses

Moses is a macOS CLI for developing domain-based split tunneling with the OpenVPN 2 command-line client. The foundation, connection lifecycle, network discovery, DNS resolver component, and host-route engine are implemented. Moses can supervise an OpenVPN tunnel and has isolated DNS/routing components, but does not yet automatically resolve configured domains, apply routes, or manage DNS policy.

## Requirements

- macOS 13 or later (Apple Silicon and Intel)
- Rust stable
- OpenVPN 2.x installed separately (for example, `brew install openvpn`)

The OpenVPN executable is discovered from `PATH`, then common Homebrew locations, or can be specified with `openvpn.binary` in the configuration. Moses runs `openvpn --version` directly, without a shell, and rejects non-2.x versions.

## Build and test

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
```

## Configuration

Moses reads `$XDG_CONFIG_HOME/moses/config.toml`, falling back to `~/.config/moses/config.toml` when `XDG_CONFIG_HOME` is unset; a missing file uses defaults. The initial file is written with restrictive permissions when `add`, `remove`, or `import` updates it. When run through `sudo`, Moses resolves these defaults and `~` paths for the invoking user rather than root.

```toml
[general]
log_level = "info"
dns_refresh_interval = 300
interface_detection = "auto"

[openvpn]
binary = "openvpn"
profile = "~/.config/moses/profiles/company/company.ovpn"
management_port = 0
persist_tun = true

[routing]
ipv4 = true
ipv6 = true
strict = true
restore_on_disconnect = true

[dns]
mode = "system"
preserve_vpn_dns = true
prevent_dns_leaks = true

[domains]
include = ["grafana.company.com", "*.internal.company.com"]
```

Configured domains are validated as ASCII DNS names (including optional `*.` leftmost-label patterns). Wildcards match exactly one subdomain label and never imply an IP subnet.

## Current CLI

- `moses import <profile.ovpn>` validates and copies a profile into `~/.config/moses/profiles/`, then points the config at the managed copy. The source profile is not changed. Referenced profile files and nested `config` files are copied into private storage and their recognized path directives are updated; unknown directives and inline blocks are preserved. Files are created with mode `0600` in directories with mode `0700`. Existing managed profile names are not overwritten.
- `moses profile validate` and `moses profile show` validate the active profile and list metadata only; they never print profile contents.
- `moses add <domain> [domain ...]`, `moses remove <domain> [domain ...]`, and `moses list` manage the configured domain list only. They do not install routes.
- `moses connect` requires administrator privileges to create the macOS tunnel interface; Moses does not elevate itself. It validates the profile and OpenVPN 2 executable, starts OpenVPN under Moses supervision, then verifies the active tunnel interface and route to the VPN server. It remains in the foreground until disconnect or interruption. If interface/path discovery is ambiguous or inconsistent, Moses shuts the tunnel down. Use `moses disconnect` from another terminal or press Ctrl-C to stop it. The default runtime directory is `~/Library/Application Support/Moses`; under `sudo`, Moses resolves it for the invoking user, so no path flags are needed for normal use.
- `moses recover` stops an orphaned OpenVPN process only after acquiring the supervisor lock and verifying the private management socket; it does not trust or signal a stale PID.
- Managed connects use a private Unix-domain management socket, structured OpenVPN state notifications, an exclusive process lock, restrictive runtime files under `~/Library/Application Support/Moses/`, and a private OpenVPN log. `status` queries the management interface; `reconnect` requests an OpenVPN restart; `disconnect` requests graceful termination.
- For this milestone, Moses adds `route-nopull` and rejects profiles containing local route directives, OpenVPN management overrides, daemonization, or external command hooks. This prevents pushed routes or profile hooks from silently defeating Moses's routing policy. `route-nopull` also ignores server-pushed DNS options; DNS is not configured by Moses, and internal name resolution may therefore fail.
- `status` reports the VPN interface/peer/server endpoint, physical interface/gateway, and independently observed IPv4/IPv6 default routes. This is read-only discovery; no domain routes or DNS policy are applied. Non-configured traffic is not actively managed, and successful tunnel establishment does **not** mean configured domains use the VPN. `moses sync` remains unavailable until DNS and routing milestones are implemented.
- The system-resolver component uses macOS resolver behavior for exact hostnames and deduplicates A/AAAA addresses. Its refresh scheduler honors a supplied DNS TTL when it is shorter than the configured refresh interval; otherwise it uses the configured interval. The built-in `getaddrinfo` resolver does not expose CNAME chains or TTLs, so its results use the interval fallback. Resolution is not called by `connect` or `sync`: Moses does not yet verify DNS-query egress or preserve VPN-pushed DNS. Wildcard patterns still require an observed hostname.
- `connect` checks for administrator privileges before launching OpenVPN. Under `sudo`, defaults and profile paths beginning with `~` resolve against the invoking user's home directory. Use `--config` and `--runtime-dir` only when intentionally selecting different paths.
- Use `--config <path>` to select another TOML config file.
- Use `--runtime-dir <path>` to select a runtime directory explicitly (notably for privileged recovery).

## Security and architecture notes

Moses never logs or displays profile contents. Import copies external material (which may include private keys or credentials), so protect the managed configuration directory and its backups. The initial importer handles common file-bearing OpenVPN directives and recursively referenced `config` files; it rejects missing/non-regular references and unsupported extra arguments on `config` rather than silently weakening the profile.

No DNS query policy or automatic domain-route manipulation is active through the CLI yet; `sync` remains unavailable until DNS egress can be verified. The route component uses exact host routes, a private atomic ownership registry, and a lock; it will not replace an existing route and removes a recorded route only while its destination, interface, and gateway still match. macOS does not identify which process created a route, so an identical route recreated by another process cannot be distinguished perfectly; on any observed mismatch Moses leaves it untouched and reports lost ownership. Future domain-to-IP host routing cannot provide strict hostname isolation when different domains share a CDN address, and it cannot control applications using hardcoded IPs or DNS-over-HTTPS. A layer-7 proxy may be needed for strict hostname-based policy. The OpenVPN server's physical route and IPv4/IPv6 paths must remain independently verified. The OpenVPN management port setting must remain `0`; Moses uses a private Unix socket instead of a TCP management listener.

## Milestones

1. **Foundation — implemented:** CLI skeleton, TOML configuration validation, domain validation, OpenVPN 2 discovery/version verification, managed profile import and validation.
2. **Connection lifecycle — implemented:** supervised OpenVPN subprocess, management socket state/control, graceful stop, reconnect request, and runtime lock/state.
3. **Network discovery — implemented:** dynamic tunnel interface matching, physical IPv4/IPv6 default route inspection, and VPN server endpoint path verification; discovery uses live macOS command output and is currently validated with parser fixtures.
4. **DNS — resolver component implemented, integration pending:** exact-name system resolver lookup, dual-stack address collection, de-duplication, wildcard deferral, and TTL-aware refresh scheduling when a resolver provides a TTL (otherwise the configured interval is used). DNS is deliberately not run automatically until egress/leak policy is verifiable; macOS `getaddrinfo` does not expose CNAME chains or TTLs.
5. **Host-route engine — implemented as an isolated component, integration pending:** injectible route backend with macOS IPv4/IPv6 host-route commands, a private atomic ownership registry, a reconciliation lock, shared-address owner tracking, and guarded cleanup. All route tests use a fake backend; no real host routing table was modified. It is not yet invoked by `connect` or `sync`.
6. DNS/route reconciliation.
7. **Recovery — partial:** orphaned OpenVPN process/socket recovery is implemented; route recovery and broader production hardening remain pending.
8. Full operating, security, and troubleshooting documentation.