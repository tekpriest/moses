# Moses

Moses is a macOS CLI for IP-based split routing of configured domains through an OpenVPN 2 tunnel. It supervises OpenVPN, resolves exact configured names, installs IPv4/IPv6 host routes, refreshes them, and cleans up only routes whose recorded signature still matches.

## Requirements

- macOS 13 or later (Apple Silicon and Intel)
- Rust stable
- OpenVPN 2.4 or newer installed separately (for example, `brew install openvpn`)

The OpenVPN executable is discovered from `PATH`, then common Homebrew locations, or can be specified with `openvpn.binary` in the configuration. Moses runs `openvpn --version` directly, without a shell, and requires version 2.4 or newer.

## Build and test

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo build --release
```

## Operator guides

- [Installation](docs/INSTALLATION.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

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
vpn_servers = [] # Optional explicit override; empty uses validated DNS servers pushed by OpenVPN

[domains]
include = ["grafana.company.com", "*.internal.company.com"]
```

Configured domains are validated as ASCII DNS names (including optional `*.` leftmost-label patterns). Wildcards match exactly one subdomain label and never imply an IP subnet.

## Current CLI

- `moses import <profile.ovpn>` validates and copies a profile into `~/.config/moses/profiles/`, then points the config at the managed copy. The source profile is not changed. Referenced profile files and nested `config` files are copied into private storage and their recognized path directives are updated; unknown directives and inline blocks are preserved. Files are created with mode `0600` in directories with mode `0700`. Existing managed profile names are not overwritten.
- `moses profile validate` and `moses profile show` validate the active profile and list metadata only; they never print profile contents.
- `moses add <domain> [domain ...]`, `moses remove <domain> [domain ...]`, and `moses list` manage the configured domain list. Adding/removing a domain does not immediately modify routes; run `moses sync`. If explicit `dns.vpn_servers` scopes are active, `sync` refuses config drift and a full `moses disconnect` followed by `moses connect` is required to safely replace the journaled DNS scopes. `moses reconnect` only restarts OpenVPN and does not reload Moses configuration.
- `moses connect` requires administrator privileges; Moses does not elevate itself. It validates the profile and OpenVPN 2 executable, starts a supervised OpenVPN process, verifies the dynamic tunnel and physical server path, performs an initial DNS/route sync, and periodically reconciles again using DNS TTLs (capped by `general.dns_refresh_interval`). It remains in the foreground. With `routing.strict = true`, failure of the initial sync stops the tunnel. If `dns.vpn_servers` is configured, failure to install its guarded host routes or scoped resolver settings always stops the tunnel. Use `moses disconnect` or Ctrl-C to stop it. Under `sudo`, Moses resolves defaults for the invoking user, so path flags are normally unnecessary.
- `moses sync` requires administrator privileges and an active managed connection. It revalidates the tunnel, physical IPv4 default route, VPN server path, and IPv6 full-tunnel state before resolving domains and installing routes.
- `moses disconnect` asks OpenVPN to stop, then removes only recorded routes that still match their destination, interface, and gateway signature when `routing.restore_on_disconnect = true`. A write-ahead journal records each route mutation before it is applied; `moses recover` reconciles pending journal entries against observed routes after verifying the supervisor is gone and never trusts or signals a stale PID. With route restoration disabled, recovery still completes any pending mutation but retains owned routes.
- Managed connects use a private Unix-domain management socket, structured OpenVPN state notifications, an exclusive process lock, restrictive runtime files under `~/Library/Application Support/Moses/`, and a private OpenVPN log. `status` queries the management interface; `reconnect` requests an OpenVPN restart; `disconnect` requests graceful termination.
- Managed connects require OpenVPN 2.4 or newer and filter pushed `route`, `redirect-gateway`, and `redirect-private` options instead of using `route-nopull`, which would suppress DNS pushes too. When configured domains exist and `dns.vpn_servers` is empty, a private Moses `up` hook captures only validated pushed `dhcp-option DNS`/`DNS6` addresses; it ignores other pushed options and does not rely on human-readable logs. Explicit `dns.vpn_servers` overrides captured addresses. Moses installs guarded host routes to the selected DNS servers through the VPN, creates per-domain supplemental resolver files under `/etc/resolver`, and journals the lease, domain, and server data before applying them. Existing resolver files are never overwritten; wildcard scopes are rejected. Disconnect/recovery remove only unchanged files and remove those settings before the corresponding routes. A file changed by another actor is left untouched and reported. Pushed DNS is captured at initial interface-up; a changed DNS push on an in-session OpenVPN reconnect is not reloaded until a full disconnect/connect.
- With `dns.prevent_dns_leaks = true` (default), Moses uses Apple's DNS-SD system resolver API with the VPN interface index and does not fall back to a physical interface. This requires tunnel-scoped DNS configuration and can fail for ordinary OpenVPN CLI profiles that rely only on server-pushed DNS. Setting it to `false` explicitly uses the normal system resolver and can send company-name queries over the physical network; Moses prints a warning. A DNS failure leaves previous verified routes intact, but a newly changed or unresolved destination may then use the normal default route. IP-based routing cannot safely provide strict fail-closed hostname enforcement without a DNS-aware firewall/proxy.
- `status` reports the tunnel and server path, independently observed IPv4/IPv6 defaults, VPN address-family support, scoped DNS servers/domains, route ownership records, route mismatches, and last successful route synchronization. `sync` handles exact hostnames only. Wildcards are rejected until Moses has a safe hostname-observation source; configure concrete hostnames instead.
- The tunnel-scoped DNS-SD API returns A/AAAA answers and address TTLs, and follows CNAMEs to final addresses; it does not expose the CNAME chain. The non-scoped `getaddrinfo` path used only when leak prevention is explicitly disabled does not expose TTLs and uses the configured refresh interval.
- `connect` checks for administrator privileges before launching OpenVPN. Under `sudo`, defaults and profile paths beginning with `~` resolve against the invoking user's home directory. Use `--config` and `--runtime-dir` only when intentionally selecting different paths.
- Use `--config <path>` to select another TOML config file.
- Use `--runtime-dir <path>` to select a runtime directory explicitly (notably for privileged recovery).

## Security and architecture notes

Moses never logs or displays profile contents. Import copies external material (which may include private keys or credentials), so protect the managed configuration directory and its backups. The initial importer handles common file-bearing OpenVPN directives and recursively referenced `config` files; it rejects missing/non-regular references and unsupported extra arguments on `config` rather than silently weakening the profile.

The route component uses exact host routes, a private atomic ownership registry, a write-ahead mutation journal, and a reconciliation lock; it never replaces an existing route. Recovery completes or finalizes an interrupted add/delete only after checking the observed route, then clears the journal after the registry is durable. Removal checks the recorded destination/interface/gateway and passes the interface selector to macOS `route delete`. The kernel does not record process ownership, so if another process replaces a route with an identical signature it cannot be distinguished perfectly. Moses verifies the physical route to the OpenVPN server and rejects a tunnel-backed IPv4/IPv6 default route; it does not replace the user's default route.

This remains IP-based split routing, not strict hostname isolation. Unrelated names sharing a CDN address will also use the VPN, and applications using hardcoded addresses or DNS-over-HTTPS bypass the mapping. If DNS fails or changes while connected, Moses retains prior verified routes and warns that new addresses may follow the normal default route; it cannot fail-closed by hostname without a local DNS interception/firewall or layer-7 proxy. No live routing-table integration tests are run against the host; route mutations are tested through injected fake backends.

## Milestones

1. **Foundation — implemented:** CLI skeleton, TOML configuration validation, domain validation, OpenVPN 2 discovery/version verification, managed profile import and validation.
2. **Connection lifecycle — implemented:** supervised OpenVPN subprocess, management socket state/control, graceful stop, reconnect request, and runtime lock/state.
3. **Network discovery — implemented:** dynamic tunnel interface matching, physical IPv4/IPv6 default route inspection, and VPN server endpoint path verification; discovery uses live macOS command output and is currently validated with parser fixtures.
4. **DNS — partially implemented:** exact hostnames use macOS DNS-SD on the tunnel interface and return A/AAAA addresses plus TTLs. Explicit `dns.vpn_servers` or validated initial OpenVPN-pushed DNS addresses are routed through the VPN and applied via ownership-checked `/etc/resolver` scopes with disconnect/recovery restoration. Refreshing pushed DNS after an in-session reconnect, wildcard observation, and CNAME-chain reporting are not implemented.
5. **Host-route engine — implemented:** macOS IPv4/IPv6 host routes, private atomic ownership registry, reconciliation lock, shared-IP owner tracking, route verification, and guarded cleanup. Tests use an injected fake backend.
6. **Reconciliation — partially implemented:** initial sync, manual `sync`, DNS TTL/configuration-capped refresh, active network checks, shared/stale route reconciliation, and cleanup on disconnect/recovery. Fail-closed hostname handling is not possible with IP routes alone.
7. **Recovery/hardening — partial:** route mutations use write-ahead journaling, and scoped resolver state is persisted before apply so interrupted installs can be safely restored; mocked fault-injection tests cover interruptions and repeated recovery. Orphan-process recovery verifies the supervisor is gone and only reconciles resources whose ownership can still be established. A macOS acceptance pass and pushed-DNS reconnect refresh remain outstanding.
8. **Documentation — implemented:** installation, full configuration reference, troubleshooting, CLI behavior, and safety limitations are documented in the README and linked operator guides.