### Configuration reference

Moses loads TOML from `$XDG_CONFIG_HOME/moses/config.toml`, or `~/.config/moses/config.toml` if `XDG_CONFIG_HOME` is unset. A missing file uses defaults. Select another file with the global `--config <PATH>` option. When invoked with `sudo`, Moses resolves default paths and `~` for the invoking user rather than root.

The following is a complete example using the current supported settings:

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
vpn_servers = []

[domains]
include = ["grafana.company.com", "api.company.com"]
```

All sections and keys have defaults, so a minimal or missing config is valid. Invalid values are rejected when Moses starts.

#### `[general]`

| Key | Default | Meaning and validation |
| --- | --- | --- |
| `log_level` | `"info"` | One of `trace`, `debug`, `info`, `warn`, or `error`. |
| `dns_refresh_interval` | `300` | Positive maximum refresh interval in seconds; DNS record TTLs may cause an earlier refresh. |
| `interface_detection` | `"auto"` | Currently only `auto` is supported; Moses discovers the active interfaces. |

#### `[openvpn]`

| Key | Default | Meaning and validation |
| --- | --- | --- |
| `binary` | `"openvpn"` | OpenVPN executable path or command name. Moses searches `PATH` and common Homebrew locations; an explicit absolute path avoids ambiguity. OpenVPN 2.4 or newer is required. |
| `profile` | unset | Path to the managed OpenVPN profile. Use `moses import <PROFILE>` to copy a source profile and its supported referenced assets into managed storage. |
| `management_port` | `0` | Must remain `0`. Moses uses a private Unix-domain management socket, not a TCP management port. |
| `persist_tun` | `true` | OpenVPN tunnel persistence setting used by the managed connection. |

#### `[routing]`

| Key | Default | Meaning and validation |
| --- | --- | --- |
| `ipv4` | `true` | Allow Moses to install managed IPv4 host routes when the VPN family is available. |
| `ipv6` | `true` | Allow Moses to install managed IPv6 host routes when the VPN family is available. IPv6 is checked independently; disabling this does not disable IPv6 on macOS. |
| `strict` | `true` | Stop the connection when the initial domain route synchronization fails. This does not provide strict hostname enforcement after connect. |
| `restore_on_disconnect` | `true` | Remove Moses-owned routes during disconnect/recovery when their ownership signatures still match. If false, owned routes are intentionally retained; use only when that persistence is understood. |

#### `[dns]`

| Key | Default | Meaning and validation |
| --- | --- | --- |
| `mode` | `"system"` | Currently only `system` is supported. Resolution uses macOS resolver APIs. |
| `preserve_vpn_dns` | `true` | Keep VPN DNS available to the managed domain scopes. This must remain true when `vpn_servers` is configured. |
| `prevent_dns_leaks` | `true` | Resolve through the tunnel-scoped system resolver without falling back to the physical interface. This can fail when no usable tunnel DNS scope exists. Setting false opts into the ordinary system resolver and may expose company-domain queries on the normal network; Moses warns when this mode is used. |
| `vpn_servers` | `[]` | Optional explicit list of VPN DNS server IP addresses. When non-empty, it overrides addresses captured from OpenVPN pushes and requires both `preserve_vpn_dns` and `prevent_dns_leaks` to be true. Addresses are validated and routed through the VPN; do not enter public DNS servers unless that is explicitly the intended policy. |

With configured domains and an empty `vpn_servers` list, Moses uses validated OpenVPN-pushed `dhcp-option DNS` and `DNS6` addresses captured at initial interface-up. It ignores other pushed options. If the server changes those DNS addresses during an in-session reconnect, perform a full disconnect/connect to capture the new values.

#### `[domains]`

| Key | Default | Meaning and validation |
| --- | --- | --- |
| `include` | `[]` | List of ASCII DNS names accepted by Moses's domain validator. Use `moses add` and `moses remove` to edit the list. |

The parser accepts leftmost-label wildcard patterns such as `*.internal.company.com`, but current resolution and synchronization only support exact hostnames; wildcards are not a working route-discovery feature yet. Add concrete names instead. A domain resolving to an IP creates a host route for that IP, so unrelated names sharing the same CDN address can also use the VPN.

#### Paths, permissions, and applying changes

- Use `--config <PATH>` to select a configuration file and `--runtime-dir <PATH>` to select a runtime-state directory. These are global options and can be supplied before the command.
- The default runtime directory is under `~/Library/Application Support/Moses/`. Runtime state, route ownership, journals, and DNS leases are managed there with restrictive permissions.
- The CLI writes configuration atomically with restrictive permissions. Imported profile material is stored under the config directory with private file and directory permissions; do not copy it to shared locations.
- Changes to domain or DNS configuration are not automatically applied to an active session. Use `moses sync` for compatible domain updates. If active DNS scopes would differ from the configuration, disconnect and connect again; `moses reconnect` only restarts OpenVPN.
