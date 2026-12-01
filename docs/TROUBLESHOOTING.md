### Troubleshooting

Start with non-sensitive diagnostics:

```sh
sudo /absolute/path/to/moses status
moses profile validate
moses list
```

Do not share an OpenVPN profile, private key, credentials, or logs containing authentication material. Moses avoids displaying profile contents, but treat the profile and its backups as secrets.

#### `OpenVPN` cannot be found or the version is unsupported

Check `command -v openvpn` and `openvpn --version`. Moses requires OpenVPN 2.4 or newer. Install OpenVPN 2 separately (for example, `brew install openvpn`) or set `openvpn.binary` to the verified executable path in the config. Do not point Moses at OpenVPN Connect.

#### Connection reports insufficient privileges

Moses does not self-elevate. Run connection and network mutation commands with administrator privileges, for example:

```sh
sudo /absolute/path/to/moses connect
sudo /absolute/path/to/moses disconnect
sudo /absolute/path/to/moses recover
```

Import profiles and edit domains as the normal user. Under `sudo`, Moses uses the invoking user's default config/profile paths; ensure the executable path itself is accessible to `sudo`.

#### Profile is invalid or incompatible with managed connection

Run `moses profile validate`. Syntax validation and Moses connection-policy compatibility are reported separately. Moses may reject local route directives, management overrides, daemonization, or external command hooks because they conflict with managed routing/process safety. Confirm the intended profile with the VPN administrator; do not add `route-nopull`, custom hooks, or route overrides to bypass the guard.

#### Connection is established but a configured hostname does not resolve

Check `sudo moses status` for the tunnel interface, DNS server source, and resolver scopes. With `dns.prevent_dns_leaks = true`, Moses intentionally does not fall back to the physical resolver. The VPN must provide usable pushed DNS, or trusted VPN DNS addresses must be explicitly configured in `dns.vpn_servers`.

Explicit DNS server configuration requires `dns.preserve_vpn_dns = true` and `dns.prevent_dns_leaks = true`. After changing DNS servers or the configured domains associated with active resolver scopes, disconnect and connect again; `moses sync` refuses DNS scope drift, and `moses reconnect` does not reload Moses configuration. A DNS server pushed during an in-session OpenVPN reconnect is likewise not captured until a full disconnect/connect.

Setting `dns.prevent_dns_leaks = false` is an explicit privacy trade-off: system lookups may use the physical network. A successful name resolution does not itself prove that the resulting route uses the VPN; inspect `sudo moses status` and its route list/inconsistency count.

#### `moses sync` fails or a route is missing

`moses sync` requires an active managed connection in `CONNECTED` state and administrator privileges. Check `sudo moses status` for the VPN/physical interfaces, server endpoint path, address-family support, DNS scopes, and route inconsistencies. Then check the exact domain spelling and retry `sudo moses sync`.

Only exact hostnames are currently synchronized. Wildcard patterns are accepted by config validation but are rejected for route synchronization because Moses has no safe hostname-observation source. Configure concrete hostnames. A failed or changed DNS lookup preserves previously verified routes; a new/unresolved destination may still follow the normal default route, so IP routing is not hostname-level fail-closed protection.

If status reports an IPv4 or IPv6 family unavailable, that family cannot carry Moses's domain host routes through the tunnel. Moses does not disable IPv6 globally. Changing `routing.ipv4` or `routing.ipv6` does not enable missing VPN support; verify the profile and server capabilities.

#### DNS or route state differs from the configuration

If `sudo moses status` reports DNS configuration drift, use a full disconnect/connect cycle. For a route inconsistency, avoid manually replacing or deleting the route: Moses removes a route only when its recorded destination/interface/gateway signature still matches. An externally changed route is reported and left untouched.

Disconnect normally removes only verified Moses-owned routes and unchanged resolver files. If the supervisor stopped unexpectedly and stale state remains, first ensure no managed connection is active, inspect it with `sudo moses status`, then run `sudo moses recover`. Recovery reconciles the journal against observed system state and is intended to be safe to repeat. If a resolver file was modified by another actor, Moses leaves it intact and reports the ownership conflict; review it manually rather than deleting it blindly.

If `routing.restore_on_disconnect = false`, Moses intentionally retains its owned routes at disconnect/recovery. Re-enable restoration only after considering current network state; do not assume an old runtime snapshot is safe to restore over newer user/network changes.

#### Known limits

Moses implements IP-based split routing, not strict hostname isolation. Different names can share an IP, and applications can bypass system DNS with hardcoded IPs or DNS-over-HTTPS. DNS-SD resolution can also fail if the VPN does not offer a usable tunnel-scoped resolver. Do not claim traffic is protected solely because a domain appears in the config; confirm tunnel and route status, and use an appropriate DNS-aware firewall or layer-7 proxy if strict hostname policy is required.
