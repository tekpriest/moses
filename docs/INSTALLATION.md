### Installation

Moses currently supports macOS 13 or later on Apple Silicon and Intel. It manages OpenVPN 2 directly; OpenVPN Connect is not used.

#### Prerequisites

- Rust stable, with the toolchain selected by `rustup`.
- OpenVPN 2.4 or newer. With Homebrew, install it using `brew install openvpn`.
- Administrator access for connection, route, DNS resolver, disconnect, and recovery operations. Moses does not elevate itself.

Check that OpenVPN is available and meets the minimum version:

```sh
command -v openvpn
openvpn --version
```

If the executable is not on `PATH`, set `openvpn.binary` in the configuration to its absolute path. Common Homebrew locations include `/opt/homebrew/sbin/openvpn` on Apple Silicon and `/usr/local/sbin/openvpn` on Intel; confirm the actual path on your machine.

#### Build and install

From the Moses repository root:

```sh
cargo build --release
mkdir -p "$HOME/.local/bin"
install -m 0755 target/release/moses "$HOME/.local/bin/moses"
```

Add `$HOME/.local/bin` to your shell `PATH` if it is not already present, then verify the executable:

```sh
"$HOME/.local/bin/moses" --version
```

For development, run `cargo test`, `cargo fmt --check`, and `cargo clippy --all-targets --all-features -- -D warnings` from the repository root.

#### Import a profile and configure domains

Import the profile as your normal user. Moses copies it and referenced profile assets into private managed storage; the source file is not modified. The managed copy can contain credentials or private keys, so protect your account and backups.

```sh
moses import ~/Downloads/company.ovpn
moses profile validate
moses add grafana.company.com api.company.com
moses list
```

Review `moses profile validate` output. It reports whether the profile is compatible with Moses's managed-connection policy without displaying profile contents. Some local route directives, OpenVPN management overrides, or external command hooks are incompatible; do not bypass this validation without understanding the network and security consequences.

The default configuration is `$XDG_CONFIG_HOME/moses/config.toml` when `XDG_CONFIG_HOME` is set, otherwise `~/.config/moses/config.toml`. Moses creates or updates it through the CLI; see [Configuration reference](CONFIGURATION.md) for supported settings.

#### Connect and disconnect

Start the managed connection in the foreground. Substitute the path to the installed executable if it is not on the `sudo` search path:

```sh
sudo "$HOME/.local/bin/moses" connect
```

Moses verifies the OpenVPN process, discovers the tunnel and physical server path, then applies the initial DNS and host-route policy. Keep the process running. Use Ctrl-C or, from another terminal, run:

```sh
sudo "$HOME/.local/bin/moses" disconnect
```

Check the current state with `sudo "$HOME/.local/bin/moses" status` so the command can read the private runtime state created by the privileged connection. After changing configured domains or DNS settings, use a full disconnect/connect cycle to safely replace active DNS scopes; `moses reconnect` restarts OpenVPN but does not reload Moses configuration.

If a process terminated unexpectedly and stale Moses state remains, inspect status and then use the guarded recovery command:

```sh
sudo "$HOME/.local/bin/moses" recover
```

Recovery inspects live routes and resolver files; it is not a substitute for disconnecting an active managed process. Do not manually delete routes or `/etc/resolver` files owned or tracked by Moses.

#### Operational limitations

- Moses routes resolved destination IPs, not hostnames at the transport layer. Different domains sharing an IP can therefore share the same route; hardcoded addresses and application-specific DNS-over-HTTPS are outside this mapping.
- DNS leak prevention is enabled by default and requires usable tunnel-scoped DNS. If the VPN does not provide usable DNS options, configure trusted VPN DNS addresses explicitly or resolve the profile/network setup with your VPN administrator. Disabling leak prevention can send company-name queries over the normal network.
- OpenVPN-pushed DNS is captured at initial interface-up. A changed DNS push on an in-session reconnect is not reloaded until a full disconnect/connect.
- No live host routing or resolver mutation is performed by the test suite. Validate deployment in a disposable macOS environment before relying on it for sensitive traffic.
