use std::{collections::HashSet, net::IpAddr, process::Output};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSummary {
    pub interface: String,
    pub gateway: Option<IpAddr>,
    #[serde(default)]
    pub gateway_description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInfo {
    pub vpn_interface: String,
    pub vpn_peer: Option<IpAddr>,
    pub vpn_server: IpAddr,
    pub server_interface: String,
    #[serde(default)]
    pub server_gateway: Option<IpAddr>,
    #[serde(default)]
    pub server_gateway_description: Option<String>,
    pub physical_interface: String,
    pub physical_gateway: Option<IpAddr>,
    pub ipv4_default_route: RouteSummary,
    pub ipv6_default_route: Option<RouteSummary>,
    #[serde(default)]
    pub vpn_ipv4_supported: bool,
    #[serde(default)]
    pub vpn_ipv6_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Interface {
    name: String,
    is_up: bool,
    is_point_to_point: bool,
    addresses: HashSet<IpAddr>,
    peers: Vec<IpAddr>,
}

pub async fn discover(
    vpn_local_ipv4: Option<IpAddr>,
    vpn_local_ipv6: Option<IpAddr>,
    vpn_server: Option<IpAddr>,
) -> Result<NetworkInfo> {
    let server = vpn_server.context("OpenVPN did not report the resolved VPN server address")?;
    let output = run_command("/sbin/ifconfig", &["-a"]).await?;
    if !output.status.success() {
        bail!("could not inspect active macOS interfaces with ifconfig");
    }
    let interfaces = parse_interfaces(&String::from_utf8_lossy(&output.stdout));
    let vpn = find_vpn_interface(&interfaces, vpn_local_ipv4, vpn_local_ipv6)?;

    let ipv4_default_route = default_route(false)
        .await?
        .context("no IPv4 default route is available")?;
    if is_tunnel_name(&ipv4_default_route.interface) {
        bail!(
            "IPv4 default route uses tunnel interface {}; Moses cannot safely identify the physical path",
            ipv4_default_route.interface
        );
    }
    ensure_up_interface(&interfaces, &ipv4_default_route.interface)?;

    let ipv6_default_route = default_route(true).await?;
    if let Some(route) = &ipv6_default_route
        && is_tunnel_name(&route.interface)
    {
        bail!(
            "IPv6 default route uses tunnel interface {}; Moses cannot safely identify the physical IPv6 path",
            route.interface
        );
    }
    let server_physical_route = if server.is_ipv6() {
        ipv6_default_route
            .as_ref()
            .context("VPN server uses IPv6 but no IPv6 default route is available")?
    } else {
        &ipv4_default_route
    };
    if is_tunnel_name(&server_physical_route.interface) {
        bail!(
            "VPN server endpoint would use tunnel interface {}; Moses cannot verify a physical server path",
            server_physical_route.interface
        );
    }
    ensure_up_interface(&interfaces, &server_physical_route.interface)?;

    let server_route = route_to(server).await?;
    if server_route.interface != server_physical_route.interface {
        bail!(
            "VPN server endpoint {} routes through {}, not the physical default interface {}; refusing to treat the path as verified",
            server,
            server_route.interface,
            server_physical_route.interface
        );
    }

    Ok(NetworkInfo {
        vpn_interface: vpn.name.clone(),
        vpn_peer: vpn.peers.first().copied(),
        vpn_server: server,
        server_interface: server_route.interface,
        server_gateway: server_route.gateway,
        server_gateway_description: server_route.gateway_description,
        physical_interface: ipv4_default_route.interface.clone(),
        physical_gateway: ipv4_default_route.gateway,
        ipv4_default_route,
        ipv6_default_route,
        vpn_ipv4_supported: vpn.addresses.iter().any(IpAddr::is_ipv4),
        vpn_ipv6_supported: vpn_local_ipv6.is_some() && vpn.addresses.iter().any(IpAddr::is_ipv6),
    })
}

pub async fn verify_active(expected: &NetworkInfo) -> Result<()> {
    if !is_tunnel_name(&expected.vpn_interface) {
        bail!(
            "recorded VPN interface {} is not a tunnel interface",
            expected.vpn_interface
        );
    }
    let output = run_command("/sbin/ifconfig", &["-a"]).await?;
    if !output.status.success() {
        bail!("could not inspect active macOS interfaces with ifconfig");
    }
    let interfaces = parse_interfaces(&String::from_utf8_lossy(&output.stdout));
    match interfaces
        .iter()
        .find(|interface| interface.name == expected.vpn_interface)
    {
        Some(interface) if interface.is_up && interface.is_point_to_point => {}
        _ => bail!(
            "recorded VPN interface {} is missing or inactive",
            expected.vpn_interface
        ),
    }

    let current_ipv4 = default_route(false)
        .await?
        .context("no IPv4 default route is available")?;
    if is_tunnel_name(&current_ipv4.interface)
        || current_ipv4.interface != expected.physical_interface
        || current_ipv4.gateway != expected.physical_gateway
        || current_ipv4.gateway_description != expected.ipv4_default_route.gateway_description
    {
        bail!(
            "IPv4 physical default route changed since VPN discovery; refusing route synchronization"
        );
    }
    if let Some(current_ipv6) = default_route(true).await?
        && is_tunnel_name(&current_ipv6.interface)
    {
        bail!(
            "IPv6 default route uses tunnel interface {}; refusing split-route synchronization",
            current_ipv6.interface
        );
    }
    let server_route = route_to(expected.vpn_server).await?;
    if is_tunnel_name(&server_route.interface)
        || server_route.interface != expected.server_interface
        || server_route.gateway != expected.server_gateway
        || server_route.gateway_description != expected.server_gateway_description
    {
        bail!(
            "VPN server endpoint {} no longer uses its verified physical interface {}; refusing route synchronization",
            expected.vpn_server,
            expected.server_interface
        );
    }
    Ok(())
}

fn parse_interfaces(output: &str) -> Vec<Interface> {
    let mut interfaces = Vec::new();
    let mut current: Option<Interface> = None;

    for line in output.lines() {
        if let Some((name, flags)) = line.trim().split_once(": flags=") {
            if let Some(interface) = current.take() {
                interfaces.push(interface);
            }
            let flag_list = flags
                .split_once('<')
                .and_then(|(_, flags)| flags.split_once('>'))
                .map(|(flags, _)| flags.split(','))
                .into_iter()
                .flatten()
                .collect::<HashSet<_>>();
            current = Some(Interface {
                name: name.to_owned(),
                is_up: flag_list.contains("UP"),
                is_point_to_point: flag_list.contains("POINTOPOINT"),
                addresses: HashSet::new(),
                peers: Vec::new(),
            });
            continue;
        }

        let Some(interface) = current.as_mut() else {
            continue;
        };
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(address) = rest.split_whitespace().next().and_then(parse_ip) {
                interface.addresses.insert(address);
            }
            if let Some((_, peer)) = rest.split_once(" --> ")
                && let Some(address) = peer.split_whitespace().next().and_then(parse_ip)
            {
                interface.peers.push(address);
            }
        } else if let Some(rest) = trimmed.strip_prefix("inet6 ")
            && let Some(address) = rest.split_whitespace().next().and_then(parse_ip)
        {
            interface.addresses.insert(address);
        }
    }
    if let Some(interface) = current {
        interfaces.push(interface);
    }
    interfaces
}

fn find_vpn_interface(
    interfaces: &[Interface],
    local_ipv4: Option<IpAddr>,
    local_ipv6: Option<IpAddr>,
) -> Result<&Interface> {
    if local_ipv4.is_none() && local_ipv6.is_none() {
        bail!("OpenVPN reported no tunnel address for interface discovery");
    }
    let matches = interfaces
        .iter()
        .filter(|interface| {
            interface.is_up
                && interface.is_point_to_point
                && is_tunnel_name(&interface.name)
                && local_ipv4.is_none_or(|address| interface.addresses.contains(&address))
                && local_ipv6.is_none_or(|address| interface.addresses.contains(&address))
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [interface] => Ok(interface),
        [] => bail!("could not match OpenVPN's tunnel address to an active macOS tunnel interface"),
        _ => bail!("OpenVPN's tunnel address matches multiple active tunnel interfaces"),
    }
}

fn ensure_up_interface(interfaces: &[Interface], name: &str) -> Result<()> {
    match interfaces.iter().find(|interface| interface.name == name) {
        Some(interface) if interface.is_up => Ok(()),
        _ => bail!("default route refers to missing or inactive interface {name}"),
    }
}

fn is_tunnel_name(name: &str) -> bool {
    ["utun", "tun", "tap", "ppp", "gif", "stf", "ipsec"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn parse_route(output: &str) -> Result<RouteSummary> {
    let mut interface = None;
    let mut gateway = None;
    let mut gateway_description = None;
    for line in output.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("interface:") {
            interface = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("gateway:") {
            let value = value.trim();
            gateway = parse_ip(value);
            gateway_description = Some(value.to_owned());
        }
    }
    let interface = interface.context("route output did not include an interface")?;
    Ok(RouteSummary {
        interface,
        gateway,
        gateway_description,
    })
}

fn parse_ip(value: &str) -> Option<IpAddr> {
    value.trim().split('%').next()?.parse().ok()
}

async fn default_route(ipv6: bool) -> Result<Option<RouteSummary>> {
    let arguments: &[&str] = if ipv6 {
        &["-n", "get", "-inet6", "default"]
    } else {
        &["-n", "get", "default"]
    };
    let output = run_command("/sbin/route", arguments).await?;
    if !output.status.success() {
        let error = String::from_utf8_lossy(&output.stderr).to_ascii_lowercase();
        if error.contains("not in table") || error.contains("not in routing table") {
            return Ok(None);
        }
        bail!(
            "could not inspect the {} default route",
            if ipv6 { "IPv6" } else { "IPv4" }
        );
    }
    Ok(Some(parse_route(&String::from_utf8_lossy(&output.stdout))?))
}

async fn route_to(address: IpAddr) -> Result<RouteSummary> {
    let destination = address.to_string();
    let arguments = if address.is_ipv6() {
        vec!["-n", "get", "-inet6", &destination]
    } else {
        vec!["-n", "get", &destination]
    };
    let output = run_command("/sbin/route", &arguments).await?;
    if !output.status.success() {
        bail!("could not inspect the route to VPN server endpoint {address}");
    }
    parse_route(&String::from_utf8_lossy(&output.stdout))
}

async fn run_command(program: &str, arguments: &[&str]) -> Result<Output> {
    Command::new(program)
        .args(arguments)
        .output()
        .await
        .with_context(|| format!("could not execute macOS network utility {program}"))
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{find_vpn_interface, parse_interfaces, parse_route};

    #[test]
    fn identifies_tunnel_interface_by_reported_address_not_utun_index() {
        let interfaces = parse_interfaces(
            "en0: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 1500\n    inet 192.0.2.20 netmask 0xffffff00\nutun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400\n    inet 10.8.0.6 --> 10.8.0.5 netmask 0xffffffff\n",
        );
        let interface = find_vpn_interface(
            &interfaces,
            Some("10.8.0.6".parse::<IpAddr>().unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(interface.name, "utun4");
        assert_eq!(interface.peers, vec!["10.8.0.5".parse::<IpAddr>().unwrap()]);
    }

    #[test]
    fn route_parser_extracts_interface_and_gateway() {
        let route = parse_route(
            "route to: default\ndestination: default\ngateway: 192.0.2.1\ninterface: en0\n",
        )
        .unwrap();
        assert_eq!(route.interface, "en0");
        assert_eq!(route.gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(route.gateway_description.as_deref(), Some("192.0.2.1"));
    }

    #[test]
    fn tunnel_discovery_rejects_missing_or_ambiguous_interface() {
        let interfaces = parse_interfaces(
            "utun0: flags=8051<UP,POINTOPOINT,RUNNING>\n    inet 10.8.0.6 --> 10.8.0.1\nutun9: flags=8051<UP,POINTOPOINT,RUNNING>\n    inet 10.8.0.6 --> 10.8.0.1\n",
        );
        let address = Some("10.8.0.6".parse::<IpAddr>().unwrap());
        assert!(find_vpn_interface(&interfaces, address, None).is_err());
        assert!(find_vpn_interface(&[], address, None).is_err());
    }
}
