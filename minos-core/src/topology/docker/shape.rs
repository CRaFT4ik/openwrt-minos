//! Project only the networking fields of the fixed local Engine responses.
use super::*;
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Network {
    pub name: String,
    pub id: String,
    pub driver: String,
    pub scope: String,
    #[serde(rename = "EnableIPv4")]
    pub v4: bool,
    #[serde(rename = "EnableIPv6")]
    pub v6: bool,
    pub internal: bool,
    pub attachable: bool,
    pub ingress: bool,
    pub config_only: bool,
    pub config_from: ConfigFrom,
    pub options: BTreeMap<String, String>,
    #[serde(rename = "IPAM")]
    pub ipam: Ipam,
    pub containers: BTreeMap<String, Endpoint>,
}
#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct ConfigFrom {
    #[serde(rename = "Network")]
    pub network: String,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase")]
pub(super) struct Ipam {
    pub driver: String,
    pub options: Option<BTreeMap<String, String>>,
    pub config: Vec<Subnet>,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Subnet {
    pub subnet: String,
    pub gateway: Ipv4Addr,
}
#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct Endpoint {
    #[serde(rename = "EndpointID")]
    pub endpoint: String,
    #[serde(rename = "MacAddress")]
    pub mac: String,
    #[serde(rename = "IPv4Address")]
    pub address: String,
    #[serde(rename = "IPv6Address")]
    pub ipv6: String,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RequestedIp {
    #[serde(rename = "IPv4Address")]
    pub address: Option<Ipv4Addr>,
}
#[derive(Deserialize, PartialEq, Eq)]
pub(super) struct Attachment {
    #[serde(rename = "IPAMConfig")]
    pub ipam: Option<RequestedIp>,
    #[serde(rename = "NetworkID")]
    pub id: String,
    #[serde(rename = "EndpointID")]
    pub endpoint: String,
    #[serde(rename = "MacAddress")]
    pub mac: String,
    #[serde(rename = "IPAddress")]
    pub ip: Ipv4Addr,
    #[serde(rename = "IPPrefixLen")]
    pub prefix: u8,
    #[serde(rename = "Gateway")]
    pub gateway: Ipv4Addr,
    #[serde(rename = "GlobalIPv6Address")]
    pub ipv6: String,
    #[serde(rename = "IPv6Gateway", default)]
    pub gw6: String,
    #[serde(rename = "GlobalIPv6PrefixLen", default)]
    pub prefix6: u8,
    #[serde(rename = "DriverOpts")]
    pub options: Option<BTreeMap<String, String>>,
    #[serde(rename = "GwPriority", default)]
    pub priority: i32,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Port {
    host_ip: IpAddr,
    host_port: String,
}
#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Container {
    pub id: String,
    pub pid: u32,
    #[serde(rename = "SandboxID")]
    pub sandbox: String,
    pub sandbox_key: String,
    pub networks: BTreeMap<String, Attachment>,
    pub ports: BTreeMap<String, Option<Vec<Port>>>,
}
#[derive(PartialEq, Eq)]
pub(super) struct Source {
    pub networks: Vec<Network>,
    pub containers: BTreeMap<String, Container>,
}
pub(super) fn id(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
pub(super) fn parse(n: Value, c: Value) -> Result<Source> {
    let mut networks: Vec<Network> = serde_json::from_value(n).map_err(|_| Error::Invalid)?;
    let workloads: Vec<Container> = serde_json::from_value(c).map_err(|_| Error::Invalid)?;
    need(!networks.is_empty() && networks.len() <= 128 && workloads.len() <= 128)?;
    networks.sort_by(|a, b| a.id.cmp(&b.id));
    let mut containers = BTreeMap::new();
    let mut pids = BTreeSet::new();
    let mut sandboxes = BTreeSet::new();
    for mut x in workloads {
        // Engine bindings describe sockets. Only the exact dual wildcard
        // pair is supported and the order of its two members is immaterial.
        for pair in x.ports.values_mut().flatten() {
            need(pair.len() == 2)?;
            pair.sort_unstable_by_key(|p| p.host_ip);
        }
        need(
            id(&x.id)
                && id(&x.sandbox)
                && x.pid > 1
                && x.pid <= i32::MAX as u32
                && !x.networks.is_empty()
                && x.networks.len() <= 128
                && x.sandbox_key == format!("/var/run/docker/netns/{}", &x.sandbox[..12])
                && pids.insert(x.pid)
                && sandboxes.insert(x.sandbox.clone())
                && containers.insert(x.id.clone(), x).is_none(),
        )?;
    }
    Ok(Source {
        networks,
        containers,
    })
}
fn number(s: &str) -> Result<u16> {
    let n = s.parse::<u16>().map_err(|_| Error::Invalid)?;
    need(n != 0 && n.to_string() == s)?;
    Ok(n)
}
impl Container {
    pub fn bindings(&self) -> Result<Vec<(Transport, u16, u16)>> {
        let mut result = Vec::new();
        for (key, row) in &self.ports {
            let Some(row) = row else { continue };
            let (port, proto) = key.split_once('/').ok_or(Error::Invalid)?;
            let proto = match proto {
                "tcp" => Transport::Tcp,
                "udp" => Transport::Udp,
                _ => return Err(Error::Conflict),
            };
            let [a, b] = row.as_slice() else {
                return Err(Error::Conflict);
            };
            need(
                a.host_ip.is_unspecified()
                    && b.host_ip.is_unspecified()
                    && a.host_ip.is_ipv4() != b.host_ip.is_ipv4()
                    && a.host_port == b.host_port,
            )?;
            result.push((proto, number(&a.host_port)?, number(port)?));
        }
        Ok(result)
    }
}
impl Network {
    pub fn bridge(&self) -> Result<String> {
        need(
            id(&self.id)
                && !self.name.is_empty()
                && self.driver == "bridge"
                && self.scope == "local"
                && self.v4
                && !self.v6
                && !self.internal
                && !self.config_only
                && !self.attachable
                && !self.ingress
                && self.config_from.network.is_empty()
                && self.ipam.driver == "default"
                && self.ipam.options.as_ref().is_none_or(|o| o.is_empty()),
        )?;
        let mut bridge = format!("br-{}", &self.id[..12]);
        let mut default = false;
        for (k, v) in &self.options {
            match (k.as_str(), v.as_str()) {
                ("com.docker.network.bridge.name", _) => bridge = v.clone(),
                ("com.docker.network.bridge.default_bridge", "true") => default = true,
                (
                    "com.docker.network.bridge.enable_icc"
                    | "com.docker.network.bridge.enable_ip_masquerade",
                    "true",
                )
                | ("com.docker.network.bridge.host_binding_ipv4", "0.0.0.0") => (),
                ("com.docker.network.driver.mtu", mtu) if number(mtu).is_ok() => (),
                _ => return Err(Error::Conflict),
            }
        }
        need(
            (bridge == "docker0") == default
                && (self.name == "bridge") == default
                && crate::transit::validate_name(&bridge).is_ok()
                && !bridge.bytes().all(|b| b.is_ascii_digit()),
        )?;
        Ok(bridge)
    }
}
