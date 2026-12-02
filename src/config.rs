use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;

fn default_tcp_idle_timeout() -> u64 {
    120
}

fn default_half_close_timeout() -> u64 {
    15
}

fn default_preserve_ip_forward() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DFluxConfig {
    pub egress: EgressConfig,
    pub gateway: GatewayConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressConfig {
    pub direct_interface: String,
    pub remote_interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayConfig {
    pub port: u16,
    pub proxy_port: u16,
    pub exclude_subnets: String,
    #[serde(default = "default_tcp_idle_timeout")]
    pub tcp_idle_timeout_secs: u64,
    #[serde(default = "default_half_close_timeout")]
    pub half_close_timeout_secs: u64,
    #[serde(default)]
    pub max_connections: Option<usize>,
    #[serde(default = "default_preserve_ip_forward")]
    pub preserve_ip_forward: bool,
    #[serde(default)]
    pub watchdog_secs: Option<u64>,
}

impl Default for DFluxConfig {
    fn default() -> Self {
        let direct_iface = std::env::var("DFLUX_DIRECT_IFACE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(Self::detect_default_interface)
            .unwrap_or_default();

        Self {
            egress: EgressConfig {
                direct_interface: direct_iface,
                remote_interface: std::env::var("DFLUX_REMOTE_IFACE")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
            },
            gateway: GatewayConfig {
                port: std::env::var("DFLUX_TPROXY_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(12345),
                proxy_port: std::env::var("DFLUX_PROXY_PORT")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(8080),
                exclude_subnets: std::env::var("DFLUX_EXCLUDE_SUBNETS").unwrap_or_else(|_| {
                    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8".to_string()
                }),
                tcp_idle_timeout_secs: std::env::var("DFLUX_TCP_IDLE_TIMEOUT_SECS")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(120),
                half_close_timeout_secs: std::env::var("DFLUX_HALF_CLOSE_TIMEOUT_SECS")
                    .ok()
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(15),
                max_connections: std::env::var("DFLUX_MAX_CONNECTIONS")
                    .ok()
                    .and_then(|p| p.parse().ok()),
                preserve_ip_forward: std::env::var("DFLUX_PRESERVE_IP_FORWARD")
                    .map(|v| v.trim() != "0" && v.trim().to_lowercase() != "false")
                    .unwrap_or(true),
                watchdog_secs: std::env::var("DFLUX_WATCHDOG_SECS")
                    .ok()
                    .and_then(|p| p.parse().ok()),
            },
        }
    }
}

impl DFluxConfig {
    pub fn load(path: &str) -> Result<Self> {
        let content = fs::read_to_string(path).context("Failed to read config file")?;
        let config: DFluxConfig =
            serde_json::from_str(&content).context("Failed to parse config file")?;
        config.validate()?;
        Ok(config)
    }

    /// Validates the configuration to ensure security invariants are met.
    pub fn validate(&self) -> Result<()> {
        self.validate_with_sysfs(std::path::Path::new("/sys/class/net"))
    }

    fn validate_with_sysfs(&self, sysfs: &std::path::Path) -> Result<()> {
        if self.egress.direct_interface.trim().is_empty() {
            return Err(anyhow::anyhow!(
                "direct_interface is required and cannot be empty"
            ));
        }
        if !Self::is_physical_interface_at(&self.egress.direct_interface, sysfs) {
            return Err(anyhow::anyhow!(
                "direct_interface '{}' is not verified as a physical interface in sysfs; configure a valid physical interface",
                self.egress.direct_interface
            ));
        }
        if let Some(remote) = &self.egress.remote_interface {
            let remote = remote.trim();
            if remote.is_empty() || remote.contains('/') || remote == "." || remote == ".." {
                return Err(anyhow::anyhow!(
                    "remote_interface must be a valid interface name"
                ));
            }
            if !sysfs.join(remote).exists() {
                return Err(anyhow::anyhow!(
                    "remote_interface '{}' does not exist in sysfs",
                    remote
                ));
            }
        }
        if self.gateway.port == 0 || self.gateway.proxy_port == 0 {
            return Err(anyhow::anyhow!("gateway ports must be non-zero"));
        }
        if self.gateway.max_connections == Some(0) {
            return Err(anyhow::anyhow!(
                "max_connections must be greater than 0 when configured"
            ));
        }
        if self.gateway.tcp_idle_timeout_secs == 0 {
            return Err(anyhow::anyhow!(
                "tcp_idle_timeout_secs must be greater than 0"
            ));
        }
        if self.gateway.half_close_timeout_secs == 0 {
            return Err(anyhow::anyhow!(
                "half_close_timeout_secs must be greater than 0"
            ));
        }
        for subnet in self.gateway.exclude_subnets.split(',') {
            let subnet = subnet.trim();
            let Some((address, prefix)) = subnet.split_once('/') else {
                return Err(anyhow::anyhow!(
                    "invalid exclude_subnets entry '{}': expected IPv4 CIDR",
                    subnet
                ));
            };
            let Ok(prefix_bits) = prefix.parse::<u8>() else {
                return Err(anyhow::anyhow!(
                    "invalid exclude_subnets entry '{}': expected IPv4 CIDR",
                    subnet
                ));
            };
            if address.parse::<std::net::Ipv4Addr>().is_err() || prefix_bits > 32 {
                return Err(anyhow::anyhow!(
                    "invalid exclude_subnets entry '{}': expected IPv4 CIDR",
                    subnet
                ));
            }
        }
        Ok(())
    }

    /// Checks if a network interface is a real physical interface (not a virtual/VPN/bridge).
    pub fn is_physical_interface(iface: &str) -> bool {
        Self::is_physical_interface_at(iface, std::path::Path::new("/sys/class/net"))
    }

    fn is_physical_interface_at(iface: &str, sys_class_net: &std::path::Path) -> bool {
        let iface = iface.trim();
        if iface.is_empty() || iface == "lo" || iface.contains('/') || iface == "." || iface == ".."
        {
            return false;
        }
        let iface_dir = sys_class_net.join(iface);
        if iface_dir.join("device").exists() {
            return true;
        }
        // In virtualized/container environments (LXC, Docker veth), physical network devices
        // appear under /sys/devices/virtual/net without a hardware 'device' symlink,
        // but have link type 1 (ARPHRD_ETHER).
        if let Ok(type_str) = std::fs::read_to_string(iface_dir.join("type"))
            && type_str.trim() == "1"
        {
            return true;
        }
        false
    }

    /// Attempts to auto-detect the default physical network interface by parsing `ip route show default`
    pub fn detect_default_interface() -> Option<String> {
        if let Ok(output) = std::process::Command::new("ip")
            .args(["route", "show", "default"])
            .output()
        {
            let output_str = String::from_utf8_lossy(&output.stdout);
            // output looks like: "default via 192.168.1.1 dev wlp14s0 proto dhcp metric 600"
            for part in output_str.split_whitespace().collect::<Vec<_>>().windows(2) {
                if part[0] == "dev" {
                    let cand = part[1].to_string();
                    if Self::is_physical_interface(&cand) {
                        return Some(cand);
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "dflux-config-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn config(interface: &str) -> DFluxConfig {
        DFluxConfig {
            egress: EgressConfig {
                direct_interface: interface.into(),
                remote_interface: None,
            },
            gateway: GatewayConfig {
                port: 12345,
                proxy_port: 8080,
                exclude_subnets: "127.0.0.0/8".into(),
                tcp_idle_timeout_secs: 120,
                half_close_timeout_secs: 15,
                max_connections: None,
                preserve_ip_forward: true,
                watchdog_secs: None,
            },
        }
    }

    #[test]
    fn validates_configured_physical_and_rejects_virtual_missing_or_unreadable_sysfs() {
        let root = temp_path("sysfs");
        let physical = root.join("enp-test");
        std::fs::create_dir_all(physical.join("device")).unwrap();
        std::fs::create_dir_all(root.join("tun-test")).unwrap();

        assert!(config("enp-test").validate_with_sysfs(&root).is_ok());
        let mut with_remote = config("enp-test");
        with_remote.egress.remote_interface = Some("tun-test".into());
        assert!(with_remote.validate_with_sysfs(&root).is_ok());
        with_remote.egress.remote_interface = Some("missing-remote".into());
        assert!(with_remote.validate_with_sysfs(&root).is_err());
        assert!(config("tun-test").validate_with_sysfs(&root).is_err());
        assert!(config("missing-test").validate_with_sysfs(&root).is_err());
        assert!(config("").validate_with_sysfs(&root).is_err());
        let mut no_connections = config("enp-test");
        no_connections.gateway.max_connections = Some(0);
        assert!(no_connections.validate_with_sysfs(&root).is_err());
        no_connections.gateway.max_connections = Some(1);
        assert!(no_connections.validate_with_sysfs(&root).is_ok());
        // A non-directory sysfs root models a sysfs lookup that cannot provide an interface.
        let invalid_sysfs = temp_path("not-sysfs");
        std::fs::write(&invalid_sysfs, b"not a sysfs directory").unwrap();
        assert!(config("eth0").validate_with_sysfs(&invalid_sysfs).is_err());

        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_file(invalid_sysfs);
    }
}
