use anyhow::{Result, anyhow};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_RUN_DIR: &str = "/run/dflux";
pub const DEFAULT_LOCK_FILE: &str = "/run/dflux/dflux.lock";
pub const DEFAULT_STATE_FILE: &str = "/run/dflux/state.json";

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DeploymentState {
    pub uuid: String,
    pub pid: u32,
    pub created_at: u64,
    pub table_name: String,
    pub rule_pref: u32,
    pub fwmark: u32,
    pub table_id: u32,
    pub nft_active: bool,
    pub ip_rule_active: bool,
    pub ip_route_active: bool,
    #[serde(default)]
    pub ip_forward_original: Option<String>,
    #[serde(default)]
    pub send_redirects_original: Option<String>,
    #[serde(default)]
    pub direct_interface: String,
    #[serde(default = "default_exclude_subnets")]
    pub exclude_subnets: String,
    #[serde(default)]
    pub remote_interface: Option<String>,
    #[serde(default)]
    pub direct_send_redirects_original: Option<String>,
    #[serde(default)]
    pub remote_send_redirects_original: Option<String>,
    #[serde(default)]
    pub all_rp_filter_original: Option<String>,
    #[serde(default)]
    pub direct_rp_filter_original: Option<String>,
    #[serde(default)]
    pub conntrack_udp_timeout_stream_original: Option<String>,
    #[serde(default = "default_true")]
    pub preserve_ip_forward: bool,
}

fn default_true() -> bool {
    true
}

fn default_exclude_subnets() -> String {
    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8".to_string()
}

/// Manages routing rules using nftables and policy routing with strict concurrency control,
/// pre-validation, verified resource ownership, and conservative teardown.
pub struct RoutingEngine {
    port: u16,
    direct_iface: String,
    remote_iface: Option<String>,
    exclude_subnets: String,
    run_dir: PathBuf,
    lock_fd: Option<RawFd>,
    created_nft: AtomicBool,
    created_rule: AtomicBool,
    created_route: AtomicBool,
    state_active: AtomicBool,
    pub preserve_ip_forward: bool,
    force_sysctl_restore: bool,
    defer_cleanup_to_systemd: bool,
}

impl RoutingEngine {
    pub fn new(
        port: u16,
        direct_iface: String,
        remote_iface: Option<String>,
        exclude_subnets: String,
    ) -> Self {
        Self::new_with_run_dir(
            port,
            direct_iface,
            remote_iface,
            exclude_subnets,
            PathBuf::from(DEFAULT_RUN_DIR),
        )
    }

    pub fn new_with_run_dir(
        port: u16,
        direct_iface: String,
        remote_iface: Option<String>,
        exclude_subnets: String,
        run_dir: PathBuf,
    ) -> Self {
        let preserve_ip_forward = std::env::var("DFLUX_PRESERVE_IP_FORWARD")
            .map(|v| v.trim() != "0" && v.trim().to_lowercase() != "false")
            .unwrap_or(true);
        let defer_cleanup_to_systemd =
            std::env::var("DFLUX_SYSTEMD_ROLLBACK").is_ok_and(|value| value.trim() == "1");
        Self {
            port,
            direct_iface,
            remote_iface,
            exclude_subnets,
            run_dir,
            lock_fd: None,
            created_nft: AtomicBool::new(false),
            created_rule: AtomicBool::new(false),
            created_route: AtomicBool::new(false),
            state_active: AtomicBool::new(false),
            preserve_ip_forward,
            force_sysctl_restore: false,
            defer_cleanup_to_systemd,
        }
    }

    pub fn with_preserve_forwarding(
        port: u16,
        direct_iface: String,
        remote_iface: Option<String>,
        exclude_subnets: String,
        preserve_ip_forward: bool,
    ) -> Self {
        let mut engine = Self::new(port, direct_iface, remote_iface, exclude_subnets);
        engine.preserve_ip_forward = preserve_ip_forward;
        engine
    }

    /// Overrides the persisted forwarding-preservation policy for an explicit rollback request.
    pub fn force_sysctl_restore(&mut self) {
        self.force_sysctl_restore = true;
    }

    /// Sets up transparent proxy rules using nftables TPROXY with pre-validation and rollback tracking.
    pub fn start(&mut self) -> Result<()> {
        if self.direct_iface.trim().is_empty()
            || !Path::new("/sys/class/net")
                .join(&self.direct_iface)
                .exists()
        {
            return Err(anyhow!(
                "DIRECT interface '{}' does not exist",
                self.direct_iface
            ));
        }
        if let Some(remote) = &self.remote_iface
            && (remote.trim().is_empty() || !Path::new("/sys/class/net").join(remote).exists())
        {
            return Err(anyhow!("REMOTE interface '{}' does not exist", remote));
        }
        println!("Starting Routing Engine (nftables TPROXY)...");

        // 1. Acquire exclusive lockfile in protected directory
        self.acquire_lock()?;

        // 2. Pre-inspection: Check for conflicting pre-existing resources
        self.check_preexisting_conflicts()?;
        self.ensure_fail_open_rules_for(&self.direct_iface, &self.exclude_subnets)?;

        // 3. Initialize deployment state tracking.
        let uuid = format!(
            "{:016x}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        );
        let mut state = DeploymentState {
            uuid,
            pid: std::process::id(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs(),
            table_name: "dflux".to_string(),
            rule_pref: 32000,
            fwmark: 1,
            table_id: 100,
            nft_active: false,
            ip_rule_active: false,
            ip_route_active: false,
            ip_forward_original: None,
            send_redirects_original: None,
            direct_interface: self.direct_iface.clone(),
            exclude_subnets: self.exclude_subnets.clone(),
            remote_interface: self.remote_iface.clone(),
            direct_send_redirects_original: None,
            remote_send_redirects_original: None,
            all_rp_filter_original: None,
            direct_rp_filter_original: None,
            conntrack_udp_timeout_stream_original: None,
            preserve_ip_forward: self.preserve_ip_forward,
        };

        // 4. Configure kernel sysctls for transparent gateway forwarding
        let orig_fwd = Self::read_sysctl("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward");
        state.ip_forward_original = orig_fwd.clone();
        let orig_redir = Self::read_sysctl(
            "/proc/sys/net/ipv4/conf/all/send_redirects",
            "net.ipv4.conf.all.send_redirects",
        );
        state.send_redirects_original = orig_redir.clone();
        let direct_redir_path = format!(
            "/proc/sys/net/ipv4/conf/{}/send_redirects",
            self.direct_iface
        );
        let direct_redir_name = format!("net.ipv4.conf.{}.send_redirects", self.direct_iface);
        state.direct_send_redirects_original =
            Self::read_sysctl(&direct_redir_path, &direct_redir_name);
        if let Some(ref remote) = self.remote_iface {
            let remote_redir_path = format!("/proc/sys/net/ipv4/conf/{remote}/send_redirects");
            let remote_redir_name = format!("net.ipv4.conf.{remote}.send_redirects");
            state.remote_send_redirects_original =
                Self::read_sysctl(&remote_redir_path, &remote_redir_name);
        }
        state.all_rp_filter_original = Self::read_sysctl(
            "/proc/sys/net/ipv4/conf/all/rp_filter",
            "net.ipv4.conf.all.rp_filter",
        );
        let direct_rp_filter_path =
            format!("/proc/sys/net/ipv4/conf/{}/rp_filter", self.direct_iface);
        let direct_rp_filter_name = format!("net.ipv4.conf.{}.rp_filter", self.direct_iface);
        state.direct_rp_filter_original =
            Self::read_sysctl(&direct_rp_filter_path, &direct_rp_filter_name);
        let orig_ct_udp = Self::read_sysctl(
            "/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream",
            "net.netfilter.nf_conntrack_udp_timeout_stream",
        );
        if orig_ct_udp
            .as_ref()
            .and_then(|value| value.parse::<u32>().ok())
            .is_some_and(|secs| secs < 180)
        {
            state.conntrack_udp_timeout_stream_original = orig_ct_udp.clone();
        }
        self.save_state_atomic(&state)?;
        self.state_active.store(true, Ordering::SeqCst);

        // Enable IPv4 forwarding so non-proxied (UDP, non-80/443 TCP, ICMP) traffic is routed
        Self::write_sysctl("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", "1")
            .map_err(|error| anyhow!("Failed to enable required IPv4 forwarding: {error}"))?;

        // Disable ICMP redirects to prevent asymmetric routing confusion and client socket resets
        let _ = Self::write_sysctl(
            "/proc/sys/net/ipv4/conf/all/send_redirects",
            "net.ipv4.conf.all.send_redirects",
            "0",
        );
        let _ = Self::write_sysctl(&direct_redir_path, &direct_redir_name, "0");
        if let Some(ref rem) = self.remote_iface {
            let rem_redir_path = format!("/proc/sys/net/ipv4/conf/{}/send_redirects", rem);
            let rem_redir_name = format!("net.ipv4.conf.{}.send_redirects", rem);
            let _ = Self::write_sysctl(&rem_redir_path, &rem_redir_name, "0");
        }

        // Ensure loose reverse-path filtering (rp_filter <= 2) so return packets are not dropped
        if state.all_rp_filter_original.as_deref() == Some("1") {
            let _ = Self::write_sysctl(
                "/proc/sys/net/ipv4/conf/all/rp_filter",
                "net.ipv4.conf.all.rp_filter",
                "2",
            );
        }
        if state.direct_rp_filter_original.as_deref() == Some("1") {
            let _ = Self::write_sysctl(&direct_rp_filter_path, &direct_rp_filter_name, "2");
        }

        // Optimize conntrack UDP stream timeout for reliable voice/video calls (minimum 180s)
        if let Some(ref ct_val) = orig_ct_udp
            && let Ok(secs) = ct_val.parse::<u32>()
            && secs < 180
        {
            let _ = Self::write_sysctl(
                "/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream",
                "net.netfilter.nf_conntrack_udp_timeout_stream",
                "180",
            );
        }

        // 5. Step 1: Apply IPv4 rules and the selective IPv6 fail-closed rules.
        let full_rules = format!(
            "{}\n{}",
            self.generate_nft_rules(),
            self.generate_nft6_rules()
        );
        state.nft_active = true;
        self.save_state_atomic(&state)?;

        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(full_rules.as_bytes())?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            self.rollback_after_start_failure();
            return Err(anyhow!("Failed to apply nftables rules: {}", stderr.trim()));
        }

        self.created_nft.store(true, Ordering::SeqCst);

        // 6. Step 2: Add policy routing rule with pref 32000
        state.ip_rule_active = true;
        self.save_state_atomic(&state)?;
        if let Err(e) = Self::run_cmd_checked(
            Command::new("ip").args([
                "rule", "add", "fwmark", "1", "lookup", "100", "pref", "32000",
            ]),
            "Add policy routing rule (pref 32000)",
        ) {
            self.rollback_after_start_failure();
            return Err(e);
        }

        self.created_rule.store(true, Ordering::SeqCst);

        // 7. Step 3: Add local route in table 100
        state.ip_route_active = true;
        self.save_state_atomic(&state)?;
        if let Err(e) = Self::run_cmd_checked(
            Command::new("ip").args([
                "route",
                "add",
                "local",
                "0.0.0.0/0",
                "dev",
                "lo",
                "table",
                "100",
            ]),
            "Add local route in table 100",
        ) {
            self.rollback_after_start_failure();
            return Err(e);
        }

        self.created_route.store(true, Ordering::SeqCst);

        println!("Routing Engine rules applied successfully.");
        Ok(())
    }

    fn rollback_after_start_failure(&self) {
        if self.defer_cleanup_to_systemd {
            return;
        }
        if let Err(error) = self.stop() {
            eprintln!("CRITICAL: DFlux startup rollback failed: {error}");
        }
    }

    /// Generates structured nftables rules for IPv4 transparent gateway, forwarding, and NAT.
    pub fn generate_nft_rules(&self) -> String {
        let mut forward_mss = String::new();
        let mut postrouting_rem = String::new();
        if let Some(ref rem) = self.remote_iface {
            let rem_trimmed = rem.trim();
            if !rem_trimmed.is_empty() && rem_trimmed != "lo" {
                forward_mss = format!(
                    "        oifname \"{rem_trimmed}\" tcp flags syn tcp option maxseg size set 1380\n"
                );
                postrouting_rem = format!("        oifname \"{rem_trimmed}\" masquerade\n");
            }
        }

        format!(
            r#"table ip dflux {{
    chain prerouting {{
        type filter hook prerouting priority mangle; policy accept;
        ip daddr {{ {exclude_subnets} }} accept
        tcp dport {{ 80, 443 }} tproxy to :{port} meta mark set 0x1 accept
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        ct state invalid drop
        ct state {{ established, related }} accept
        ip protocol icmp accept
{forward_mss}    }}
    chain output_route {{
        type route hook output priority mangle; policy accept;
        meta mark 0x4446 accept
        ip daddr {{ {exclude_subnets} }} accept
    }}
    chain output_nat {{
        type nat hook output priority dstnat; policy accept;
        meta mark 0x4446 return
        ip daddr {{ {exclude_subnets} }} return
        tcp dport {{ 80, 443 }} redirect to :{port}
    }}
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr {{ {exclude_subnets} }} return
{postrouting_rem}    }}
}}"#,
            exclude_subnets = self.exclude_subnets,
            port = self.port,
            forward_mss = forward_mss,
            postrouting_rem = postrouting_rem,
        )
    }

    pub fn generate_fail_open_rules(&self) -> Result<Option<String>> {
        Self::generate_fail_open_rules_for(&self.direct_iface, &self.exclude_subnets)
    }

    fn generate_fail_open_rules_for(
        direct_iface: &str,
        exclude_subnets: &str,
    ) -> Result<Option<String>> {
        let interface = direct_iface.trim();
        if interface.is_empty() || interface == "lo" {
            return Ok(None);
        }
        if interface.len() > 15
            || !interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(anyhow!(
                "Invalid direct interface name for fail-open NAT: {interface:?}"
            ));
        }

        let exclusions = exclude_subnets
            .split(',')
            .map(str::trim)
            .map(|subnet| {
                let Some((address, prefix)) = subnet.split_once('/') else {
                    return Err(anyhow!("Invalid fail-open exclusion subnet: {subnet:?}"));
                };
                let address = address
                    .parse::<std::net::Ipv4Addr>()
                    .map_err(|_| anyhow!("Invalid fail-open exclusion subnet: {subnet:?}"))?;
                let prefix = prefix
                    .parse::<u8>()
                    .ok()
                    .filter(|prefix| *prefix <= 32)
                    .ok_or_else(|| anyhow!("Invalid fail-open exclusion subnet: {subnet:?}"))?;
                Ok(format!("{address}/{prefix}"))
            })
            .collect::<Result<Vec<_>>>()?;
        if exclusions.is_empty() {
            return Err(anyhow!(
                "At least one IPv4 exclusion subnet is required for fail-open NAT"
            ));
        }
        let exclusions = exclusions.join(", ");

        Ok(Some(format!(
            r#"table ip dflux_failopen {{
    chain postrouting {{
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr {{ {exclusions} }} return
        oifname "{interface}" counter masquerade comment "dflux fail-open direct NAT"
    }}
}}"#
        )))
    }

    fn ensure_fail_open_rules_for(&self, direct_iface: &str, exclude_subnets: &str) -> Result<()> {
        let Some(rules) = Self::generate_fail_open_rules_for(direct_iface, exclude_subnets)? else {
            return Ok(());
        };
        if Self::verify_fail_open_ownership_for(direct_iface, exclude_subnets)? {
            return Ok(());
        }

        let mut child = Command::new("nft")
            .arg("-f")
            .arg("-")
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| anyhow!("Failed to start fail-open nftables setup: {error}"))?;
        let write_result = child
            .stdin
            .take()
            .ok_or_else(|| anyhow!("Failed to open fail-open nftables input"))?
            .write_all(rules.as_bytes());
        if let Err(error) = write_result {
            let _ = child.kill();
            let _ = child.wait();
            return Err(anyhow!("Failed to send fail-open nftables rules: {error}"));
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(anyhow!(
                "Failed to install fail-open nftables rules: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        if !Self::verify_fail_open_ownership_for(direct_iface, exclude_subnets)? {
            return Err(anyhow!(
                "Fail-open nftables table was not present after installation"
            ));
        }
        Ok(())
    }

    fn verify_fail_open_ownership_for(direct_iface: &str, exclude_subnets: &str) -> Result<bool> {
        let output = Command::new("nft")
            .args(["list", "table", "ip", "dflux_failopen"])
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if nft_table_missing(&stderr) {
                return Ok(false);
            }
            return Err(anyhow!(
                "Unable to inspect fail-open nftables table: {}",
                stderr.trim()
            ));
        }

        let expected = Self::generate_fail_open_rules_for(direct_iface, exclude_subnets)?
            .ok_or_else(|| anyhow!("Fail-open table requires a direct interface"))?;
        let expected_exclusion = expected
            .lines()
            .find(|line| line.trim_start().starts_with("ip daddr"))
            .map(str::trim)
            .ok_or_else(|| anyhow!("Generated fail-open rules lack an exclusion rule"))?;
        let output = String::from_utf8_lossy(&output.stdout);
        let expected_interface = format!("oifname \"{}\"", direct_iface.trim());
        let expected_exclusions = nft_exclusion_set(expected_exclusion)
            .ok_or_else(|| anyhow!("Generated fail-open exclusions are malformed"))?;
        let actual_exclusions = output
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("ip daddr {"))
            .and_then(nft_exclusion_set);
        if output.contains("dflux fail-open direct NAT")
            && output.contains(&expected_interface)
            && output.contains("masquerade")
            && actual_exclusions.as_ref() == Some(&expected_exclusions)
            && output
                .lines()
                .filter(|line| line.contains("chain "))
                .count()
                == 1
            && output
                .lines()
                .filter(|line| line.contains("dflux fail-open direct NAT"))
                .count()
                == 1
        {
            Ok(true)
        } else {
            Err(anyhow!(
                "Refusing to use nftables table ip dflux_failopen: it is not the expected DFlux fail-open ruleset"
            ))
        }
    }

    /// Generates the IPv6 safety rules. IPv6 is not proxied: forwarded and
    /// locally generated web traffic is rejected, while other IPv6 traffic is
    /// left to the host's existing forwarding policy.
    pub fn generate_nft6_rules(&self) -> String {
        r#"table ip6 dflux6 {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        tcp dport { 80, 443 } reject
    }
    chain output {
        type filter hook output priority mangle; policy accept;
        tcp dport { 80, 443 } reject
    }
}"#
        .to_string()
    }

    /// Reads a kernel sysctl from procfs with fallback to the sysctl binary.
    pub fn read_sysctl(proc_path: &str, sysctl_name: &str) -> Option<String> {
        if let Ok(content) = fs::read_to_string(proc_path) {
            return Some(content.trim().to_string());
        }
        if let Ok(output) = Command::new("sysctl").args(["-n", sysctl_name]).output()
            && output.status.success()
        {
            return Some(String::from_utf8_lossy(&output.stdout).trim().to_string());
        }
        None
    }

    /// Writes a kernel sysctl to procfs with fallback to the sysctl binary.
    pub fn write_sysctl(proc_path: &str, sysctl_name: &str, value: &str) -> Result<()> {
        if let Ok(mut f) = OpenOptions::new().write(true).open(proc_path)
            && f.write_all(value.as_bytes()).is_ok()
        {
            return Ok(());
        }
        let res = Command::new("sysctl")
            .args(["-w", &format!("{sysctl_name}={value}")])
            .output();
        match res {
            Ok(out) if out.status.success() => Ok(()),
            Ok(out) => Err(anyhow!(
                "sysctl -w {} failed: {}",
                sysctl_name,
                String::from_utf8_lossy(&out.stderr).trim()
            )),
            Err(e) => Err(anyhow!(
                "Failed to execute sysctl for {}: {}",
                sysctl_name,
                e
            )),
        }
    }

    fn cleanup_nft_tables_with(
        should_remove: bool,
        verify_v4: impl FnOnce() -> Result<bool>,
        delete_v4: impl FnOnce() -> Result<()>,
        verify_v6: impl FnOnce() -> Result<bool>,
        delete_v6: impl FnOnce() -> Result<()>,
    ) -> (bool, Vec<String>) {
        fn cleanup_family(
            family: &str,
            verify: impl FnOnce() -> Result<bool>,
            delete: impl FnOnce() -> Result<()>,
            complete: &mut bool,
            errors: &mut Vec<String>,
        ) {
            match verify() {
                Ok(true) => {
                    if let Err(error) = delete() {
                        *complete = false;
                        errors.push(format!("Delete {family} DFlux nftables table: {error}"));
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    *complete = false;
                    errors.push(format!("Verify {family} DFlux nftables table: {error}"));
                }
            }
        }

        if !should_remove {
            return (true, Vec::new());
        }
        let mut complete = true;
        let mut errors = Vec::new();
        cleanup_family("IPv4", verify_v4, delete_v4, &mut complete, &mut errors);
        cleanup_family("IPv6", verify_v6, delete_v6, &mut complete, &mut errors);
        (complete, errors)
    }

    /// Conservatively rolls back network resources created by DFlux.
    /// Order: (1) Ensure direct fail-open NAT, (2) verify ownership and remove DFlux nftables,
    /// (3) delete policy routing, (4) restore sysctls, (5) remove state when cleanup is complete.
    pub fn stop(&self) -> Result<()> {
        println!("Stopping Routing Engine and reverting changes...");
        let _rollback_lock = if self.lock_fd.is_none() && self.run_dir == Path::new(DEFAULT_RUN_DIR)
        {
            Some(self.acquire_lock_file()?)
        } else {
            None
        };
        let state_file = self.run_dir.join("state.json");
        let mut loaded_state = match Self::read_state_file(&state_file) {
            Ok(state) => Some(state),
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io_error| io_error.kind() == std::io::ErrorKind::NotFound) =>
            {
                None
            }
            Err(error) => {
                return Err(anyhow!(
                    "Unable to read DFlux routing state for rollback: {error}"
                ));
            }
        };

        let mut errors = Vec::new();

        let direct_iface = loaded_state
            .as_ref()
            .map(|state| state.direct_interface.clone())
            .filter(|interface| !interface.trim().is_empty())
            .unwrap_or_else(|| self.direct_iface.clone());
        let exclude_subnets = loaded_state
            .as_ref()
            .map(|state| state.exclude_subnets.as_str())
            .filter(|subnets| !subnets.trim().is_empty())
            .unwrap_or(&self.exclude_subnets);
        let network_state_active = loaded_state
            .as_ref()
            .is_some_and(|state| state.nft_active || state.ip_rule_active || state.ip_route_active)
            || self.created_nft.load(Ordering::SeqCst)
            || self.created_rule.load(Ordering::SeqCst)
            || self.created_route.load(Ordering::SeqCst);
        if network_state_active || (loaded_state.is_none() && !self.direct_iface.trim().is_empty())
        {
            self.ensure_fail_open_rules_for(&direct_iface, exclude_subnets)?;
        }

        // Remove the IPv4 and IPv6 tables independently; the IPv6 reject table
        // must not survive merely because the IPv4 table is already absent.
        let should_remove_nft = self.created_nft.load(Ordering::SeqCst)
            || loaded_state.as_ref().is_some_and(|s| s.nft_active);
        let (nft_cleanup_complete, nft_errors) = Self::cleanup_nft_tables_with(
            should_remove_nft,
            Self::verify_nft_ownership,
            || {
                Self::run_cmd_checked(
                    Command::new("nft").args(["delete", "table", "ip", "dflux"]),
                    "Delete nftables table ip dflux",
                )
                .map(|_| ())
            },
            Self::verify_nft6_ownership,
            || {
                Self::run_cmd_checked(
                    Command::new("nft").args(["delete", "table", "ip6", "dflux6"]),
                    "Delete nftables table ip6 dflux6",
                )
                .map(|_| ())
            },
        );
        errors.extend(nft_errors);
        if nft_cleanup_complete {
            self.created_nft.store(false, Ordering::SeqCst);
            if let Some(ref mut state) = loaded_state
                && state.nft_active
            {
                state.nft_active = false;
                if let Err(error) = Self::save_state_to_path(&state_file, state) {
                    errors.push(format!(
                        "Save routing state after nftables cleanup: {error}"
                    ));
                }
            }
        }

        // Step 2: Remove ip rule pref 32000
        let should_remove_rule = self.created_rule.load(Ordering::SeqCst)
            || loaded_state.as_ref().is_some_and(|s| s.ip_rule_active);

        let rule_cleanup_complete = if should_remove_rule {
            match Self::verify_ip_rule_ownership() {
                Ok(true) => match Self::run_cmd_checked(
                    Command::new("ip").args([
                        "rule", "del", "pref", "32000", "fwmark", "1", "lookup", "100",
                    ]),
                    "Delete ip rule (pref 32000)",
                ) {
                    Ok(_) => true,
                    Err(error) => {
                        errors.push(error.to_string());
                        false
                    }
                },
                Ok(false) => true,
                Err(error) => {
                    errors.push(format!("Verify DFlux ip rule: {error}"));
                    false
                }
            }
        } else {
            true
        };
        if rule_cleanup_complete {
            self.created_rule.store(false, Ordering::SeqCst);
            if let Some(ref mut state) = loaded_state
                && state.ip_rule_active
            {
                state.ip_rule_active = false;
                if let Err(error) = Self::save_state_to_path(&state_file, state) {
                    errors.push(format!("Save routing state after ip rule cleanup: {error}"));
                }
            }
        }

        // Step 3: Remove ip route in table 100
        let should_remove_route = self.created_route.load(Ordering::SeqCst)
            || loaded_state.as_ref().is_some_and(|s| s.ip_route_active);

        let route_cleanup_complete = if should_remove_route {
            match Self::verify_ip_route_ownership() {
                Ok(true) => match Self::run_cmd_checked(
                    Command::new("ip").args([
                        "route",
                        "del",
                        "local",
                        "0.0.0.0/0",
                        "dev",
                        "lo",
                        "table",
                        "100",
                    ]),
                    "Delete local route in table 100",
                ) {
                    Ok(_) => true,
                    Err(error) => {
                        errors.push(error.to_string());
                        false
                    }
                },
                Ok(false) => true,
                Err(error) => {
                    errors.push(format!("Verify DFlux local route: {error}"));
                    false
                }
            }
        } else {
            true
        };
        if route_cleanup_complete {
            self.created_route.store(false, Ordering::SeqCst);
            if let Some(ref mut state) = loaded_state
                && state.ip_route_active
            {
                state.ip_route_active = false;
                if let Err(error) = Self::save_state_to_path(&state_file, state) {
                    errors.push(format!("Save routing state after route cleanup: {error}"));
                }
            }
        }

        // Step 4: Restore sysctls if previously recorded
        if let Some(ref st) = loaded_state {
            let should_preserve =
                should_preserve_ip_forward(self.force_sysctl_restore, st.preserve_ip_forward);
            if should_preserve && (!st.direct_interface.trim().is_empty() || network_state_active) {
                if let Err(error) =
                    Self::write_sysctl("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", "1")
                {
                    errors.push(format!("Preserve net.ipv4.ip_forward=1: {error}"));
                }
                println!("Preserving net.ipv4.ip_forward=1 to maintain LAN gateway connectivity.");
            } else if let Some(ref orig_fwd) = st.ip_forward_original
                && orig_fwd != "1"
                && let Err(error) = Self::write_sysctl(
                    "/proc/sys/net/ipv4/ip_forward",
                    "net.ipv4.ip_forward",
                    orig_fwd,
                )
            {
                errors.push(format!("Restore net.ipv4.ip_forward: {error}"));
            }
            if let Some(ref orig_redir) = st.send_redirects_original
                && let Err(error) = Self::write_sysctl(
                    "/proc/sys/net/ipv4/conf/all/send_redirects",
                    "net.ipv4.conf.all.send_redirects",
                    orig_redir,
                )
            {
                errors.push(format!("Restore net.ipv4.conf.all.send_redirects: {error}"));
            }
            if let Some(ref original) = st.direct_send_redirects_original {
                if !st.direct_interface.is_empty() {
                    let path = format!(
                        "/proc/sys/net/ipv4/conf/{}/send_redirects",
                        st.direct_interface
                    );
                    let name = format!("net.ipv4.conf.{}.send_redirects", st.direct_interface);
                    if let Err(error) = Self::write_sysctl(&path, &name, original) {
                        errors.push(format!("Restore {name}: {error}"));
                    }
                }
            } else if let Some(ref original) = st.send_redirects_original
                && !self.direct_iface.is_empty()
            {
                let path = format!(
                    "/proc/sys/net/ipv4/conf/{}/send_redirects",
                    self.direct_iface
                );
                let name = format!("net.ipv4.conf.{}.send_redirects", self.direct_iface);
                if let Err(error) = Self::write_sysctl(&path, &name, original) {
                    errors.push(format!("Restore {name}: {error}"));
                }
            }
            if let (Some(interface), Some(original)) = (
                st.remote_interface.as_ref(),
                st.remote_send_redirects_original.as_ref(),
            ) {
                let path = format!("/proc/sys/net/ipv4/conf/{interface}/send_redirects");
                let name = format!("net.ipv4.conf.{interface}.send_redirects");
                if let Err(error) = Self::write_sysctl(&path, &name, original) {
                    errors.push(format!("Restore {name}: {error}"));
                }
            }
            if let Some(ref original) = st.all_rp_filter_original
                && let Err(error) = Self::write_sysctl(
                    "/proc/sys/net/ipv4/conf/all/rp_filter",
                    "net.ipv4.conf.all.rp_filter",
                    original,
                )
            {
                errors.push(format!("Restore net.ipv4.conf.all.rp_filter: {error}"));
            }
            if let Some(ref original) = st.direct_rp_filter_original
                && !st.direct_interface.is_empty()
            {
                let path = format!("/proc/sys/net/ipv4/conf/{}/rp_filter", st.direct_interface);
                let name = format!("net.ipv4.conf.{}.rp_filter", st.direct_interface);
                if let Err(error) = Self::write_sysctl(&path, &name, original) {
                    errors.push(format!("Restore {name}: {error}"));
                }
            }
            if let Some(ref orig_ct) = st.conntrack_udp_timeout_stream_original
                && let Err(error) = Self::write_sysctl(
                    "/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream",
                    "net.netfilter.nf_conntrack_udp_timeout_stream",
                    orig_ct,
                )
            {
                errors.push(format!(
                    "Restore net.netfilter.nf_conntrack_udp_timeout_stream: {error}"
                ));
            }
        } else if !self.force_sysctl_restore
            && self.preserve_ip_forward
            && !direct_iface.trim().is_empty()
            && direct_iface != "lo"
            && let Err(error) =
                Self::write_sysctl("/proc/sys/net/ipv4/ip_forward", "net.ipv4.ip_forward", "1")
        {
            errors.push(format!("Preserve net.ipv4.ip_forward=1: {error}"));
        }

        // Step 5: If all resources are verified cleaned, remove state.json
        if let Some(ref st) = loaded_state
            && !st.nft_active
            && !st.ip_rule_active
            && !st.ip_route_active
            && let Err(error) = fs::remove_file(&state_file)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            errors.push(format!("Remove DFlux routing state: {error}"));
        }
        if !state_file.exists() {
            self.state_active.store(false, Ordering::SeqCst);
        }
        if !errors.is_empty() {
            return Err(anyhow!(
                "Routing rollback incomplete: {}",
                errors.join("; ")
            ));
        }

        println!("Routing Engine stopped.");
        Ok(())
    }

    /// Acquires an exclusive file lock on /run/dflux/dflux.lock to prevent concurrent instances.
    /// The lockfile is NEVER unlinked on completion to avoid race conditions.
    fn acquire_lock(&mut self) -> Result<()> {
        let file = self.acquire_lock_file()?;
        let fd = file.as_raw_fd();
        std::mem::forget(file);
        self.lock_fd = Some(fd);
        Ok(())
    }

    fn acquire_lock_file(&self) -> Result<std::fs::File> {
        use std::os::fd::FromRawFd;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;

        if !self.run_dir.exists() {
            let _ = fs::create_dir_all(&self.run_dir);
            let _ = fs::set_permissions(&self.run_dir, fs::Permissions::from_mode(0o700));
        }

        let dir_path = std::ffi::CString::new(self.run_dir.as_os_str().as_bytes())?;
        let dir_fd = unsafe {
            libc::open(
                dir_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(anyhow!(
                "Failed to securely open routing state directory: {}",
                std::io::Error::last_os_error()
            ));
        }
        let dir = unsafe { std::fs::File::from_raw_fd(dir_fd) };
        let dir_meta = dir.metadata()?;
        if !dir_meta.file_type().is_dir()
            || dir_meta.uid() != 0
            || (dir_meta.mode() & 0o777) != 0o700
        {
            return Err(anyhow!(
                "Routing state directory must be a root-owned real directory with mode 0700"
            ));
        }
        let lock_fd = open_lockfile_at(dir.as_raw_fd());
        if lock_fd < 0 {
            return Err(anyhow!(
                "Failed to securely open lockfile relative to routing directory: {}",
                std::io::Error::last_os_error()
            ));
        }
        let file = unsafe { std::fs::File::from_raw_fd(lock_fd) };

        let fd = file.as_raw_fd();
        let meta = file.metadata()?;
        if !meta.file_type().is_file() || meta.uid() != 0 || (meta.mode() & 0o777) & 0o077 != 0 {
            return Err(anyhow!(
                "Routing lockfile must be a root-owned regular file with restrictive permissions"
            ));
        }
        let ret = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if ret != 0 {
            return Err(anyhow!(
                "Another instance of DFlux is currently active (lockfile held in {:?})",
                self.run_dir
            ));
        }

        Ok(file)
    }

    /// Pre-installation check: aborts if conflicting network resources already exist.
    fn check_preexisting_conflicts(&self) -> Result<()> {
        let state_path = self.run_dir.join("state.json");
        if state_path.exists()
            && let Ok(state) = Self::read_state_file(&state_path)
        {
            // Check if the process recorded in state is still alive
            let is_alive = unsafe { libc::kill(state.pid as libc::pid_t, 0) == 0 };
            if is_alive {
                return Err(anyhow!(
                    "DFlux instance (PID {}) is already running with active state file",
                    state.pid
                ));
            }
        }

        // Check nftables table
        if let Ok(output) = Command::new("nft")
            .args(["list", "table", "ip", "dflux"])
            .output()
            && output.status.success()
        {
            return Err(anyhow!(
                "Conflict detected: nftables table 'ip dflux' already exists on the system"
            ));
        }

        if let Ok(output) = Command::new("nft")
            .args(["list", "table", "ip6", "dflux6"])
            .output()
            && output.status.success()
        {
            return Err(anyhow!(
                "Conflict detected: nftables table 'ip6 dflux6' already exists on the system"
            ));
        }

        // Check ip rule pref 32000
        if let Ok(output) = Command::new("ip")
            .args(["rule", "show", "pref", "32000"])
            .output()
        {
            let out_str = String::from_utf8_lossy(&output.stdout);
            if !out_str.trim().is_empty() {
                return Err(anyhow!(
                    "Conflict detected: ip rule at pref 32000 already exists: '{}'",
                    out_str.trim()
                ));
            }
        }

        // Check ip route in table 100
        if let Ok(output) = Command::new("ip")
            .args(["route", "show", "table", "100"])
            .output()
        {
            let out_str = String::from_utf8_lossy(&output.stdout);
            if !out_str.trim().is_empty() {
                return Err(anyhow!(
                    "Conflict detected: routing table 100 already contains routes: '{}'",
                    out_str.trim()
                ));
            }
        }

        Ok(())
    }

    /// Verifies that table ip dflux belongs to DFlux and does not contain arbitrary third-party chains.
    pub fn verify_nft_ownership() -> Result<bool> {
        let output = Command::new("nft")
            .args(["list", "table", "ip", "dflux"])
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if nft_table_missing(&stderr) {
                return Ok(false);
            }
            return Err(anyhow!(
                "Unable to inspect nftables table ip dflux: {}",
                stderr.trim()
            ));
        }
        let out_str = String::from_utf8_lossy(&output.stdout);
        // Table must contain dflux markers
        if out_str.contains("0x4446") || out_str.contains("tproxy to") {
            Ok(true)
        } else {
            Err(anyhow!(
                "Refusing to delete 'table ip dflux': table does not match DFlux signature"
            ))
        }
    }

    pub fn verify_nft6_ownership() -> Result<bool> {
        let output = Command::new("nft")
            .args(["list", "table", "ip6", "dflux6"])
            .output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if nft_table_missing(&stderr) {
                return Ok(false);
            }
            return Err(anyhow!(
                "Unable to inspect nftables table ip6 dflux6: {}",
                stderr.trim()
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        if text.contains("reject") && text.contains("dflux6") {
            Ok(true)
        } else {
            Err(anyhow!(
                "Refusing to delete 'table ip6 dflux6': table does not match DFlux signature"
            ))
        }
    }

    /// Verifies that ip rule pref 32000 matches DFlux parameters exactly.
    pub fn verify_ip_rule_ownership() -> Result<bool> {
        let output = Command::new("ip")
            .args(["rule", "show", "pref", "32000"])
            .output()?;
        if !output.status.success() {
            return Err(anyhow!(
                "Unable to inspect ip rule pref 32000: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let out_str = String::from_utf8_lossy(&output.stdout);
        if out_str.contains("fwmark 0x1 lookup 100") || out_str.contains("fwmark 1 lookup 100") {
            Ok(true)
        } else if out_str.trim().is_empty() {
            Ok(false)
        } else {
            Err(anyhow!(
                "Refusing to delete ip rule at pref 32000: parameters do not match DFlux ('{}')",
                out_str.trim()
            ))
        }
    }

    /// Verifies that table 100 route matches DFlux parameters.
    pub fn verify_ip_route_ownership() -> Result<bool> {
        let output = Command::new("ip")
            .args(["route", "show", "table", "100"])
            .output()?;
        if !output.status.success() {
            return Err(anyhow!(
                "Unable to inspect route table 100: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let out_str = String::from_utf8_lossy(&output.stdout);
        if out_str.contains("local default dev lo") || out_str.contains("local 0.0.0.0/0 dev lo") {
            Ok(true)
        } else if out_str.trim().is_empty() {
            Ok(false)
        } else {
            Err(anyhow!(
                "Refusing to delete route in table 100: route does not match DFlux ('{}')",
                out_str.trim()
            ))
        }
    }

    /// Executes a command and verifies that status.success() is true.
    pub fn run_cmd_checked(cmd: &mut Command, desc: &str) -> Result<String> {
        let output = cmd
            .output()
            .map_err(|e| anyhow!("Failed to execute command for {}: {}", desc, e))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "{} failed with exit code {:?}: {}",
                desc,
                output.status.code(),
                stderr.trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Atomically writes state to /run/dflux/state.json using a temporary file and rename().
    fn save_state_atomic(&self, state: &DeploymentState) -> Result<()> {
        let state_path = self.run_dir.join("state.json");
        Self::save_state_to_path(&state_path, state)
    }

    pub fn save_state_to_path(state_path: &Path, state: &DeploymentState) -> Result<()> {
        let parent = state_path
            .parent()
            .ok_or_else(|| anyhow!("Invalid state path"))?;
        fs::create_dir_all(parent)?;

        let tmp_path = parent.join(format!("state.json.tmp.{}", std::process::id()));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)?;

        let json = serde_json::to_string_pretty(state)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
        drop(file);

        fs::rename(&tmp_path, state_path)?;
        Ok(())
    }

    pub fn read_state_file(path: &Path) -> Result<DeploymentState> {
        let content = fs::read_to_string(path)?;
        let state: DeploymentState = serde_json::from_str(&content)?;
        Ok(state)
    }
}

fn nft_table_missing(stderr: &str) -> bool {
    let message = stderr.to_ascii_lowercase();
    message.contains("no such file") || message.contains("does not exist")
}

fn nft_exclusion_set(rule: &str) -> Option<Vec<String>> {
    let (prefix, remainder) = rule.split_once('{')?;
    if prefix.trim() != "ip daddr" {
        return None;
    }
    let (entries, suffix) = remainder.split_once('}')?;
    if suffix.trim() != "return" {
        return None;
    }
    let mut entries = entries
        .split(',')
        .map(str::trim)
        .map(str::to_string)
        .collect::<Vec<_>>();
    entries.sort();
    Some(entries)
}

/// Opens the fixed lock filename relative to the already validated directory descriptor.
fn should_preserve_ip_forward(force_restore: bool, persisted_policy: bool) -> bool {
    persisted_policy && !force_restore
}

fn open_lockfile_at(dir_fd: RawFd) -> RawFd {
    let lock_name = std::ffi::CString::new("dflux.lock").expect("static lock filename");
    unsafe {
        libc::openat(
            dir_fd,
            lock_name.as_ptr(),
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    }
}

impl Drop for RoutingEngine {
    fn drop(&mut self) {
        let has_active_state = self.created_nft.load(Ordering::SeqCst)
            || self.created_rule.load(Ordering::SeqCst)
            || self.created_route.load(Ordering::SeqCst)
            || self.state_active.load(Ordering::SeqCst);
        if self.defer_cleanup_to_systemd && has_active_state {
            eprintln!("Routing cleanup deferred to systemd ExecStopPost.");
        } else if has_active_state && let Err(error) = self.stop() {
            eprintln!("CRITICAL: DFlux routing cleanup failed during drop: {error}");
        }
        if let Some(fd) = self.lock_fd.take() {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

#[cfg(test)]
mod lockfile_tests {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "dflux-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn engine(dir: &Path) -> RoutingEngine {
        RoutingEngine::new_with_run_dir(12345, "lo".into(), None, "127.0.0.0/8".into(), dir.into())
    }

    #[test]
    fn explicit_restore_overrides_persisted_forwarding_preservation() {
        assert!(should_preserve_ip_forward(false, true));
        assert!(!should_preserve_ip_forward(true, true));
        assert!(!should_preserve_ip_forward(false, false));
    }

    #[test]
    fn rollback_checks_ipv6_table_when_ipv4_table_is_absent() {
        let ipv6_deleted = std::cell::Cell::new(false);
        let (complete, errors) = RoutingEngine::cleanup_nft_tables_with(
            true,
            || Ok(false),
            || panic!("IPv4 table is absent"),
            || Ok(true),
            || {
                ipv6_deleted.set(true);
                Ok(())
            },
        );

        assert!(complete);
        assert!(errors.is_empty());
        assert!(ipv6_deleted.get());
    }

    #[test]
    fn rollback_attempts_ipv6_cleanup_after_ipv4_delete_error() {
        let ipv6_deleted = std::cell::Cell::new(false);
        let (complete, errors) = RoutingEngine::cleanup_nft_tables_with(
            true,
            || Ok(true),
            || Err(anyhow!("simulated IPv4 deletion failure")),
            || Ok(true),
            || {
                ipv6_deleted.set(true);
                Ok(())
            },
        );

        assert!(!complete);
        assert_eq!(errors.len(), 1);
        assert!(ipv6_deleted.get());
    }

    #[test]
    fn lock_creation_stays_relative_to_validated_open_directory() {
        let root = temp_root("openat");
        let original = root.join("run");
        fs::create_dir_all(&original).unwrap();
        use std::os::unix::ffi::OsStrExt;
        let cpath = std::ffi::CString::new(original.as_os_str().as_bytes()).unwrap();
        let dirfd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            )
        };
        assert!(dirfd >= 0);
        fs::rename(&original, root.join("moved")).unwrap();
        fs::create_dir(&original).unwrap();
        let replacement_lock = original.join("dflux.lock");
        fs::write(&replacement_lock, b"attacker path").unwrap();
        let fd = open_lockfile_at(dirfd);
        assert!(fd >= 0);
        let opened = unsafe { std::fs::File::from_raw_fd(fd) };
        let moved_meta = fs::metadata(root.join("moved/dflux.lock")).unwrap();
        assert_eq!(opened.metadata().unwrap().ino(), moved_meta.ino());
        assert_ne!(
            opened.metadata().unwrap().ino(),
            fs::metadata(replacement_lock).unwrap().ino()
        );
        unsafe {
            libc::close(dirfd);
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// Run explicitly as root with `cargo test lockfile_root_security_matrix -- --ignored`.
    #[test]
    #[ignore = "requires root ownership and permission changes"]
    fn lockfile_root_security_matrix() {
        let root = temp_root("lock-matrix");
        fs::create_dir_all(&root).unwrap();

        let valid = root.join("valid");
        fs::create_dir(&valid).unwrap();
        fs::set_permissions(&valid, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            engine(&valid).acquire_lock().is_ok(),
            "root-owned 0700 directory and regular 0600 lock are accepted"
        );

        let symlink_target = root.join("target");
        fs::create_dir(&symlink_target).unwrap();
        let symlink_dir = root.join("symlink-dir");
        std::os::unix::fs::symlink(&symlink_target, &symlink_dir).unwrap();
        assert!(engine(&symlink_dir).acquire_lock().is_err());

        let wrong_owner = root.join("wrong-owner");
        fs::create_dir(&wrong_owner).unwrap();
        fs::set_permissions(&wrong_owner, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            std::process::Command::new("chown")
                .args(["65534:65534", wrong_owner.to_str().unwrap()])
                .status()
                .unwrap()
                .success()
        );
        assert!(engine(&wrong_owner).acquire_lock().is_err());

        let wrong_mode = root.join("wrong-mode");
        fs::create_dir(&wrong_mode).unwrap();
        fs::set_permissions(&wrong_mode, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(engine(&wrong_mode).acquire_lock().is_err());

        let valid_file = root.join("valid-file");
        fs::create_dir(&valid_file).unwrap();
        fs::set_permissions(&valid_file, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(valid_file.join("dflux.lock"), b"").unwrap();
        fs::set_permissions(
            valid_file.join("dflux.lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(engine(&valid_file).acquire_lock().is_ok());

        let symlink_file = root.join("symlink-file");
        fs::create_dir(&symlink_file).unwrap();
        fs::set_permissions(&symlink_file, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(root.join("lock-target"), b"").unwrap();
        std::os::unix::fs::symlink(root.join("lock-target"), symlink_file.join("dflux.lock"))
            .unwrap();
        assert!(engine(&symlink_file).acquire_lock().is_err());

        let wrong_file_owner = root.join("wrong-file-owner");
        fs::create_dir(&wrong_file_owner).unwrap();
        fs::set_permissions(&wrong_file_owner, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(wrong_file_owner.join("dflux.lock"), b"").unwrap();
        fs::set_permissions(
            wrong_file_owner.join("dflux.lock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert!(
            std::process::Command::new("chown")
                .args([
                    "65534:65534",
                    wrong_file_owner.join("dflux.lock").to_str().unwrap()
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(engine(&wrong_file_owner).acquire_lock().is_err());

        let wrong_type = root.join("wrong-type");
        fs::create_dir(&wrong_type).unwrap();
        fs::set_permissions(&wrong_type, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(wrong_type.join("dflux.lock")).unwrap();
        assert!(engine(&wrong_type).acquire_lock().is_err());

        let mut held = engine(&valid);
        held.acquire_lock().unwrap();
        let contender = std::process::Command::new("python3")
            .arg("-c")
            .arg("import fcntl,os,sys; f=os.open(sys.argv[1],os.O_RDWR);\ntry: fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)\nexcept BlockingIOError: sys.exit(0)\nsys.exit(1)")
            .arg(valid.join("dflux.lock")).status().unwrap();
        assert_eq!(
            contender.code(),
            Some(0),
            "a second process cannot acquire the held lock"
        );
        drop(held);
        fs::remove_dir_all(root).unwrap();
    }
}
