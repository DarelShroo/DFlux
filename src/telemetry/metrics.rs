use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const FD_RESERVE: usize = 128;
const MAX_CONNECTIONS: usize = 10_000;
const MEMORY_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
const MEMORY_PER_CONNECTION_BYTES: u64 = 1024 * 1024;
const FALLBACK_MEMORY_CONNECTIONS: usize = 128;

#[derive(Debug, Default)]
pub struct GatewayMetrics {
    pub active_connections: AtomicUsize,
    pub idle_connections: AtomicUsize,
    pub half_closed_connections: AtomicUsize,
    pub total_connections: AtomicU64,
    pub rejected_connections: AtomicU64,
    pub accept_errors: AtomicU64,
    pub emfile_errors: AtomicU64,
    pub idle_timeouts: AtomicU64,
    pub half_close_timeouts: AtomicU64,
    pub bytes_client_to_server: AtomicU64,
    pub bytes_server_to_client: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayMetricsSnapshot {
    pub open_fds: Option<usize>,
    pub soft_fd_limit: u64,
    pub hard_fd_limit: u64,
    pub fd_utilization_pct: Option<f64>,
    pub resident_memory_bytes: Option<u64>,
    pub available_memory_bytes: Option<u64>,
    pub active_connections: usize,
    pub idle_connections: usize,
    pub half_closed_connections: usize,
    pub total_connections: u64,
    pub rejected_connections: u64,
    pub accept_errors: u64,
    pub emfile_errors: u64,
    pub idle_timeouts: u64,
    pub half_close_timeouts: u64,
    pub bytes_client_to_server: u64,
    pub bytes_server_to_client: u64,
}

static GLOBAL_METRICS: OnceLock<Arc<GatewayMetrics>> = OnceLock::new();

pub fn global_metrics() -> Arc<GatewayMetrics> {
    GLOBAL_METRICS
        .get_or_init(|| Arc::new(GatewayMetrics::default()))
        .clone()
}

pub fn get_open_fd_count() -> Option<usize> {
    let entries = std::fs::read_dir("/proc/self/fd").ok()?;
    let entries = entries.collect::<std::io::Result<Vec<_>>>().ok()?;
    entries.len().checked_sub(1)
}

pub fn get_fd_limits() -> (u64, u64) {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } == 0 {
        (rlim.rlim_cur, rlim.rlim_max)
    } else {
        (1024, 1024)
    }
}

pub fn get_resident_memory_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let resident_kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?;
    Some(resident_kib.saturating_mul(1024))
}

pub fn get_available_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let host_available = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemAvailable:"))?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()?
        .saturating_mul(1024);

    let cgroup_max = std::fs::read_to_string("/sys/fs/cgroup/memory.max")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    let cgroup_current = std::fs::read_to_string("/sys/fs/cgroup/memory.current")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok());
    match (cgroup_max, cgroup_current) {
        (Some(max), Some(current)) => Some(host_available.min(max.saturating_sub(current))),
        _ => Some(host_available),
    }
}

pub fn raise_nofile_limit(target: u64) -> std::io::Result<(u64, u64)> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let desired = rlim.rlim_max.min(target as libc::rlim_t);
    if desired > rlim.rlim_cur {
        rlim.rlim_cur = desired;
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok((rlim.rlim_cur, rlim.rlim_max))
}

pub fn calculate_safe_max_connections(configured: Option<usize>) -> usize {
    let (soft, _) = get_fd_limits();
    let open_fds = get_open_fd_count();
    let available_memory = get_available_memory_bytes();
    calculate_safe_max_connections_with_limits(configured, soft, open_fds, available_memory)
}

fn calculate_safe_max_connections_with_limits(
    configured: Option<usize>,
    soft_fd_limit: u64,
    open_fds: Option<usize>,
    available_memory: Option<u64>,
) -> usize {
    let used = open_fds.and_then(|count| u64::try_from(count).ok());
    let available_fd_budget = used
        .map(|used| {
            soft_fd_limit
                .saturating_sub(used)
                .saturating_sub(FD_RESERVE as u64)
        })
        .unwrap_or_default();
    // Each connection uses 2 FDs: client + server
    let safe_from_nofile = usize::try_from(available_fd_budget / 2).unwrap_or(usize::MAX);
    let safe_from_memory = available_memory
        .map(|bytes| {
            bytes
                .saturating_sub(MEMORY_RESERVE_BYTES)
                .checked_div(MEMORY_PER_CONNECTION_BYTES)
                .unwrap_or_default() as usize
        })
        .unwrap_or(FALLBACK_MEMORY_CONNECTIONS);
    let safe_limit = safe_from_nofile.min(safe_from_memory).min(MAX_CONNECTIONS);
    configured.unwrap_or(safe_limit).min(safe_limit)
}

impl GatewayMetrics {
    pub fn snapshot(&self) -> GatewayMetricsSnapshot {
        let open_fds = get_open_fd_count();
        let (soft, hard) = get_fd_limits();
        let pct =
            open_fds.and_then(|open| (soft > 0).then_some((open as f64 / soft as f64) * 100.0));
        GatewayMetricsSnapshot {
            open_fds,
            soft_fd_limit: soft,
            hard_fd_limit: hard,
            fd_utilization_pct: pct,
            resident_memory_bytes: get_resident_memory_bytes(),
            available_memory_bytes: get_available_memory_bytes(),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            idle_connections: self.idle_connections.load(Ordering::Relaxed),
            half_closed_connections: self.half_closed_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            accept_errors: self.accept_errors.load(Ordering::Relaxed),
            emfile_errors: self.emfile_errors.load(Ordering::Relaxed),
            idle_timeouts: self.idle_timeouts.load(Ordering::Relaxed),
            half_close_timeouts: self.half_close_timeouts.load(Ordering::Relaxed),
            bytes_client_to_server: self.bytes_client_to_server.load(Ordering::Relaxed),
            bytes_server_to_client: self.bytes_server_to_client.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_limit_respects_available_memory_even_with_high_fd_limit() {
        let available = 300 * 1024 * 1024;
        let safe = calculate_safe_max_connections_with_limits(
            Some(10_000),
            65_536,
            Some(0),
            Some(available),
        );
        assert_eq!(safe, 236);
        assert_eq!(
            calculate_safe_max_connections_with_limits(Some(25), 65_536, Some(0), Some(available),),
            25
        );
    }

    #[test]
    fn connection_limit_uses_conservative_fallback_when_memory_is_unavailable() {
        assert_eq!(
            calculate_safe_max_connections_with_limits(None, 65_536, Some(0), None),
            FALLBACK_MEMORY_CONNECTIONS
        );
        assert_eq!(
            calculate_safe_max_connections_with_limits(None, 200, Some(0), Some(32 * 1024 * 1024),),
            0
        );
    }

    #[test]
    fn connection_limit_subtracts_open_descriptors_and_reserve() {
        let available_memory = Some(1024 * 1024 * 1024);
        assert_eq!(
            calculate_safe_max_connections_with_limits(None, 160, Some(129), available_memory,),
            0
        );
        assert_eq!(
            calculate_safe_max_connections_with_limits(None, 512, Some(128), available_memory,),
            128
        );
        assert_eq!(
            calculate_safe_max_connections_with_limits(None, 65_536, None, available_memory,),
            0,
            "an unavailable FD count must not be reported as available capacity"
        );
        assert_eq!(
            calculate_safe_max_connections_with_limits(Some(0), 65_536, Some(0), available_memory,),
            0
        );
    }
}
