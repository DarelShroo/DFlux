# Reliability and recovery

DFlux uses bounded admission, stream buffers, caches, DNS lookups, and an
asynchronous event writer. These limits reduce resource exhaustion; they do
not provide absolute availability or host-level recovery guarantees.

## Runtime bounds

- Connection admission is the minimum of configured capacity, available file
  descriptors after subtracting currently open descriptors and a 128-FD
  reserve, the memory estimate, and 10,000 connections. Each connection is
  estimated at two additional FDs and 1 MiB. If FD use cannot be measured or
  the resulting capacity is zero, the listener does not start. `max_connections`
  must be greater than zero.
- The memory estimate reserves 64 MiB. If cgroup v2 memory data is unavailable,
  it uses a conservative 128-connection memory fallback. The estimate does not
  model every allocator, runtime task, or kernel buffer and is not an OOM
  guarantee.
- Route decisions are keyed by normalized hostname and port, with at most
  5,000 entries. DNS entries are separate for DIRECT and REMOTE, capped at
  2,000 entries per policy. Both use FIFO eviction. DNS honors the minimum TTL
  across the CNAME path and A records, capped at 300 seconds; zero-TTL answers
  are returned but not cached. At most 2,000 distinct DNS lookups may be in
  flight; new distinct misses receive an error above that limit.
- Route probes try at most three addresses within the route's total timeout.
  Application connects use at most three candidates and a cumulative 4-second
  budget. Isolation failures remain fatal to that attempt.
- Stream copy uses a 128 KiB buffer per direction, configurable idle timeout
  (120 seconds by default), and half-close grace (15 seconds by default).
  `idle_connections` counts copies whose two directions are waiting for data;
  it returns to zero when the copy ends or is cancelled.
- Event persistence runs on a dedicated thread with a bounded queue sized by
  `DFLUX_LOG_BUFFER_CAPACITY`. Queue-full and disk-write failures increment
  `dropped_disk_events`. CLI exit waits up to two seconds for a flush, including
  when a command returns an error; a crash or forced termination can lose
  queued events.

## Recovery behavior

- Enforce pre-binds its listener before installing routing rules and records
  partial state before operations. Rollback verifies owned resources, reports
  incomplete cleanup, and retains state when resources remain.
- Normal shutdown may clean up in `Drop`; when systemd rollback is configured,
  the unit runs one `ExecStopPost` rollback after the service exits. `Drop`
  cannot run after `SIGKILL`, kernel failure, or power loss. If rollback cannot
  run or fails, captured IPv4 TCP 80/443 may remain unavailable until an
  operator retries rollback. DFlux deliberately keeps this path fail-closed;
  a DIRECT bypass could leak traffic that the policy assigned to REMOTE.
- The `dflux_failopen` table supplies direct NAT for traffic after routing
  cleanup; it does not bypass active TPROXY/OUTPUT capture while the listener
  is absent.
- The service unit allows five starts in 60 seconds. Systemd may stop
  restarting after that limit. The notify watchdog reports accept-loop
  liveness and suppresses pings when FD use is critical or cannot be measured;
  it does not prove that every connection handler or external route is healthy.
- IPv6 is not proxied. Enforce rejects IPv6 TCP 80/443 but has no IPv6
  `forward` chain, so other forwarded IPv6 traffic follows host policy. See
  [NETWORKING.md](NETWORKING.md).
- Some sysctl writes during startup are best-effort. Rollback restores values
  it recorded and reports failures, but cannot guarantee complete restoration
  when the kernel, permissions, or interfaces are unavailable. The explicit
  `rollback --restore-sysctls` option overrides persisted forwarding
  preservation and may disable IPv4 forwarding required by a LAN.

## Observability limits

`diagnose --metrics` runs in a separate process and reports that process's
FDs, memory, and zeroed in-process connection counters; it is not a live daemon
metrics endpoint. It can load buffered events from the active JSONL file.
Treat event data and exports as sensitive operational records.

Host availability claims require representative tests in an isolated topology.
Mocked errors, generated nftables text, and local process tests do not prove
recovery on every host or tunnel.
