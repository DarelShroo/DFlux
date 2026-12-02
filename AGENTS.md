# AGENTS.md

Entry point for agents working on DFlux. Read this guide first, then only the
specialized guides relevant to the task. Statements describe the code inspected
in the worktree; do not turn a known limitation into a guarantee.

## Purpose and architecture

DFlux is a Rust/Tokio Linux gateway that evaluates connections and selects
DIRECT or REMOTE egress. `mode enforce` manages IPv4 nftables/TPROXY rules,
policy routing, and sysctls; `mode observe` exposes a local `CONNECT` proxy.
DNS, probes, and outbound connections use DoH and interface-isolated sockets.
See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/NETWORKING.md](docs/NETWORKING.md).

## Repository map

- `src/main.rs`, `src/cli.rs`, `src/config.rs`: dispatch, CLI, and configuration.
- `src/routing/`: nftables rules, sysctls, persistent state, locking, and rollback.
- `src/gateway/`: transparent listener, SNI/Host inspection, and TCP copying.
- `src/proxy/`: observe-mode `CONNECT` proxy.
- `src/probes/`: route classification, DNS-over-HTTPS, TCP, and TLS probes.
- `src/outbound/`, `src/egress/`: interface selection and socket isolation.
- `src/state/`: bounded route cache and per-host/port single-flight evaluation.
- `src/observability.rs`, `src/telemetry/`, `src/systemd_notify.rs`: events,
  process metrics, and notify/watchdog protocol.
- `tests/`: audit, resilience, namespace integration tests, and opt-in scripts
  under `tests/netns/`.
- `systemd/dflux.service`, `.env.example`, `scripts/run_audit_tests.sh`:
  operational examples and utilities; review them before use.

Technologies: Rust 2024, Tokio, Clap, nftables/iproute2, Linux sysfs/procfs,
and optional systemd. The project does not independently manage WireGuard,
VPN configuration, or system DNS configuration.

## Verified manifest commands

```bash
cargo build --locked
cargo build --locked --release
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
```

`cargo test` may query public DoH services. `integration_netns` tests are
marked `ignore`; they require privileges, `unshare`, `ip`, `nft`, and explicit
isolation validation. Consult [docs/TESTING.md](docs/TESTING.md) before
choosing or running tests. Do not treat
`scripts/run_audit_tests.sh --all` as an offline suite: it probes external
endpoints and clones a temporary repository.

## Invariants and precautions

1. Preserve existing LAN connectivity. Do not describe an unproven failure
   path as fail-open or expand capture/drop rules without tests.
2. Do not remove third-party rules, routes, or sysctls. Preserve installation
   and rollback order and verify ownership before deleting resources.
3. `SO_MARK` and `SO_BINDTODEVICE` are mandatory. On isolation errors, do not
   connect through another route or turn the error into fallback.
4. Do not reuse DIRECT DNS for REMOTE; DNS caches are separate by policy.
   Do not change failover behavior without regression tests.
5. Keep sockets, tasks, buffers, connections, and deadlines bounded.
   Admission uses semaphores and available-FD/memory estimates; it refuses to
   start if FD use cannot be measured or safe capacity is zero.
6. Application traffic is TCP passthrough; DFlux does not terminate client TLS
   or store payloads.
7. Enforce does not proxy IPv6 and rejects TCP 80/443. It must not install a
   global IPv6 forward-drop chain; other IPv6 forwarding follows host policy.
8. Do not claim `diagnose` queries live daemon metrics: it reports the invoking
   process. Persisted events can be loaded.
9. Do not run `mode enforce`, `rollback`, nft/ip/sysctl commands, or service
   changes on a production host for documentation or code tasks without explicit
   authorization.

## Change procedure

Before editing:

1. Inspect `git status` and preserve unrelated local changes.
2. Read the affected module, callers, and tests before changing contracts.
3. Trace CLI-to-network-to-cleanup flows when a change crosses layers.
4. Consult [docs/SECURITY.md](docs/SECURITY.md) and
   [docs/RELIABILITY.md](docs/RELIABILITY.md) for privileged changes.

After editing:

1. Run formatting, targeted tests, and appropriate build/lint validation.
2. Do not run namespace tests or operational commands until prerequisites and
   effects have been reviewed.
3. Update affected documentation for behavior, architecture, configuration,
   limits, or operational procedure changes.
4. Report actual results, tests not run, risks, and limitations.

A task is complete only when the change is scoped, preserves invariants,
builds, passes relevant checks, and matches the implemented behavior.
If critical verification is impossible, state that explicitly.

## Guides

- [Architecture](docs/ARCHITECTURE.md): modules and connection lifecycle.
- [Networking](docs/NETWORKING.md): nftables, interfaces, DNS, TPROXY, and IPv6 limits.
- [Configuration](docs/CONFIGURATION.md): CLI and environment variables.
- [Development](docs/DEVELOPMENT.md) / [testing](docs/TESTING.md): local work.
- [Deployment](docs/DEPLOYMENT.md): systemd, rollback, and precautions.
- [Security](docs/SECURITY.md) / [reliability](docs/RELIABILITY.md):
  trust boundaries and recovery.
- [Troubleshooting](docs/TROUBLESHOOTING.md): diagnostics.
- [Decisions](docs/DECISIONS.md): evidenced decisions and provenance.
