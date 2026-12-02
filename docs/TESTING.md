# Testing and validation

Run targeted tests appropriate to the changed area; the complete
`cargo test --locked` command is not guaranteed to be offline because it can
contact public DoH endpoints.

```bash
cargo test --locked
cargo test --locked --test audit_tests
cargo test --locked --test gateway_resilience_tests
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
```

Namespace tests are opt-in, require privileges and Linux networking tools, and
must be run only in a disposable environment. Mock or simulated failures do
not prove representative host behavior. For routing changes, verify DIRECT,
REMOTE, isolation failures, DNS/cache behavior, rollback, IPv4/IPv6 scope,
and shutdown/recovery.

---

# Español

## Comandos

```bash
cargo test --locked
cargo test --locked --test audit_tests
cargo test --locked --test gateway_resilience_tests
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo build --locked --release
```

Ejecuta selectores adecuados al cambio; el comando completo `cargo test`
incluye pruebas que hacen conexiones DoH externas. No se considera una suite
offline garantizada.

## Cobertura comprobada en el árbol

- Pruebas unitarias en config, estado, inspector, routing helpers, DNS parsing,
  aislamiento outbound, proxy y copia TCP.
- `tests/audit_tests.rs`: pruebas de caché/single-flight, probes, DoH wire
  validation/timeout, aislamiento de socket, rollback state y helpers. Incluye
  regresiones para decisiones host/puerto y reglas IPv6 sin forward global.
- `tests/gateway_resilience_tests.rs`: idle/half-close, límites, metrics,
  watchdog protocol, conexiones paralelas y errores de aceptación simulados.
- Pruebas unitarias de `state`, DNS, evaluación de rutas, observabilidad,
  routing helpers y configuración cubren cancelación/panic de single-flight,
  límites de cardinalidad, TTL, intentos multi-IP, errores de escritura de
  eventos, métricas FD no disponibles, idle gauge y `max_connections=0`.
- `tests/integration_netns.rs`: pruebas reales de interfaces/mark, lifecycle
  del RoutingEngine y redirect/rollback. Están `#[ignore]`; algunas requieren
  root/capabilities además de `unshare`, `ip` y `nft`.

Las pruebas de concurrencia/backpressure o fallos de aceptación simulados no
ejercitan necesariamente el bucle de producción end-to-end. No hay medición
automática de cobertura configurada en Cargo.toml.

Validación realizada el 2026-12-02:

- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`,
  `cargo clippy --locked --all-targets -- -D warnings` y
  `cargo build --locked --release`: pasaron.
- `cargo test --locked`: pasó; 44 pruebas de librería (1 ignorada), 21 de
  `audit_tests` y 12 de `gateway_resilience_tests`. Las siete pruebas de
  namespace quedan ignoradas por defecto.
- Pruebas aisladas opt-in: pasaron los 6 casos de
  `integration_netns`, `test_fail_open_lifecycle`, y los escenarios de
  `test_fd_admission.sh` y `test_fail_closed_tcp.sh`.
- `cargo audit audit`: sin vulnerabilidades ni avisos en 233 crates.
  `cargo deny check` completó advisories, bans y sources, pero la comprobación
  completa falla en licenses: el repositorio no define `deny.toml` ni licencia
  SPDX para el paquete DFlux, y cargo-deny niega por defecto las licencias no
  permitidas explícitamente. No se asignó una licencia legal al proyecto por
  inferencia; hay que fijar esa política antes de exigir el check completo.
  La comprobación de dependencias también advirtió versiones paralelas de
  `rand`, `rand_core`, `syn` y `synstructure` requeridas por el grafo actual.
- `systemd-analyze verify` pasó con una copia temporal de la unidad que apunta
  al binario construido. La unidad original apunta a
  `/usr/local/bin/dflux`, que no está instalado en este entorno. No se instaló
  ni inició ningún servicio.

## Namespace tests (opt-in)

Lee el cuerpo de cada test antes de habilitarlo. El patrón habitual:

```bash
cargo test --locked --test integration_netns -- --list
cargo test --locked --test integration_netns test_netns_output_mark_and_routing_isolation -- --ignored --exact --nocapture
bash tests/netns/test_fd_admission.sh
bash tests/netns/test_fail_closed_tcp.sh
```

La lista identifica qué prueba requiere qué privilegio. Ejecuta solo en un
entorno descartable; no elimines `--ignored` ni ejecutes `RoutingEngine` contra
el namespace del host. El test real de rollback documenta explícitamente
ejecución root; el test debe crear su namespace hijo aislado.

Los dos scripts `tests/netns/` crean user/network namespaces y una interfaz
local; el de fail-closed también crea una veth peer, usa nftables, mata el
daemon de prueba y valida tráfico TCP antes, durante, después de `SIGKILL` y
después de rollback. Ambos verifican que el namespace difiere del host y no
añaden una ruta por defecto. Necesitan `unshare`, `ip`, `nft`, `timeout`,
`prlimit`, Python 3; el de tráfico también necesita `nsenter`, `taskset` y
`mount`. Si el entorno bloquea user namespaces/capabilities, el script termina
sin ejecutar el escenario. Ejecuta solo en un host de desarrollo desechable y
revisa el script primero.

El ensayo fail-closed ejecuta rollback CLI directamente; no arranca una
instancia systemd. La prueba `test_systemd_owns_single_post_exit_rollback`
comprueba la estructura de `ExecStopPost`, pero no sustituye una integración
con el supervisor. La verificación de la unidad usa una copia temporal con la
ruta del binario adaptada; no instala ni modifica la unidad del sistema.

## Script auxiliar

`scripts/run_audit_tests.sh` ofrece `--unit`, `--routing`, `--endpoints`,
`--bench`, `--all`. No se recomienda `--all` en CI/offline: consulta APIs
externas, descarga/clona un repositorio y borra su directorio temporal
específico. `--unit` llama solo `cargo test --test audit_tests`, cuyo conjunto
puede probar DNS real.

## Criterios para cambios de red

Antes de cerrar una modificación de routing/egress, exige evidencia para:

1. DIRECT, REMOTE, rechazo de errores de aislamiento y failover clasificado.
2. DNS independiente por egress, timeout total, caché y respuesta malformada.
3. Creación parcial, errores de rollback y preservación de reglas de terceros.
4. Conectividad IPv4/IPv6 y tráfico excluido en namespace aislado.
5. Shutdown normal y fallo del daemon/systemd, con estado/kernel inspeccionado.

La cobertura actual no prueba todos esos escenarios. Reporta explícitamente los
que no pudieron correrse. Consulta [RELIABILITY.md](RELIABILITY.md) para no
convertir resultados de mocks en garantías del host.
