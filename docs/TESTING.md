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
  validation/timeout, aislamiento de socket, rollback state y helpers.
- `tests/gateway_resilience_tests.rs`: idle/half-close, límites, metrics,
  watchdog protocol, conexiones paralelas y errores de aceptación simulados.
- `tests/integration_netns.rs`: pruebas reales de interfaces/mark, lifecycle
  del RoutingEngine y redirect/rollback. Están `#[ignore]`; algunas requieren
  root/capabilities además de `unshare`, `ip` y `nft`.

Las pruebas de concurrencia/backpressure o fallos de aceptación simulados no
ejercitan necesariamente el bucle de producción end-to-end. No hay medición
automática de cobertura configurada en Cargo.toml.

## Namespace tests (opt-in)

Lee el cuerpo de cada test antes de habilitarlo. El patrón habitual:

```bash
cargo test --test integration_netns -- --list
cargo test --test integration_netns test_netns_output_mark_and_routing_isolation -- --ignored --exact --nocapture
```

La lista identifica qué prueba requiere qué privilegio. Ejecuta solo en un
entorno descartable; no elimines `--ignored` ni ejecutes `RoutingEngine` contra
el namespace del host. El test real de rollback documenta explícitamente
ejecución root; el test debe crear su namespace hijo aislado.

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
