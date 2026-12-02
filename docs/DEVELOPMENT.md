# Development

The project requires Rust 2024, Cargo, and Linux for network behavior.
`nftables`, `iproute2`, and privileges are needed for enforce, rollback, and
real namespace tests.

```bash
cargo build --locked
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
```

Keep the architecture layered: CLI/configuration -> gateway/proxy ->
state/probes -> DNS/TLS and outbound/egress -> routing control plane.
Reuse the outbound connector so every route retains mandatory isolation.
Changes to routing should follow validation, lock acquisition, state
persistence, controlled installation, and verifiable rollback.

Add focused tests for changed or fixed behavior and document scenarios that
remain unverified. Do not modify host routing, services, nftables, or sysctls
without explicit authorization.

---

# Español

## Requisitos

- Rust con edición 2024 (Cargo.toml); `Cargo.lock` fija dependencias.
- Linux para ejecutar el servicio y pruebas de red. `nft`, `iproute2` y
  capabilities son necesarios para enforce/rollback y pruebas netns reales.
- No se declara una versión mínima de Rust ni una matriz de plataformas.

## Flujo local

```bash
cargo build --locked
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
```

`cargo build --locked --release` genera el artefacto de release. Consulta
[TESTING.md](TESTING.md) antes de pruebas con red o namespaces.

## Estructura y límites entre capas

Mantén la separación observable en `src/`: CLI/config → gateway/proxy →
state/probes → DNS/TLS y outbound/egress; `routing` opera el plano de control
del kernel. Evita que el proxy/gateway construya comandos de shell o manipule
directamente nftables. Reutiliza el conector de `outbound` para que ninguna
ruta omita las opciones obligatorias de aislamiento.

Los cambios de routing deben seguir el patrón de `RoutingEngine`: validación,
adquisición de lock, persistencia de recursos/originales, instalación
controlada y rollback verificable. No asumas que `Drop` funciona ante SIGKILL,
abort del proceso o fallo de kernel.

## Convenciones y evidencia

- Mantén tipos/errores explícitos, async Tokio en rutas de I/O y tiempos límite
  acumulativos donde corresponda.
- Para comportamiento de red, inyecta operaciones externas en helpers probables
  cuando el patrón existente lo permita; no dependas de la red real para cada
  prueba unitaria.
- Añade pruebas focalizadas a cambios nuevos o corregidos; describe aparte lo
  que las pruebas no cubren. Las pruebas ignoradas no son evidencia ejecutada.
- Revisa los llamadores al cambiar config o contratos. `DFluxConfig::load`
  acepta JSON, pero el CLI no lo usa; consulta [CONFIGURATION.md](CONFIGURATION.md).
- Actualiza docs con cada cambio de comportamiento/configuración/operación.
- No hagas cambios en servicios, reglas o configuración de producción durante
  el desarrollo sin autorización explícita.
