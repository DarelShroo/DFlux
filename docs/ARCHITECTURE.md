# Architecture

DFlux is implemented as a Rust/Tokio Linux gateway. It loads CLI/configuration,
starts either a local observe proxy or the enforce control/data plane, evaluates
hostnames, and forwards application TCP traffic without terminating TLS.

The transparent gateway inspects an initial HTTP Host or TLS SNI, caches route
decisions, performs isolated DNS/probes, applies mandatory socket isolation,
and copies TCP streams bidirectionally. The routing engine owns nftables,
policy-routing, sysctls, persisted state, locking, and rollback.

## Key modules

- `src/main.rs`, `src/cli.rs`, `src/config.rs`: startup and dispatch.
- `src/routing/`: kernel routing and rollback.
- `src/gateway/` and `src/proxy/`: enforce and observe listeners.
- `src/probes/` and `src/state/`: route probes and hostname cache.
- `src/outbound/` and `src/egress/`: isolated DIRECT/REMOTE connections.
- `src/observability.rs`, `src/telemetry/`, `src/systemd_notify.rs`: events and lifecycle.

Only IPv4 TCP ports 80 and 443 are proxied by enforce. IPv6 TCP ports 80/443
are explicitly rejected; the IPv6 table has no `forward` base chain, so other
forwarded IPv6 traffic follows the host firewall and routing policy.

---

# Español

Este documento describe la implementación, no una arquitectura objetivo.
Puntos de entrada: `src/main.rs`, `src/cli.rs`, `src/config.rs`.

## Componentes

| Componente | Código | Responsabilidad |
|---|---|---|
| CLI y arranque | `main.rs`, `cli.rs` | Carga `.env`, crea tracing/observabilidad, prepara config y despacha comandos. |
| Configuración | `config.rs` | Lee variables de entorno, detecta interfaz, valida interfaces y CIDR. No hay subcomando CLI para cargar JSON. |
| Routing | `routing/mod.rs` | Captura IPv4, rechazo IPv6 selectivo de web, `ip rule`/ruta local IPv4, sysctls, estado `/run/dflux`, exclusión mutua y rollback. |
| Gateway | `gateway/mod.rs` | Listener TCP transparente; destino original, inspección, selección de ruta y streaming. |
| Proxy | `proxy/mod.rs` | Listener `127.0.0.1`, parseo HTTP CONNECT y selección forzada a DIRECT en observe. |
| Inspector | `gateway/inspector.rs` | Peek acotado de HTTP Host o TLS SNI; no consume bytes de la conexión. |
| Decisión y estado | `probes/mod.rs`, `state/mod.rs` | Sondeos direct-first, decisión por hostname/puerto, caché FIFO acotada, single-flight cancelable y fallos. |
| DNS y TLS | `probes/dns.rs`, `probes/tls.rs` | DoH A con TTL de A/CNAME, caché por política acotada y TLS de validación para sondeos. |
| Egress de aplicación | `egress/mod.rs`, `outbound/mod.rs` | Selección DIRECT/REMOTE; `SO_MARK` y `SO_BINDTODEVICE` obligatorios en conexiones salientes. |
| Recursos y señales | `gateway/copy.rs`, `telemetry/metrics.rs`, `systemd_notify.rs` | Copia full-duplex con timeouts, límites/contadores y notify/watchdog. |
| Eventos | `observability.rs` | Buffer y cola de disco acotados, worker JSONL, rotación y exportación diagnóstica. |

`Cargo.toml` define Rust 2024. Las dependencias principales son Tokio, Clap,
rustls/tokio-rustls, Hickory DNS wire-format, serde/serde_json, tracing, libc y
socket2. La versión exacta está fijada por `Cargo.lock`.

## Flujo de arranque

1. `main` carga `.env` si existe e inicializa tracing y el observador.
2. En `mode`, eleva el límite blando de FDs hasta 65 536 cuando el límite duro
   lo permite, aplica overrides y valida config.
3. `observe` arranca el proxy local sin tocar routing.
4. `enforce` valida interfaces, pre-bindea el listener transparente, inicia
   `RoutingEngine` y solo después notifica `READY=1` a systemd.
5. SIGINT/SIGTERM llama a `stop`; el `Drop` del engine intenta limpieza si la
   salida ocurre por otra ruta. La unidad systemd también ejecuta `rollback`.

## Flujo de conexión

```mermaid
sequenceDiagram
    participant C as Cliente
    participant N as nftables
    participant G as Gateway
    participant I as Inspector
    participant S as StateManager / probes
    participant O as Outbound
    participant E as DIRECT o REMOTE
    C->>N: TCP IPv4 :80/:443
    N->>G: TPROXY (reenviado) o redirect (OUTPUT local)
    G->>I: recuperar destino y peek inicial
    I-->>G: Host/SNI o IP original
    G->>S: caché single-flight / evaluación
    S->>O: DoH y sondeos aislados por ruta
    O->>E: SO_MARK + SO_BINDTODEVICE + TCP
    E-->>G: conexión upstream
    G-->>C: copia TCP bidireccional
```

Detalles de captura, fallback y reglas efectivas: [NETWORKING.md](NETWORKING.md).

## Límites observados

- Solo se administra explícitamente TCP IPv4 web (puertos 80/443). UDP, ICMP y
  otros puertos no reciben decisión por hostname; IPv4 forwarding/NAT depende
  de las reglas del host.
- La tabla `ip6 dflux6` rechaza TCP web, sin definir una cadena `forward`; el
  tráfico IPv6 restante sigue las políticas del host.
- Las decisiones en memoria distinguen el puerto. La caché de rutas admite
  hasta 5 000 claves y la caché DNS hasta 2 000 entradas por política; las
  respuestas DNS usan el menor TTL de la cadena CNAME y sus A records, con un
  máximo de 300 segundos.
- La cola de persistencia JSONL no bloquea a los productores async. Si se llena
  o falla el disco, la métrica `dropped_disk_events` registra la pérdida.
- `observe` procesa solicitudes `CONNECT`, no solicitudes HTTP ordinarias.
- El gateway solo posee decisiones/cache en memoria; no hay API de control
  remoto ni endpoint de métricas.
- La admisión cuenta FDs ya abiertos y reserva capacidad antes de calcular el
  máximo concurrente. Si no puede medir FDs o no hay capacidad segura, el modo
  no inicia el listener.
