# Technical decisions and provenance

This document separates evidenced implementation decisions from undocumented
historical rationale. The repository has no formal ADR directory; commit titles
may provide context but do not prove complete alternatives or motivations.

Verifiable decisions include Rust 2024/Tokio, an externally managed tunnel
interface, mandatory marked and device-bound sockets, independent DoH/DNS
resolution per egress policy, DIRECT-first probing, a loopback observe proxy,
persistent routing rollback state, IPv4 forwarding preservation, and the
current lack of IPv6 proxy support.

Open questions remain around the choice of DoH providers, numeric routing
values, load/SLO evidence, full IPv6 proxy support, and state-file upgrade
protocol. Future rationale must cite tests/issues/commits or be labeled as a
proposal.

---

# Español

Este archivo separa decisiones verificadas de racionales históricos no
documentados. El historial local contiene commits hasta `075ef8f` (2026-11-24)
y no hay ADR formales en el repositorio. Los títulos de commit dan contexto,
pero no demuestran por sí solos alternativas o motivaciones completas.

## Decisiones verificables en código

| Decisión | Evidencia actual | Implicación |
|---|---|---|
| Rust 2024 + Tokio | `Cargo.toml`, módulos async | Un solo binario sirve CLI, daemon y pruebas. |
| Túnel externo por interfaz | `egress/`, `outbound/`; sin cliente VPN | La configuración y disponibilidad de WireGuard/OpenVPN/WARP pertenecen al host. |
| Egress DIRECT/REMOTE por socket | `SO_MARK=0x4446`, `SO_BINDTODEVICE` obligatorio | Errores de aislamiento abortan; no degradar silenciosamente. |
| DNS DoH independiente del resolver del sistema | `probes/dns.rs`: Cloudflare/Google, TLS verificado | DNS se elige con la política de egress; caché separada por DIRECT/REMOTE. |
| DIRECT primero, REMOTE tras fallo | `evaluate_route_detailed` | No sondea REMOTE si DIRECT supera probe; el resultado es heurístico y temporal. |
| Proxy observe local | `proxy/mod.rs`: bind a loopback y DIRECT forzado | Útil para prueba, no equivale al path transparente ni acepta HTTP genérico. |
| Tracking de routing y rollback verificado | `DeploymentState`, archivo atómico, lock y ownership checks | La recuperación intenta conservar recursos no propios; no cubre fallos irrecuperables del sistema. |
| Estado de forwarding IPv4 se preserva por defecto | `preserve_ip_forward` default true | Favorece conectividad de LAN; puede dejar forwarding habilitado tras parar. |
| IPv6 no se proxifica | `generate_nft6_rules` | Enforce rechaza explícitamente TCP 80/443; no instala cadena IPv6 `forward`, por lo que otro forwarding sigue la política previa del host. |
| Fallo del daemon es fail-closed mientras siga activa la captura | `generate_fail_open_rules_for`, `RoutingEngine::stop`, `systemd/dflux.service`, `tests/netns/test_fail_closed_tcp.sh` | No hay bypass DIRECT con captura activa: podría filtrar flujos asignados a REMOTE. `ExecStopPost` intenta rollback; si falla, las conexiones web capturadas pueden quedar bloqueadas. El NAT DIRECT se aplica al retirar routing en rollback. |
| Decisiones de ruta dependen de host y puerto | `state/mod.rs`, pruebas `state::tests` | Evita reutilizar la decisión de un puerto en otro; la caché está limitada a 5.000 entradas. |
| DNS respeta TTL observado y límites | `probes/dns.rs`, pruebas `probes::dns::tests` | Usa el TTL mínimo de CNAME/A, máximo de 300 s, y limita la caché y consultas simultáneas. |

## Historia disponible

El historial local muestra, entre otros, commits titulados:

- `a4684b1`: interfaz remote opcional para operación DIRECT-only.
- `fb7241e`: prevención de interferencia de MASQUERADE con rutas VPN y `.env`.
- `0993beb`: retirada de una regla `rt mtu` incompatible con LXC.
- `db8a7c0`: observabilidad estructurada/diagnóstico.
- `075ef8f`: integración systemd, timeouts, métricas y resiliencia.

Estos títulos permiten afirmar que hubo esas modificaciones, pero no
demuestran el racional completo ni que el código actual se comporte como
describe el mensaje del commit. Al actualizar este archivo, inspecciona
`git log` y el código; no presentes como decisión una explicación inferida.

## Racionales no verificados / preguntas abiertas

- No hay ADR que explique la selección de dos proveedores DoH, el mark,
  preferencias/tablas numéricas o el origen histórico de la política 80/443.
- No hay evidencia de pruebas de carga en hardware representativo ni SLO.
- No existe garantía formal de recuperación fail-open ante cualquier fallo;
  la política adoptada conserva fail-closed mientras siga la captura. No hay
  soporte de proxy IPv6.
- No se verificó un protocolo de upgrade o migración de state file.
- Cualquier racional futuro debe citar issue/commit/prueba que lo respalde o
  etiquetarse como propuesta, nunca como hecho consumado.
