# Networking and traffic processing

The enforce mode installs an IPv4 nftables table, captures TCP ports 80/443,
excludes configured CIDRs, marks traffic, and uses TPROXY plus policy routing.
The gateway inspects HTTP Host or TLS SNI, evaluates DIRECT first, and may
evaluate REMOTE on a recoverable DIRECT failure.

Outbound DNS uses DoH and interface-isolated sockets. DIRECT and REMOTE DNS
caches are separate. Outbound sockets require `SO_MARK` and
`SO_BINDTODEVICE`; isolation errors abort the attempt rather than silently
falling back.

Observe mode is a loopback HTTP `CONNECT` proxy that always forces DIRECT and
does not modify host routing.

**IPv6 limitation:** the shipped implementation rejects IPv6 web traffic and
defines an IPv6 forward chain with policy `drop`. It can block all forwarded
IPv6 traffic. Do not deploy enforce on a gateway where IPv6 forwarding must
remain operational.

---

# Español

## Plano de datos en `enforce`

`RoutingEngine::generate_nft_rules()` en `src/routing/mod.rs` instala la tabla
IPv4 `dflux`:

- **PREROUTING**: excluye destinos incluidos en `DFLUX_EXCLUDE_SUBNETS`;
  TPROXY captura TCP dport 80/443, marca `0x1` y envía al puerto TPROXY.
- **OUTPUT route/NAT**: tráfico generado en el host evita su propia marca
  `0x4446` y destinos excluidos; TCP 80/443 se redirige al listener local.
- **Policy routing**: regla `ip rule` pref 32000 para fwmark `1` y ruta `local
  0.0.0.0/0 dev lo table 100`.
- **FORWARD/POSTROUTING**: política IPv4 de forward `accept`, descarte de
  conntrack inválido, aceptación de established/related e ICMP, MSS 1380 en
  SYN hacia REMOTE si está configurado, y masquerade solo por las interfaces
  DIRECT/REMOTE. Destinos excluidos no reciben masquerade.

El listener usa `IP_TRANSPARENT`. `gateway::get_original_dst` intenta
`SO_ORIGINAL_DST` para conexiones redirigidas desde OUTPUT y usa `local_addr()`
cuando esa consulta no aplica (TPROXY conserva destino).

## Inspección y elección de egress

`gateway/inspector.rs` hace peek incremental con tope de 65 535 bytes y plazo
de 2 segundos. Reconoce TLS ClientHello SNI y métodos HTTP conocidos con header
`Host`; si no puede obtener hostname, usa la IP original. El tráfico de
aplicación permanece cifrado y se copia como TCP passthrough.

`probes::evaluate_route_detailed` prueba DIRECT primero (hasta 2 s). Si DIRECT
no pasa, prueba REMOTE (hasta 2,5 s), cuando existe. Para 443 exige TLS/certificado
válido; otros puertos del motor de probe exigen TCP. La decisión se almacena
por hostname. El gateway resuelve de nuevo según la ruta elegida.

- DNS es DoH A (IPv4), hacia Cloudflare `1.1.1.1` y después Google `8.8.8.8`,
  con TLS validado, presupuesto global 2,5 s y caché de 300 s separada para
  DIRECT y REMOTE. No hay fallback al resolver del sistema. Los IP literales
  se aceptan directamente.
- La conexión saliente usa hasta 3 IP candidatas con presupuesto global fijo
  de 4 s; primer intento limitado a 2 s. Aplica `SO_MARK=0x4446` y
  `SO_BINDTODEVICE` antes de `connect`.
- Un error de configuración/aislamiento no habilita fallback. Para una ruta
  DIRECT, un fallo recuperable de red puede probar REMOTE con resolución REMOTE
  nueva. Una ruta REMOTE no vuelve a DIRECT automáticamente.
- Si no hay REMOTE, se intenta DIRECT. La evaluación directa puede devolver
  DIRECT incluso cuando el probe no tuvo éxito; no significa que la conexión
  haya sido comprobada como saludable.

`state/` comparte una evaluación por hostname en curso. El TTL base creado por
el daemon es 1 800 s; resultados sanos se limitan a 300 s DIRECT y 120 s
REMOTE. Las fallas se reevalúan con backoff exponencial. DNS y routing usan
cachés distintas.

## `observe`

El listener es `127.0.0.1:<DFLUX_PROXY_PORT>`. Solo entiende el método HTTP
`CONNECT`; calcula la decisión, pero aplica siempre DIRECT. Si el cálculo era
REMOTE, emite una discrepancia. No instala reglas de red. El parser actual de
authority usa separación simple por `:`, por lo que destinos IPv6 literales no
están soportados de forma fiable.

## IPv6: limitación de alto impacto

`generate_nft6_rules()` crea `table ip6 dflux6`, rechaza TCP 80/443 en
PREROUTING y OUTPUT, y define una cadena base `forward` con política `drop`
más `reject`. Esto puede bloquear **todo** forwarding IPv6, no solo conexiones
proxy. No hay proxy TPROXY IPv6. Es una limitación implementada, no una
garantía fail-open. En sistemas dual-stack que dependan de forwarding IPv6,
no desplegar `enforce` hasta resolverlo y probar el comportamiento aislado.

## Evitar impacto en el host

`enforce`, `rollback` y los tests ignorados que crean namespaces requieren
privilegios de red y pueden cambiar reglas/sysctls dentro de su ámbito.
Inspecciona primero `ip rule`, tablas 100, interfaces y `nft list ruleset`.
El rollback está diseñado para borrar solo recursos que reconoce como DFlux;
si verifica un conflicto o falla un comando, informa error y conserva estado
para reintentar. No borres manualmente tablas/estado sin revisar
[DEPLOYMENT.md](DEPLOYMENT.md) y [SECURITY.md](SECURITY.md).
