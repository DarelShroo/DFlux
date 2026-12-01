# Security

DFlux is a privileged network-management process. Enforce and rollback require
Linux capabilities and access to nftables, policy routing, sysctls, interfaces,
and persistent runtime state. The service unit does not configure a dedicated
user or sandbox.

DFlux does not terminate client TLS or store application payloads. Remote
egress depends on an existing tunnel interface managed by the host. Probe TLS
validation is separate from client traffic.

Every isolated outbound socket must receive `SO_MARK` and `SO_BINDTODEVICE`;
configuration or isolation failures must not degrade to an unisolated socket.
CIDRs and interfaces are validated, commands are passed as arguments, and
rollback checks ownership markers before removing recognized resources.

Events and diagnostic exports may contain hostnames, interfaces, decisions,
errors, and local counters. Protect JSONL, journal, exports, and host metadata
as sensitive operational data.

The shipped IPv6 implementation can block forwarding. The service also lacks
gateway client authentication and systemd sandboxing.

---

# Español

## Límites de confianza

- DFlux requiere acceso privilegiado para instalar reglas de red y sysctls.
  La unidad usa ambient `CAP_NET_ADMIN` y `CAP_NET_RAW`; el código no configura
  `User=`, `ProtectSystem=`, `NoNewPrivileges=` ni sandbox de systemd.
- La interfaz de túnel es externa: DFlux no configura ni valida criptografía
  del proveedor VPN. Comprueba existencia/estado operativo, no que la salida
  alcance Internet.
- El proxy/gateway transporta TCP y no descifra ni termina TLS del cliente.
  Los probes TLS son conexiones separadas. El path de prueba puede establecer
  una configuración TLS permisiva para clasificar el certificado, pero no se
  usa para aceptar el TLS de la conexión del cliente.

## Aislamiento de egress

`outbound::apply_socket_isolation_with` aplica `SO_MARK=0x4446` y
`SO_BINDTODEVICE` antes de conectar. Cualquier error aborta el intento y no
puede degradarse a conexión sin aislamiento. Nftables exime la marca de los
redirects de OUTPUT. Los fallos de red recuperables se distinguen de errores
de configuración/aislamiento antes de permitir fallback DIRECT→REMOTE.

No cambies esas reglas ni el orden de aplicación sin pruebas de integración
aislada: un fallback permisivo puede filtrar una conexión por la interfaz
equivocada.

## Protección de configuración y rollback

El código pasa comandos `nft`/`ip` mediante `Command` y argumentos; las reglas
se envían por stdin, no por shell. CIDR IPv4 e interfaces se validan en
`DFluxConfig::validate`. El directorio de estado requiere root y modo 0700,
lockfile root con permisos restrictivos y state se escribe con modo 0600 y
rename atómico.

El rollback comprueba firmas de tablas/reglas/ruta antes de borrar y evita
borrar recursos que no coinciden. Esas comprobaciones son marcadores de
contenido, no una prueba criptográfica de procedencia. No ejecutes `rollback`
mientras el daemon corre: el comando manual no adquiere el lock de instancia.

## Datos y observabilidad

El inspector solo hace peek de bytes iniciales; no guarda payload. Eventos
pueden contener hostname, interfaz, decisión, contadores y texto de errores.
La función `redact` existente no debe considerarse sanitizador general de
eventos: no se aplica automáticamente a todos los campos. Trata JSONL,
`diagnose --export`, journal y hostname como datos operativos sensibles;
limita permisos y revisa antes de compartir. No incluyas tokens, claves o
credenciales en issues o fixtures.

La unidad escribe eventos en `/var/log/dflux` y aplica límites de rotación.
El proceso de `diagnose` no lee memoria/métricas del daemon vivo; puede cargar
eventos del archivo activo configurado. No hay endpoint HTTP de métricas.

## Riesgos y límites pendientes

- Enforce IPv6 puede bloquear forwarding completo por `forward policy drop`.
- DFlux no implementa autenticación del cliente del gateway ni cifrado entre
  cliente y DFlux; las conexiones del host pasan por loopback, pero tráfico
  reenviado requiere segmentación de red adecuada.
- Se capturan puertos TCP 80/443, no QUIC/UDP 443; IPv6 no tiene proxy.
- La detección de hostname no cubre todos los protocolos, ClientHello
  fragmentados entre registros ni protocolos con ECH; se puede terminar
  conectando por IP original.
- El servicio tiene privilegios amplios para gestionar el host y no define
  sandbox systemd. La guía no certifica hardening.

Estos son hechos/limitaciones observados, no un análisis de explotación ni
certificación de seguridad. Cambios en privilegios, input de reglas, resolución
o failover requieren revisión y pruebas específicas.
