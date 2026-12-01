# Deployment and rollback

Build with `cargo build --locked --release`. The binary is
`target/release/dflux`, and the provided systemd unit installs conceptually at
`/usr/local/bin/dflux`. Review and adapt interface names and environment
configuration before installation.

Enforce changes nftables, policy routing, and IPv4 sysctls. It requires
appropriate privileges and an alternative console or recovery path. The unit
uses notify/watchdog integration, runtime state under `/run/dflux`, and logs
under `/var/log/dflux`.

Stop the daemon before manual rollback. Rollback verifies and removes recognized
DFlux resources, restores recorded sysctls where possible, and preserves state
if cleanup fails. It is not an atomic distributed transaction and must not be
allowed to remove third-party resources.

The default forwarding preservation behavior may leave
`net.ipv4.ip_forward` enabled after shutdown. The `--restore-sysctls` flag has
a known forwarding-restore discrepancy: manual verification is mandatory.
IPv6 forwarding can remain blocked by the shipped enforce rules.

---

# Español

Esta guía describe el mecanismo actual; no se ejecutó ni se autorizó ningún
despliegue durante la documentación. Revisa antes el impacto IPv6 de
[NETWORKING.md](NETWORKING.md) y los privilegios de [SECURITY.md](SECURITY.md).

## Build e instalación

```bash
cargo build --locked --release
```

El binario es `target/release/dflux`. La unidad existente
`systemd/dflux.service` está configurada para ejecutarlo en
`/usr/local/bin/dflux`; el repositorio no incluye instalador ni script de
actualización. La unidad usa `Type=notify`, `AmbientCapabilities=CAP_NET_RAW
CAP_NET_ADMIN`, `WatchdogSec=15s`, límite de 65 536 FDs, `RuntimeDirectory` y
`LogsDirectory`. Está orientada a root (no define `User=`).

**Config de interfaz en la unidad:** `ExecStart` contiene
`--direct-iface eth0`, que prevalece sobre `DFLUX_DIRECT_IFACE` del
`EnvironmentFile`. Revisa/cambia la unidad para el host antes de instalarla;
no supongas que el archivo de entorno puede reemplazar este flag.

Ejemplo de instalación manual (requiere adaptar y revisar la unidad primero):

```bash
sudo install -D -m 0755 target/release/dflux /usr/local/bin/dflux
sudo install -D -m 0644 systemd/dflux.service /etc/systemd/system/dflux.service
sudo systemd-analyze verify /etc/systemd/system/dflux.service
sudo systemctl daemon-reload
sudo systemctl enable --now dflux
sudo systemctl status dflux
```

El servicio crea `/run/dflux` y `/var/log/dflux` mediante directivas systemd.
La unidad apunta `DFLUX_LOG_DIR` allí. Para configurar variables adicionales,
prepara `/etc/dflux/dflux.env` con permisos restrictivos y revisa `EnvironmentFile`
antes de iniciar. El archivo `.env.example` no incluye todos los parámetros
admitidos por `config.rs`.

Flujo operativo típico, solo tras ventana de cambio y plan de recuperación:

1. Comprueba interfaz, `nft`, policy routing, sysctls y dependencias del host.
2. Compila en entorno de build; respalda binario y unidad actualmente instalados.
3. Ajusta la unidad e interfaces; revisa exclusiones y la limitación IPv6.
4. Valida `systemd-analyze verify` sobre la unidad revisada antes de activarla.
5. Instala binario/unidad, ejecuta `daemon-reload`, habilita/arranca y verifica
   `systemctl status`, `journalctl -u dflux`, nftables y `ip rule`.
6. Mantén consola/acceso alternativo y el binario previo hasta completar la
   prueba. Este procedimiento no se validó en un host de producción.

No sustituyas los privilegios de ejecución por capabilities de archivo solo en
el binario: enforce ejecuta también `nft`, `ip` y `sysctl` como procesos hijos,
y los permisos del ejecutable por sí solos no demuestran que esos hijos tengan
privilegios. La unidad distribuye AmbientCapabilities; para uso interactivo
usa `sudo`.

## Arranque y recuperación

`RoutingEngine::start()` usa `/run/dflux` (modo exigido 0700, root-owned),
`dflux.lock` (lock exclusivo) y `state.json` (estado parcial guardado de forma
atómica, modo 0600). Comprueba conflictos antes de instalar y persiste qué
recursos cambió. En el arranque falla si las tablas/nombres de routing ya
están ocupados. Antes de nftables, activa IPv4 forwarding; desactiva
`send_redirects` en `all` y las interfaces DIRECT/REMOTE; cambia `rp_filter`
de estricto (`1`) a loose (`2`) para `all` y DIRECT; y eleva a 180 s el
`nf_conntrack_udp_timeout_stream` si estaba por debajo. Algunas escrituras
secundarias de sysctl se ignoran si fallan. Los originales que pudo leer se
guardan para rollback.

`stop()` intenta independientemente verificar y quitar tablas `ip dflux` e
`ip6 dflux6`, la regla pref 32000 y la ruta local en tabla 100; después restaura
sysctls registrados. Errores de verificación/limpieza se devuelven y el estado
se conserva si quedan recursos activos. La unidad contiene `ExecStop` y
`ExecStopPost` de rollback además de la limpieza del daemon; son salvaguardas
superpuestas, no una transacción distribuida.

Para fallo o apagado:

1. Inspecciona servicio y logs; no borres `/run/dflux/state.json`.
2. Detén el servicio antes de ejecutar rollback manual.
3. Ejecuta `sudo /usr/local/bin/dflux rollback` y revisa resultado.
4. Usa `--restore-sysctls` solo después de confirmar si el host debe seguir
   reenviando tráfico de LAN; comprueba valores antes/después.
5. Si rollback falla, conserva el estado y compara los recursos DFlux con
   `ip rule`, `ip route show table 100`, `nft list table ip dflux` y
   `nft list table ip6 dflux6`. No elimines objetos de terceros.
6. Reaplica el binario previo únicamente después de restablecer y verificar la
   ruta segura.

### Incidencia conocida en restauración de forwarding

`rollback --restore-sysctls` pretende permitir restaurar `net.ipv4.ip_forward`,
pero `RoutingEngine::stop` conserva el valor si el flag local **o** el valor
persistido `preserve_ip_forward` es true. Como el valor persistido normalmente
es true, el flag no consigue forzar la restauración en ese caso. No confíes en
él como rollback completo; la comprobación manual es obligatoria. No se cambió
el código en esta tarea.

El default `DFLUX_PRESERVE_IP_FORWARD=true` deja forwarding IPv4 habilitado al
parar para no desconectar clientes LAN. Otros sysctls que se registraron se
restauran según el estado persistido. El servicio tiene límite de 5 arranques
por 60 s; tras excederlo systemd puede dejar de reiniciar hasta intervención.

## Actualización

No hay migrador ni política de compatibilidad de `state.json` formal. No
actualices con una instancia activa. Guarda estado/logs, para primero, aplica
binario de forma reversible, y verifica rollback de la versión desplegada:

```bash
sudo systemctl stop dflux
sudo cp /usr/local/bin/dflux /usr/local/bin/dflux.previous
sudo install -D -m 0755 target/release/dflux /usr/local/bin/dflux
sudo systemctl start dflux
sudo systemctl status dflux
```

Para revertir el binario, detén el servicio, reinstala la copia previa, haz
`daemon-reload` si también cambió la unidad y arranca de nuevo. No es rollback
de red por sí mismo: confirma primero que el servicio anterior eliminó reglas
y comprueba manualmente tablas, rutas y sysctls. Usa una ubicación de backup
controlada por el operador; el ejemplo anterior no gestiona rotación/retención.

Contrasta esta guía con [RELIABILITY.md](RELIABILITY.md) y
[TROUBLESHOOTING.md](TROUBLESHOOTING.md).
