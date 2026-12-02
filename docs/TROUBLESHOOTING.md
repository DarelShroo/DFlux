# Troubleshooting

Start with read-only system checks: service status, journal, interfaces,
default routes, policy rules, routing table 100, and nftables tables. Do not
run manual rollback while the daemon is active, and avoid publishing exported
JSON without reviewing hostnames and error paths.

Common checks include interface availability, nft/ip permissions and binaries,
the externally managed REMOTE tunnel, DoH over port 443, observe `CONNECT`
usage, hostname inspection failures, IPv6 forwarding, admission limits, routing
conflicts, and persistent resources after failure.

`diagnose --metrics` reports the invoking process, not a live daemon. Event
exports may contain sensitive hostnames and error strings.

---

# Español

No ejecutes `rollback` mientras el daemon sigue activo. Evita publicar
diagnósticos JSON sin revisar hostnames, mensajes de error y rutas.

## Inspección sin modificar el host

```bash
systemctl status dflux
journalctl -u dflux -b --no-pager
ip -br link
ip route show default
ip rule show
ip route show table 100
nft list table ip dflux
nft list table ip6 dflux6
```

Los dos últimos comandos pueden salir con error si las tablas no existen.
Comprueba también si las interfaces seleccionadas aparecen en
`/sys/class/net/<iface>` y están operativas (`operstate`).

## Síntomas

| Síntoma | Comprobaciones y respuesta |
|---|---|
| `DIRECT interface ... unavailable` | Verifica nombre, sysfs, estado y si la interfaz pasa el criterio físico de `config.rs`. La unidad fija `--direct-iface eth0`, que prevalece al env file. |
| `nft`/`ip` permission denied o command not found | Enforce/rollback necesitan binarios Linux y permisos para nftables, policy routing y sysctl. Revisa capabilities de systemd y PATH; no asumas que `setcap` en el binario autoriza procesos hijos. |
| La salida REMOTE no funciona | Confirma interfaz/túnel administrado externamente, `operstate`, endpoint y alcance. La validación de interfaz no garantiza Internet. |
| No hay IP / DoH falla | DNS es DoH por HTTPS a Cloudflare y Google, no resolver del sistema; verifica salida TCP/443 por la interfaz elegida, logs y timeout 2,5 s. |
| Cliente HTTP no conecta en observe | Usa `CONNECT` con proxy `127.0.0.1:8080`; observe no acepta HTTP ordinario ni captura el host. |
| Hostname no detectado | Revisa protocolo/SNI/Host y si la inspección terminó en `Timeout`, `Incomplete`, `Invalid` o `Unsupported`. El gateway usa IP original como fallback, si disponible. |
| Tráfico IPv6 TCP 80/443 rechazado | `enforce` no proxyfica IPv6 y rechaza esos puertos. El resto del forwarding IPv6 sigue la política existente del host; consulta [redes](NETWORKING.md). |
| Conexiones rechazadas | `DFLUX_MAX_CONNECTIONS` se limita por FDs actualmente abiertos, reserva, memoria y el límite interno. Si no puede medir FDs o no queda capacidad segura, el listener no arranca. `diagnose` no consulta el proceso daemon. |
| DFlux no arranca por conflicto | Revisa state, `nft list table`, `ip rule show pref 32000` y tabla 100. No borres reglas de terceros. Si existe state antiguo, confirma PID y propiedad antes de recuperar. |
| Rules persisten después de fallo | Con systemd, inspecciona `ExecStopPost` y journal; si el daemon ya terminó, corre rollback manual y examina `/run/dflux/state.json`. Si rollback reporta error, conserva state para reintento/investigación. |
| `--restore-sysctls` cambia forwarding | El flag fuerza restaurar el valor registrado de `net.ipv4.ip_forward`, incluso si state pidió preservarlo. Confirma antes si la LAN depende de forwarding; sin el flag se respeta la política persistida. |

Si el daemon muere abruptamente, nuevas conexiones IPv4 TCP 80/443 pueden
fallar hasta que `ExecStopPost` complete rollback. No se aplica un bypass
DIRECT mientras siga activa la captura, porque no conserva decisiones REMOTE.
Si rollback falla, sigue el procedimiento de recuperación en
[DEPLOYMENT.md](DEPLOYMENT.md) y conserva el state file.

## Diagnóstico de eventos

```bash
DFLUX_LOG_DIR=/var/log/dflux dflux diagnose
DFLUX_LOG_DIR=/var/log/dflux dflux diagnose --export /tmp/dflux-diagnostic.json
```

El evento JSONL activo es acotado/rotado. El comando separado puede cargar
eventos del archivo activo, pero contadores de FDs/memoria/conexiones son del
proceso `dflux diagnose`, no del daemon. La exportación puede incluir
hostnames/error strings; protege y revisa el archivo. No compartas credenciales.

Tras una incidencia de conectividad, registra qué rutas/reglas/sysctls se
observaron antes y después; evita improvisar borrados. Procedimiento detallado:
[DEPLOYMENT.md](DEPLOYMENT.md).
