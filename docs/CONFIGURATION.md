# Configuration and CLI

DFlux configuration comes from environment variables and CLI flags. The source
of defaults is `src/config.rs`; there is currently no functional `--config`
option or JSON configuration loader. `dotenvy` loads `.env`, while systemd
uses the unit's `EnvironmentFile`.

Use `dflux --help` for the installed command syntax. The primary commands are:

```text
dflux probe <hostname> [--remote] [--direct-iface IFACE] [--remote-iface IFACE]
dflux compare <hostname> [--direct-iface IFACE] [--remote-iface IFACE]
dflux mode <observe|enforce> [--direct-iface IFACE] [--remote-iface IFACE]
dflux rollback [--restore-sysctls]
dflux diagnose [--export PATH] [--metrics]
```

Environment variables control interfaces, ports, exclusions, timeouts, limits,
logging, and watchdog behavior. Invalid numeric values often fall back silently,
so verification in the running configuration is required. Some fields in
`GatewayConfig` are read or set but do not currently affect runtime behavior.

For exact variables and current limitations, see the Spanish section below.

---

# Español

La fuente de defaults es `src/config.rs`; la configuración se crea desde
variables de entorno y flags. No hay flag `--config` y `DFluxConfig::load`
para JSON no está conectado al CLI. `dotenvy` intenta cargar `.env` del
directorio actual. En systemd se usa el `EnvironmentFile` de la unidad.

## Variables de entorno

| Variable | Default/efecto | Notas |
|---|---|---|
| `DFLUX_DIRECT_IFACE` | Detecta `ip route show default` y acepta interfaz que pasa la comprobación sysfs. | En `mode`, `--direct-iface` prevalece. |
| `DFLUX_REMOTE_IFACE` | No configurada. | Nombre de interfaz existente; no crea ni levanta la VPN. |
| `DFLUX_TPROXY_PORT` | `12345` | Listener de enforce. |
| `DFLUX_PROXY_PORT` | `8080` | Proxy local observe. |
| `DFLUX_EXCLUDE_SUBNETS` | `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8` | Se valida como lista CIDR IPv4 y se inserta en reglas. |
| `DFLUX_TCP_IDLE_TIMEOUT_SECS` | `120` | Sin tráfico en ambas direcciones. Debe ser >0. |
| `DFLUX_HALF_CLOSE_TIMEOUT_SECS` | `15` | Gracia tras FIN en una dirección. Debe ser >0. |
| `DFLUX_CONNECT_TIMEOUT_SECS` | Lee `4` si ausente o inválida. | **Sin efecto actual**: el conector usa constante global de 4 s. |
| `DFLUX_MAX_CONNECTIONS` | Sin override. | Admisión limitada por el menor de FDs/memoria y 10 000. |
| `DFLUX_PRESERVE_IP_FORWARD` | `true` | `false` solo con `0` o `false` (ignorando mayúsculas/minúsculas). Rollback CLI tiene una discrepancia descrita en DEPLOYMENT. |
| `DFLUX_WATCHDOG_SECS` | `None`; fallback runtime a 15 s. | Systemd `WATCHDOG_USEC` prevalece si se define. |
| `DFLUX_LOG_DIR` | Sin persistencia JSONL. | Directorio de eventos forenses. |
| `DFLUX_LOG_BUFFER_CAPACITY` | `2048` eventos en memoria | Mínimo efectivo 1. |
| `DFLUX_LOG_MAX_FILE_BYTES` | `10 MiB` | Rotación de `events.jsonl`. |
| `DFLUX_LOG_MAX_TOTAL_BYTES` | `100 MiB` | Se ajusta para no ser menor que el máximo de archivo. |

Los valores numéricos mal formados normalmente caen silenciosamente al
default; no asumas que una variable inválida fue aplicada. `DFLUX_TPROXY_PORT`
y `DFLUX_PROXY_PORT` deben ser distintos en una instalación, aunque la
validación no comprueba conflicto entre ellos.

`GatewayConfig.enable_transparent` siempre se fija a `true` pero no gobierna
ramas runtime. `DFLUX_CONNECT_TIMEOUT_SECS` se lee, aunque no alimenta el
conector actual. No los documentes como opciones funcionales hasta que el
código los aplique.

## CLI

```text
dflux probe <hostname> [--remote] [--direct-iface IFACE] [--remote-iface IFACE]
dflux compare <hostname> [--direct-iface IFACE] [--remote-iface IFACE]
dflux mode <observe|enforce> [--direct-iface IFACE] [--remote-iface IFACE]
dflux rollback [--restore-sysctls]
dflux diagnose [--export PATH] [--metrics]
```

- `probe` sondea una ruta; `compare` ejecuta DIRECT y REMOTE.
- `mode observe` escucha proxy local. `mode enforce` altera estado de red.
- `rollback` intenta recuperar recursos registrados; ejecutarlo solo después de
  detener el servicio (y con especial cuidado respecto a sysctls).
- `diagnose` muestra eventos almacenados accesibles por el proceso y/o escribe
  JSON; `--metrics` informa métricas del **proceso invocador**, no del daemon
  ya ejecutado. No es una API de monitorización remota.

Las capacidades e implicaciones de la configuración se detallan en
[NETWORKING.md](NETWORKING.md), [SECURITY.md](SECURITY.md) y
[DEPLOYMENT.md](DEPLOYMENT.md).
