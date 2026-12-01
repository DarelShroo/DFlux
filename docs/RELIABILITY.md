# Reliability and recovery

The implementation provides bounded mechanisms, not absolute availability
guarantees. It pre-binds listeners, validates interfaces, uses a routing lock,
persists partial state, verifies cleanup independently, limits admissions and
stream resources, and exposes systemd notify/watchdog integration.

The connection and memory limits are estimates. State and DNS caches are
bounded by cleanup thresholds rather than hard cardinality guarantees.
Stream copying is bounded and timed, while normal shutdown and systemd rollback
are separate recovery paths.

Known limitations include IPv6 policy/drop behavior, partial sysctl restoration,
systemd restart limits, absent formal fail-open guarantees, and no live remote
metrics endpoint. A host claim requires isolated, representative validation.

---

# Español

## Garantías implementadas (acotadas)

- Pre-bindea el listener transparente antes de instalar reglas y valida
  interfaces en enforce.
- Lock exclusivo y detección de conflictos reducen instancias concurrentes.
- Persiste estado parcial antes/después de operaciones de routing; rollback
  verifica recursos por separado, informa errores y conserva el state file si
  no se completó toda la limpieza.
- `Drop` intenta `stop()` y la unidad systemd ejecuta rollback en `ExecStop` y
  `ExecStopPost`. `Drop` no cubre SIGKILL, caída del kernel ni pérdida abrupta
  de energía.
- Aceptación usa límite concurrente calculado por FDs/memoria y descarta
  conexiones excedentes. Al agotarse FDs libera un descriptor reservado,
  retrocede hasta 1 s y aborta el gateway tras más de 30 s de saturación.
- La copia de streams usa buffer de 128 KiB por dirección, keepalive, idle
  timeout configurable (120 s default) y gracia de half-close (15 s default).
- El conector usa presupuesto acumulado de 4 s y limita intentos a 3 IPs.
- Systemd recibe READY tras iniciar routing y heartbeat periódico durante el
  gateway enforce; su unidad tiene watchdog de 15 s y política de restart.

El límite de conexiones es estimación: reserva 128 FDs, dos FDs por conexión,
reserva 64 MiB de memoria, estima 1 MiB/conexión, cap 10 000 y fallback de 128
si memoria no disponible. La lectura cgroup es cgroup v2 específica. No es una
garantía de ausencia de OOM.

## Requisitos del proyecto que aún no son garantías

| Requisito | Estado observado |
|---|---|
| Un fallo nunca desconecta a la LAN | No garantizado: las reglas IPv6 actuales pueden descartar forwarding; un fallo abrupto puede dejar recursos hasta rollback. |
| Fail-open ante cualquier error | No: hay fallos de conexión que retornan error y la política IPv6 es fail-closed. |
| Rollback siempre exitoso/idempotente | Se intenta con validación y se puede reintentar; depende de `nft`, `ip`, sysctl, permisos y estado legible. |
| Sin fugas de tareas/sockets | Tareas de conexión están limitadas y RAII limpia en rutas normales; no hay prueba formal de todas las cancelaciones/fallos. |
| Restauración total de sysctls | Restauración parcial: escrituras de varios sysctls durante start ignoran error; el flag restore-ip-forward tiene discrepancia. |
| Reinicio infinito/autónomo | No: systemd limita 5 arranques en 60 s. |
| Métricas exactas/live del proceso servido | No: `diagnose` muestra proceso invocador; campos `idle_connections` no se actualizan en los usos inspeccionados. |

No presentes las filas de requisitos como ya resueltas. Cualquier afirmación de
disponibilidad requiere pruebas en una topología aislada representativa.

## Recursos y concurrencia

Gateway y proxy tienen semáforo; una guardia decrementa conexiones activas al
finalizar tarea. Errores EMFILE/ENFILE se cuentan. La copia reinicia el timer
idle cuando llega data y transmite FIN en cada sentido. La inspección reserva
hasta 65 KiB por conexión y espera como máximo 2 s; el cálculo de límites usa
estimación de 1 MiB/conexión y no modela todos los buffers/tareas reales.

State/DNS cache limpian expirados cuando exceden umbral; no son límites duros
de cardinalidad. La instrumentación de `bytes_*` se acumula al completar
copia; no usarla como contabilidad exacta de conexiones terminadas con error.

## Recuperación operativa

En fallo: inspecciona el journal, estado `/run/dflux/state.json`, tablas/rutas,
sysctls e interfaces. Detén el daemon antes del rollback manual, deja que
rollback informe fallos y conserva state si quedan recursos. La restauración
automática no sustituye un plan de acceso local y binario previo. Pasos y
discrepancias del flag están en [DEPLOYMENT.md](DEPLOYMENT.md).
