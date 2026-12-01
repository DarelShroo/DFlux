# DFlux

DFlux is a Rust-based transparent egress gateway for Linux. In `enforce` mode,
it intercepts IPv4 TCP traffic on ports 80/443 and chooses DIRECT or REMOTE
egress using network probes. The remote tunnel is managed by the operating
system; DFlux only receives the tunnel interface name.

**Important:** IPv6 gateway forwarding is not implemented. The shipped
`enforce` configuration rejects IPv6 web traffic and drops forwarded IPv6
traffic. Do not deploy it on a dual-stack gateway that depends on IPv6
forwarding. Review [NETWORKING](docs/NETWORKING.md) and
[RELIABILITY](docs/RELIABILITY.md).

## Quick start

```bash
cargo build --release
sudo target/release/dflux mode enforce --direct-iface eth0
```

`enforce` modifies host nftables, policy routing, and IPv4 sysctls. Run it only
with appropriate privileges and after reviewing
[DEPLOYMENT](docs/DEPLOYMENT.md). An optional `--remote-iface tun0` enables
REMOTE egress; DFlux does not create or configure that interface.

To run as a local proxy without routing changes:

```bash
target/release/dflux mode observe
HTTPS_PROXY=http://127.0.0.1:8080 curl https://example.com
```

`observe` handles HTTP `CONNECT` only, not ordinary HTTP. Other commands include
`probe`, `compare`, `rollback`, and `diagnose`. Use `dflux --help` and
[CONFIGURATION](docs/CONFIGURATION.md).

## Documentation

- [Agent instructions](AGENTS.md)
- [Architecture](docs/ARCHITECTURE.md) and [networking](docs/NETWORKING.md)
- [Development](docs/DEVELOPMENT.md) and [testing](docs/TESTING.md)
- [Configuration](docs/CONFIGURATION.md) and [deployment](docs/DEPLOYMENT.md)
- [Security](docs/SECURITY.md), [reliability](docs/RELIABILITY.md),
  [troubleshooting](docs/TROUBLESHOOTING.md), and [decisions](docs/DECISIONS.md)

## Responsible use

DFlux is a network-management tool. Use it only on systems and networks for
which you are authorized. The operator is responsible for configured routing
and applicable policies.

---

# Español

DFlux es un gateway transparente de egress para Linux escrito en Rust. En modo
`enforce` intercepta conexiones TCP IPv4 a los puertos 80/443 y selecciona una
salida `DIRECT` o `REMOTE` mediante sondeos de red. El túnel remoto, si se usa,
lo administra el sistema operativo: DFlux solo recibe el nombre de su interfaz.

**Estado importante:** el soporte de gateway IPv6 no está implementado. La
configuración actual de `enforce` rechaza tráfico web IPv6 y su cadena IPv6 de
forward tiene política `drop`; no despliegues el modo enforce en un gateway
dual-stack si necesitas mantener el forwarding IPv6. Consulta
[NETWORKING](docs/NETWORKING.md) y [RELIABILITY](docs/RELIABILITY.md).

## Inicio rápido

```bash
cargo build --release
sudo target/release/dflux mode enforce --direct-iface eth0
```

`enforce` modifica nftables, policy routing y sysctls IPv4 del host; ejecútalo
solo con privilegios adecuados y tras revisar [DEPLOYMENT](docs/DEPLOYMENT.md).
Un `--remote-iface tun0` opcional habilita la salida remota. La salida requiere
una interfaz remota ya creada y operativa.

Para probar como proxy local, sin instalar reglas de enrutamiento:

```bash
target/release/dflux mode observe
HTTPS_PROXY=http://127.0.0.1:8080 curl https://example.com
```

`observe` solo procesa HTTP `CONNECT`; no es un proxy HTTP genérico. Otros
comandos: `probe <hostname>`, `compare <hostname>`, `rollback` y `diagnose`.
Consulta `dflux --help` y [CONFIGURATION](docs/CONFIGURATION.md) para opciones.

## Documentación

- [Instrucciones para agentes](AGENTS.md): punto de entrada y límites de cambio.
- [Arquitectura](docs/ARCHITECTURE.md) y [redes](docs/NETWORKING.md).
- [Desarrollo](docs/DEVELOPMENT.md) y [pruebas](docs/TESTING.md).
- [Configuración](docs/CONFIGURATION.md) y [despliegue](docs/DEPLOYMENT.md).
- [Seguridad](docs/SECURITY.md), [fiabilidad](docs/RELIABILITY.md),
  [diagnóstico](docs/TROUBLESHOOTING.md) y [decisiones](docs/DECISIONS.md).

## Uso responsable

DFlux es una herramienta neutral de gestión de redes. Úsala solo en redes y
sistemas para los que tengas autorización; el operador es responsable del
enrutamiento que configure y del cumplimiento de las políticas aplicables.
