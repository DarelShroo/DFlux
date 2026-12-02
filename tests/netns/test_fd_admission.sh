#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${repo_root}/target/debug/dflux"
host_netns="$(readlink /proc/self/ns/net)"
direct_iface=""

for candidate in /sys/class/net/*; do
    iface="${candidate##*/}"
    if [[ -e "${candidate}/device" && "${#iface}" -le 15 ]]; then
        direct_iface="$iface"
        break
    fi
done

if [[ ! -x "$binary" || -z "$direct_iface" ]]; then
    echo "Build DFlux and ensure a physical-interface name is available" >&2
    exit 2
fi
for command_name in timeout unshare ip mount prlimit python3; do
    if ! command -v "$command_name" >/dev/null 2>&1; then
        echo "Missing required command: $command_name" >&2
        exit 2
    fi
done

exec timeout 30s unshare --user --map-root-user --net --mount -- \
    bash -s -- "$binary" "$host_netns" "$direct_iface" <<'NETNS'
set -euo pipefail

binary="$1"
host_netns="$2"
direct_iface="$3"
if [[ "$(readlink /proc/self/ns/net)" == "$host_netns" ]]; then
    echo "network namespace isolation was not established" >&2
    exit 3
fi

mount --make-rprivate /
mount -t tmpfs -o size=16m tmpfs /tmp
ip link set lo up
ip link add "$direct_iface" type dummy
ip link set "$direct_iface" up
if ip route show default | grep -q .; then
    echo "unexpected default route in test namespace" >&2
    exit 4
fi
printf 'isolated network namespace: %s\n' "$(readlink /proc/self/ns/net)"
printf 'isolated direct-interface alias: %s\n' "$direct_iface"

tmpdir="$(mktemp -d /tmp/dflux-fd-test.XXXXXX)"
proxy_pid=""
cleanup() {
    if [[ -n "$proxy_pid" ]]; then
        kill -TERM "$proxy_pid" 2>/dev/null || true
        wait "$proxy_pid" 2>/dev/null || true
    fi
    rm -rf "$tmpdir"
}
trap cleanup EXIT

launch_with_open_fds() {
    local nofile="$1"
    local max_connections="$2"
    DFLUX_DIRECT_IFACE="$direct_iface" \
    DFLUX_PROXY_PORT=18080 \
    DFLUX_MAX_CONNECTIONS="$max_connections" \
    prlimit --nofile="${nofile}:${nofile}" -- python3 -c '
import os, resource, sys
count = int(sys.argv[2])
for _ in range(count):
    fd = os.open("/dev/null", os.O_RDONLY)
    os.set_inheritable(fd, True)
os.execv(sys.argv[1], [sys.argv[1], "mode", "observe"])
' "$binary" 129
}

if launch_with_open_fds 512 0 >"$tmpdir/zero.log" 2>&1; then
    echo "max_connections=0 unexpectedly started" >&2
    exit 4
fi
grep -q "max_connections must be greater than 0" "$tmpdir/zero.log"
echo "zero_limit: rejected before opening the proxy listener"

if launch_with_open_fds 160 16 >"$tmpdir/low-fd.log" 2>&1; then
    echo "proxy unexpectedly started without safe FD capacity" >&2
    exit 5
fi
grep -q "no safe proxy connection capacity" "$tmpdir/low-fd.log"
echo "low_fd_capacity: refused startup with 129 inherited descriptors and RLIMIT_NOFILE=160"

launch_with_open_fds 512 16 >"$tmpdir/ready.log" 2>&1 &
proxy_pid=$!
for _ in {1..100}; do
    grep -q "DFlux proxy listening" "$tmpdir/ready.log" && break
    kill -0 "$proxy_pid" 2>/dev/null || {
        cat "$tmpdir/ready.log" >&2
        echo "DFlux exited before opening its proxy listener" >&2
        exit 6
    }
    sleep 0.05
done
grep -q "DFlux proxy listening.*max connections: 16" "$tmpdir/ready.log"
kill -TERM "$proxy_pid"
wait "$proxy_pid"
proxy_pid=""
echo "available_fd_capacity: listener started with the configured safe capacity"
NETNS
