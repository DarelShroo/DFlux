#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${repo_root}/target/debug/dflux"
host_netns="$(readlink /proc/self/ns/net)"
cpu="$(python3 -c 'import os; print(min(os.sched_getaffinity(0)))')"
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

exec timeout 30s unshare --user --map-root-user --net --mount -- \
    bash -s -- "$binary" "$host_netns" "$direct_iface" "$cpu" <<'NETNS'
set -euo pipefail

binary="$1"
host_netns="$2"
direct_iface="$3"
cpu="$4"
if [[ "$(readlink /proc/self/ns/net)" == "$host_netns" ]]; then
    echo "network namespace isolation was not established" >&2
    exit 3
fi

mount --make-rprivate /
mount -t tmpfs -o size=64m tmpfs /run
mkdir -m 0700 /run/dflux /run/dflux-audit
cd /run/dflux-audit
peer_ns_pid=""
cleanup_peer_namespace() {
    if [[ -n "$peer_ns_pid" ]]; then
        kill "$peer_ns_pid" 2>/dev/null || true
        wait "$peer_ns_pid" 2>/dev/null || true
    fi
}
trap cleanup_peer_namespace EXIT
ip link set lo up
ip link add "$direct_iface" type veth peer name dflux-peer
unshare --net -- sleep 30 &
peer_ns_pid=$!
for _ in {1..100}; do
    kill -0 "$peer_ns_pid" 2>/dev/null && break
    sleep 0.05
done
ip link set dflux-peer netns "$peer_ns_pid"
ip link set "$direct_iface" up
ip addr add 198.18.0.2/24 dev "$direct_iface"
nsenter -t "$peer_ns_pid" -n ip link set lo up
nsenter -t "$peer_ns_pid" -n ip link set dflux-peer up
nsenter -t "$peer_ns_pid" -n ip addr add 198.18.0.1/24 dev dflux-peer
if ip route show default | grep -q .; then
    echo "unexpected default route in test namespace" >&2
    exit 4
fi
printf 'isolated network namespace: %s\n' "$(readlink /proc/self/ns/net)"
printf 'private runtime mount: %s\n' "$(grep ' /run ' /proc/mounts | tail -1)"
printf 'isolated direct-interface alias: %s\n' "$direct_iface"

tmpdir=/run/dflux-audit
dflux_pid=""
server_pid=""
cleanup() {
    if [[ -n "$dflux_pid" ]]; then
        kill -KILL "$dflux_pid" 2>/dev/null || true
        wait "$dflux_pid" 2>/dev/null || true
    fi
    if [[ -f /run/dflux/state.json ]]; then
        "$binary" rollback --direct-iface "$direct_iface" >/dev/null 2>&1 || true
    fi
    if nft list table ip dflux_failopen >/dev/null 2>&1; then
        nft delete table ip dflux_failopen >/dev/null 2>&1 || true
    fi
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if [[ -n "$peer_ns_pid" ]]; then
        kill "$peer_ns_pid" 2>/dev/null || true
        wait "$peer_ns_pid" 2>/dev/null || true
    fi
    printf '\n--- DFlux log ---\n'
    cat "$tmpdir/dflux.log" 2>/dev/null || true
    printf '\n--- Target log ---\n'
    cat "$tmpdir/server.log" 2>/dev/null || true
    printf '\n--- Output mark counters ---\n'
    nft list table ip audit_mark 2>/dev/null || true
    printf '\n--- DFlux rules ---\n'
    cat "$tmpdir/rules.log" 2>/dev/null || true
    nft list table ip dflux 2>/dev/null || true
    nft delete table ip audit_mark 2>/dev/null || true
    rm -rf "$tmpdir"
    rm -rf /run/dflux
}
trap cleanup EXIT

nsenter -t "$peer_ns_pid" -n python3 -u -c '
import resource, selectors, socket
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_CPU, (6, 6))
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("198.18.0.1", 80))
server.listen(16)
server.setblocking(False)
selector = selectors.DefaultSelector()
selector.register(server, selectors.EVENT_READ, None)
print("target-ready", flush=True)
while True:
    for key, _ in selector.select():
        if key.fileobj is server:
            conn, _ = server.accept()
            print("target-accepted", flush=True)
            conn.setblocking(False)
            selector.register(conn, selectors.EVENT_READ)
        else:
            conn = key.fileobj
            try:
                data = conn.recv(4096)
            except BlockingIOError:
                continue
            if not data:
                selector.unregister(conn)
                conn.close()
            else:
                conn.setblocking(True)
                conn.sendall(data)
                print(f"target-echoed={len(data)}", flush=True)
                conn.setblocking(False)
' >"$tmpdir/server.log" 2>&1 &
server_pid=$!
for _ in {1..100}; do
    grep -q target-ready "$tmpdir/server.log" && break
    kill -0 "$server_pid" 2>/dev/null || {
        cat "$tmpdir/server.log" >&2
        exit 5
    }
    sleep 0.05
done
grep -q target-ready "$tmpdir/server.log"

python3 -c '
import resource, socket
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
payload = b"GET /before HTTP/1.1\r\nHost: 198.18.0.1\r\n\r\n"
s = socket.create_connection(("198.18.0.1", 80), timeout=1)
s.settimeout(1)
s.sendall(payload)
response = bytearray()
while len(response) < len(payload):
    chunk = s.recv(len(payload) - len(response))
    if not chunk:
        break
    response.extend(chunk)
assert response == payload
s.close()
print("before: direct TCP request reached the local target")
'

nft add table ip audit_mark
nft 'add chain ip audit_mark output { type filter hook output priority -151; policy accept; }'
nft 'add chain ip audit_mark after_nat { type filter hook output priority -99; policy accept; }'
nft add rule ip audit_mark output tcp dport 80 meta mark 0x4446 counter comment marked
nft add rule ip audit_mark output tcp dport 80 counter

: >"$tmpdir/dflux.log"
DFLUX_DIRECT_IFACE="$direct_iface" \
DFLUX_TPROXY_PORT=12345 \
DFLUX_MAX_CONNECTIONS=16 \
DFLUX_TCP_IDLE_TIMEOUT_SECS=3 \
DFLUX_HALF_CLOSE_TIMEOUT_SECS=1 \
DFLUX_LOG_DIR=/run/dflux-audit/logs \
DFLUX_PRESERVE_IP_FORWARD=1 \
RUST_LOG=debug \
taskset -c "$cpu" prlimit --as=1073741824 --cpu=12 --nofile=256:256 -- \
    "$binary" mode enforce --direct-iface "$direct_iface" >"$tmpdir/dflux.log" 2>&1 &
dflux_pid=$!
for _ in {1..200}; do
    grep -q "Gateway is running" "$tmpdir/dflux.log" && break
    kill -0 "$dflux_pid" 2>/dev/null || {
        cat "$tmpdir/dflux.log" >&2
        echo "DFlux enforce process exited before readiness" >&2
        exit 6
    }
    sleep 0.05
done
grep -q "Gateway is running" "$tmpdir/dflux.log"
nft list table ip dflux >"$tmpdir/rules.log"
nft add rule ip audit_mark after_nat tcp dport 12345 counter comment redirected
nft add rule ip audit_mark after_nat tcp dport 80 meta mark 0x4446 counter comment untranslated

python3 -c '
import resource, socket
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
payload = b"GET /during HTTP/1.1\r\nHost: 198.18.0.1\r\n\r\n"
s = socket.create_connection(("198.18.0.1", 80), timeout=2)
s.settimeout(2)
s.sendall(payload)
response = bytearray()
while len(response) < len(payload):
    chunk = s.recv(len(payload) - len(response))
    if not chunk:
        break
    response.extend(chunk)
assert response == payload, f"unexpected transparent response: {response!r}"
s.close()
print("during: production transparent gateway forwarded a real TCP request")
'

kill -KILL "$dflux_pid"
wait "$dflux_pid" 2>/dev/null || true
dflux_pid=""
nft list table ip dflux_failopen >/dev/null

python3 -c '
import resource, socket
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
try:
    socket.create_connection(("198.18.0.1", 80), timeout=1)
except OSError as error:
    print(f"after SIGKILL, before rollback: new TCP flow failed ({error})")
else:
    raise SystemExit("new flow unexpectedly bypassed the dead transparent listener")
'

"$binary" rollback --direct-iface "$direct_iface" >"$tmpdir/rollback.log" 2>&1
python3 -c '
import resource, socket
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
resource.setrlimit(resource.RLIMIT_CPU, (4, 4))
payload = b"GET /after HTTP/1.1\r\nHost: 198.18.0.1\r\n\r\n"
s = socket.create_connection(("198.18.0.1", 80), timeout=1)
s.settimeout(1)
s.sendall(payload)
response = bytearray()
while len(response) < len(payload):
    chunk = s.recv(len(payload) - len(response))
    if not chunk:
        break
    response.extend(chunk)
assert response == payload
s.close()
print("after rollback: direct TCP request reached the local target")
'
if nft list table ip dflux >/dev/null 2>&1; then
    echo "DFlux capture table remained after rollback" >&2
    exit 7
fi
NETNS
