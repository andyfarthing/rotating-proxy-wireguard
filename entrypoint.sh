#!/bin/sh
set -eu

CONFIG_DIR="${CONFIG_DIR:-/etc/openvpn/configs}"
MANIFEST_PATH="${MANIFEST_PATH:-/run/openvpn-proxy/manifest.json}"
RUN_DIR="$(dirname "$MANIFEST_PATH")"

log() { printf '[entrypoint] %s\n' "$*"; }
die() { log "ERROR: $*"; exit 1; }

command -v openvpn >/dev/null 2>&1 || die "openvpn not found"
command -v ip >/dev/null 2>&1 || die "ip not found"
[ -d "$CONFIG_DIR" ] || die "CONFIG_DIR '$CONFIG_DIR' does not exist"
[ -c /dev/net/tun ] || die "/dev/net/tun is unavailable"
mkdir -p "$RUN_DIR"
CONFIG_DIR="$(cd "$CONFIG_DIR" && pwd)"
RUN_DIR="$(cd "$RUN_DIR" && pwd)"

pids=""
proxy_pid=""
cleanup() {
    trap - EXIT INT TERM
    for pid in $proxy_pid $pids; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in $proxy_pid $pids; do
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 0' INT TERM

start_openvpn() {
    auth="${1%.ovpn}.auth"
    set -- --config "$1" --cd "$CONFIG_DIR" \
        --dev "$2" --dev-type tun --disable-dco --route-noexec \
        --management "$3" unix
    if [ -e "$auth" ] || [ -L "$auth" ]; then
        [ -f "$auth" ] && [ -r "$auth" ] || die "Credentials file '$auth' is not readable"
        set -- "$@" --auth-user-pass "$auth"
    fi
    openvpn "$@" &
    pids="$pids $!"
}

set -- "$CONFIG_DIR"/*.ovpn
[ -f "$1" ] || die "No *.ovpn files found in '$CONFIG_DIR'"

manifest_tmp="${MANIFEST_PATH}.tmp"
printf '[' > "$manifest_tmp"
index=0
for config do
    [ -f "$config" ] || continue
    iface="tun$index"
    socket="$RUN_DIR/$iface.sock"
    table=$((10000 + index))
    rm -f "$socket"
    ip rule add priority "$table" oif "$iface" lookup "$table"
    ip route add prohibit default metric 32760 table "$table"
    ip -6 rule add priority "$table" oif "$iface" lookup "$table"
    ip -6 route add prohibit default metric 32760 table "$table"
    log "Starting $iface from $config"
    start_openvpn "$config" "$iface" "$socket"
    [ "$index" -eq 0 ] || printf ',' >> "$manifest_tmp"
    printf '{"interface":"%s","address":""}' "$iface" >> "$manifest_tmp"
    index=$((index + 1))
done
printf ']' >> "$manifest_tmp"
mv "$manifest_tmp" "$MANIFEST_PATH"

MANAGEMENT_DIR="$RUN_DIR" /app/proxy &
proxy_pid=$!

while kill -0 "$proxy_pid" 2>/dev/null; do
    for pid in $pids; do
        if ! kill -0 "$pid" 2>/dev/null; then
            log "ERROR: OpenVPN process $pid exited"
            exit 1
        fi
    done
    sleep 1
done
wait "$proxy_pid"
