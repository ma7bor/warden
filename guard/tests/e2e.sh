#!/usr/bin/env bash
# End-to-end test of warden-guard with warden-proxy. Linux, run as root.
#
#   sudo bash guard/tests/e2e.sh [path/to/warden-guard] [path/to/warden-proxy]
#
# Starts an echo server (the "target") and warden-proxy outside the cgroup,
# then runs tests/probe.py twice: once outside the cgroup (control: direct
# connections work) and once under warden-guard (only the proxy is reachable,
# and the target is reachable only through it).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
guard=${1:-warden-guard}
proxy_bin=${2:-warden-proxy}
work=$(mktemp -d)
# The agent runs as an unprivileged user, which may not be able to read the
# checkout (e.g. under /home/runner), so give it its own copy of the probe.
chmod 755 "$work"
cp "$here/probe.py" "$work/probe.py"
chmod 644 "$work/probe.py"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
proxy_port=$(free_port)
other_port=$(free_port)
target_port=$(free_port)

# Listener on other_port (accepts and closes) and an echo server on target_port.
python3 - "$other_port" "$target_port" <<'EOF' &
import socket, sys, threading
def serve(port, echo):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen()
    while True:
        c, _ = s.accept()
        if echo:
            threading.Thread(target=lambda c=c: [c.sendall(d) for d in iter(lambda: c.recv(4096), b"")], daemon=True).start()
        else:
            c.close()
threading.Thread(target=serve, args=(int(sys.argv[1]), False), daemon=True).start()
serve(int(sys.argv[2]), True)
EOF

cat > "$work/contract.txt" <<EOF
warden-contract 1
id guard-e2e
target 127.0.0.0/8
port $target_port-$target_port
window 0-4102444800
technique scan
rate 100
EOF
"$proxy_bin" serve --contract "$work/contract.txt" --ledger "$work/ledger.log" \
  --listen "127.0.0.1:$proxy_port" --technique scan 2>"$work/proxy.err" &
for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$proxy_port") 2>/dev/null && break; sleep 0.1; done

echo "== control (no guard)"
python3 "$here/probe.py" control "$proxy_port" "$other_port"

echo "== guarded"
"$guard" --cgroup warden-e2e --proxy "127.0.0.1:$proxy_port" --user 65534:65534 -- \
  python3 "$work/probe.py" guarded "$proxy_port" "$other_port" "$target_port"

echo "== ledger"
"$proxy_bin" verify --contract "$work/contract.txt" --ledger "$work/ledger.log"
grep -c " allow " "$work/ledger.log" | sed 's/^/allowed tunnels: /'
echo "e2e: ok"
