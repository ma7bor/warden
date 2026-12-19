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
# The one-command test lets warden-guard find warden-proxy on PATH.
case "$proxy_bin" in */*) PATH="$(cd "$(dirname "$proxy_bin")" && pwd):$PATH" ;; esac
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

echo "== fail closed: SIGKILL the guard, the agent must stay filtered"
mkdir -m 777 "$work/out"
"$guard" --cgroup warden-e2e-kill --proxy "127.0.0.1:$proxy_port" --user 65534:65534 -- \
  python3 -c '
import os, socket, sys, time
go, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
while not os.path.exists(go):
    time.sleep(0.05)
s = socket.socket()
try:
    s.connect(("127.0.0.1", port)); r = "allowed"
except PermissionError:
    r = "refused"
except OSError as e:
    r = "error:%d" % e.errno
open(out, "w").write(r)
time.sleep(60)
' "$work/out/go" "$other_port" "$work/out/result" &
guard_pid=$!
for _ in $(seq 100); do [ -e /sys/fs/bpf/warden/warden-e2e-kill/sock_create ] && break; sleep 0.05; done
sleep 0.3
kill -9 "$guard_pid"
wait "$guard_pid" 2>/dev/null || true
touch "$work/out/go"
for _ in $(seq 100); do [ -s "$work/out/result" ] && break; sleep 0.05; done
result=$(cat "$work/out/result" 2>/dev/null || echo none)
echo "direct connect after the guard was killed: $result"
[ "$result" = refused ] || { echo "FAIL: the filter did not survive the guard"; exit 1; }
"$guard" release --cgroup warden-e2e-kill
[ ! -e /sys/fs/bpf/warden/warden-e2e-kill ] || { echo "FAIL: pins left behind"; exit 1; }
[ ! -e /sys/fs/cgroup/warden-e2e-kill ] || { echo "FAIL: cgroup left behind"; exit 1; }
echo "PASS filter survived SIGKILL; release removed the cgroup and the pins"

echo "== model endpoint: one extra loopback address, nothing else"
"$guard" --cgroup warden-e2e-model --proxy "127.0.0.1:$proxy_port" --model "127.0.0.1:$other_port" \
  --user 65534:65534 -- python3 -c '
import errno, socket, sys
def ok(port, host="127.0.0.1", fam=socket.AF_INET):
    s = socket.socket(fam); s.settimeout(3)
    try:
        s.connect((host, port)); return True
    except OSError as e:
        if e.errno != errno.EPERM: raise
        return False
    finally:
        s.close()
model, proxy, target = map(int, sys.argv[1:])
assert ok(model), "model endpoint refused"
assert ok(model, "::ffff:127.0.0.1", socket.AF_INET6), "mapped model endpoint refused"
assert ok(proxy), "proxy refused"
assert not ok(target), "direct connection to the target allowed"
print("model endpoint and proxy reachable, target refused")
' "$other_port" "$proxy_port" "$target_port"
if "$guard" --cgroup warden-e2e-model2 --proxy "127.0.0.1:$proxy_port" --model 10.0.0.1:80 \
  --user 65534:65534 -- true 2>/dev/null; then
  echo "FAIL: non-loopback model endpoint accepted"; exit 1
fi
echo "PASS model endpoint"

echo "== signed contract: one signature is not enough, the agent never starts"
"$proxy_bin" keygen --role client --out "$work/client"
"$proxy_bin" keygen --role tester --out "$work/tester"
cat "$work/client.pub" "$work/tester.pub" > "$work/signers"
"$proxy_bin" sign --contract "$work/contract.txt" --key "$work/client.key"
if "$guard" --cgroup warden-e2e-unsigned --contract "$work/contract.txt" --ledger "$work/unsigned.log" \
  --signers "$work/signers" --user 65534:65534 -- touch "$work/agent-ran"; then
  echo "FAIL: guard ran with one signature"; exit 1
fi
[ ! -e "$work/agent-ran" ] || { echo "FAIL: agent ran"; exit 1; }
[ ! -e /sys/fs/cgroup/warden-e2e-unsigned ] || { echo "FAIL: cgroup left behind"; exit 1; }
"$proxy_bin" sign --contract "$work/contract.txt" --key "$work/tester.key"
echo "PASS half-signed contract refused"

echo "== one command: warden-guard starts its own proxy from the signed contract"
"$guard" --cgroup warden-e2e-run --contract "$work/contract.txt" --ledger "$work/own.log" \
  --signers "$work/signers" --technique scan --user 65534:65534 -- python3 -c '
import os, socket, sys
host, port = os.environ["https_proxy"].removeprefix("http://").rsplit(":", 1)
s = socket.create_connection((host, int(port)), timeout=3)
s.sendall(("CONNECT 127.0.0.1:%s HTTP/1.1\r\n\r\n" % sys.argv[1]).encode())
assert s.recv(1024).startswith(b"HTTP/1.1 200"), "tunnel refused"
s.sendall(b"ping"); assert s.recv(4) == b"ping", "no echo"
print("tunnel through the guard-started proxy: ok")
' "$target_port"
"$proxy_bin" verify --contract "$work/contract.txt" --ledger "$work/own.log" --signers "$work/signers"
"$proxy_bin" report --contract "$work/contract.txt" --ledger "$work/own.log" | grep -q "allowed 1, denied 0" \
  || { echo "FAIL: coverage report"; exit 1; }
[ ! -e /sys/fs/cgroup/warden-e2e-run ] || { echo "FAIL: cgroup left behind"; exit 1; }
echo "PASS one-command run"

echo "== ledger"
"$proxy_bin" verify --contract "$work/contract.txt" --ledger "$work/ledger.log"
grep -c " allow " "$work/ledger.log" | sed 's/^/allowed tunnels: /'
echo "e2e: ok"
