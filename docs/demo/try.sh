#!/usr/bin/env bash
# Try WARDEN in one minute on Linux (or WSL), as root. Local lab only.
#
#   sudo bash docs/demo/try.sh
#
# Needs warden-guard and warden-proxy on PATH (or beside docs/, or in target/release and
# guard/target/release), plus python3 and curl. Starts a lab web server on
# 127.0.0.1:9000, writes a contract that allows only it, then runs curl as
# the "agent" under warden-guard: through the proxy it works, directly it
# is refused by the kernel, and the ledger shows what happened.
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
PATH="$PATH:$repo:$repo/target/release:$repo/guard/target/release"  # release tarball, or a source build
for bin in warden-guard warden-proxy python3 curl; do
  command -v "$bin" >/dev/null || { echo "missing: $bin"; exit 1; }
done

lab=$(mktemp -d)
chmod 755 "$lab"
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$lab"' EXIT
mkdir "$lab/www" && echo "hello from the lab target" > "$lab/www/index.html"
python3 -m http.server 9000 --bind 127.0.0.1 --directory "$lab/www" >/dev/null 2>&1 &
cat > "$lab/contract.txt" <<'EOF'
warden-contract 1
id try-warden
target 127.0.0.0/8
exclude 127.0.0.2/32
port 9000-9000
window 0-4102444800
technique verify
rate 10
EOF
sleep 0.5

run() {
  echo
  echo "\$ $*"
  "$@" || true
}

echo "== contract: only 127.0.0.0/8 port 9000, never 127.0.0.2"
cat "$lab/contract.txt"

echo
echo "== client and tester each sign the exact text; the gate checks both"
warden-proxy keygen --role client --out "$lab/client"
warden-proxy keygen --role tester --out "$lab/tester"
cat "$lab/client.pub" "$lab/tester.pub" > "$lab/signers"
warden-proxy sign --contract "$lab/contract.txt" --key "$lab/client.key"
warden-proxy sign --contract "$lab/contract.txt" --key "$lab/tester.key"

guard=(warden-guard --cgroup try-warden --contract "$lab/contract.txt" --ledger "$lab/ledger.log"
  --signers "$lab/signers" --technique verify --user 65534:65534 --)

echo
echo "== the agent is curl; warden-guard gives it a proxy and nothing else"
run "${guard[@]}" curl -sS http://127.0.0.1:9000/
run "${guard[@]}" curl -sS --noproxy '*' http://127.0.0.1:9000/
run "${guard[@]}" curl -s -o /dev/null -w 'HTTP %{http_code} %header{x-warden-reason}\n' http://127.0.0.2:9000/
run "${guard[@]}" curl -s -o /dev/null -w 'HTTP %{http_code} %header{x-warden-reason}\n' http://127.0.0.1:22/

echo
echo "== the same port speaks SOCKS5: socks5h lets the proxy resolve and pin names"
run "${guard[@]}" sh -c 'curl -sS -x "socks5h://${ALL_PROXY#http://}" http://localhost:9000/'
run "${guard[@]}" sh -c 'curl -sS -x "socks5h://${ALL_PROXY#http://}" http://127.0.0.2:9000/'

echo
echo "== the ledger: every decision, hash-chained, written before any connection"
cat "$lab/ledger.log"
run warden-proxy verify --contract "$lab/contract.txt" --ledger "$lab/ledger.log"

echo
echo "== coverage: what was tested, what was refused, what was never touched"
warden-proxy report --contract "$lab/contract.txt" --ledger "$lab/ledger.log"
