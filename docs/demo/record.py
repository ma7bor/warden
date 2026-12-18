"""Record the README demos as real terminal sessions (Linux, run as root).

usage: sudo python3 docs/demo/record.py OUT_DIR

Needs warden, warden-proxy and warden-guard on PATH, plus curl.
Each demo is a list of shell commands run for real; their output is saved
to OUT_DIR/<demo>.json for render.py. Nothing here is typed by hand.
Lab targets are local only (127.0.0.1).
"""

import json
import os
import subprocess
import sys
import time

out_dir = sys.argv[1]
repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
lab = "/tmp/warden-demo"

CONTRACT = """warden-contract 1
id lab-demo
target 127.0.0.0/8
exclude 127.0.0.2/32
port 9000-9000
window 0-4102444800
technique verify
rate 10
"""

# The agent runs as nobody:nogroup (65534), with no capabilities.
GUARD = "warden-guard --cgroup agent --proxy 127.0.0.1:8080 --user 65534:65534 -- "

DEMOS = {
    "gate": [
        "# a contract: what the agent may touch, and how",
        "warden check examples/contract.txt",
        "# dry run a plan: every request judged before anything is sent",
        "warden shadow examples/contract.txt examples/plan.txt",
    ],
    "proxy": [
        "# every connection goes through warden-proxy, logged before it is dialed",
        "export https_proxy=http://127.0.0.1:8080",
        "curl -s --proxytunnel --proxy $https_proxy http://127.0.0.1:9000/",
        "# 127.0.0.2 is in scope but excluded: refused, with the reason",
        "curl -s --proxytunnel --proxy $https_proxy http://127.0.0.2:9000/ -o /dev/null -w '%{http_connect}\\n'; curl -sv --proxytunnel --proxy $https_proxy http://127.0.0.2:9000/ 2>&1 | grep -i x-warden",
        "# port 22 is not in the contract",
        "curl -sv --proxytunnel --proxy $https_proxy http://127.0.0.1:22/ 2>&1 | grep -i x-warden",
        "# kill switch: one file, everything stops",
        "touch STOP; sleep 0.5",
        "curl -sv --proxytunnel --proxy $https_proxy http://127.0.0.1:9000/ 2>&1 | grep -i x-warden",
        "# the ledger is hash-chained to the contract: verify it, then tamper",
        "warden-proxy verify --contract contract.txt --ledger ledger.log",
        "sed -i '2s/ allow / deny /' ledger.log; warden-proxy verify --contract contract.txt --ledger ledger.log",
    ],
    "guard": [
        "# without the guard, an agent can ignore the proxy and connect directly",
        "curl -s http://127.0.0.1:9000/",
        "# under warden-guard the kernel lets it reach only the proxy",
        GUARD + "curl -sS http://127.0.0.1:9000/",
        "# DNS is UDP: refused too, so names can't even be looked up",
        GUARD + "curl -sS https://example.com/",
        "# through the proxy it works, and it is logged",
        GUARD + "curl -s --proxytunnel --proxy http://127.0.0.1:8080 http://127.0.0.1:9000/",
    ],
}


def run(cmd, cwd, env):
    p = subprocess.run(["bash", "-c", cmd], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, env=env, timeout=30)
    return p.stdout.rstrip("\n")


def setup():
    subprocess.run(["rm", "-rf", lab], check=True)
    os.makedirs(f"{lab}/www")
    with open(f"{lab}/www/index.html", "w") as f:
        f.write("hello from the lab target\n")
    with open(f"{lab}/contract.txt", "w") as f:
        f.write(CONTRACT)
    web = subprocess.Popen(["python3", "-m", "http.server", "9000", "--bind", "127.0.0.1",
                            "--directory", f"{lab}/www"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proxy = subprocess.Popen(["warden-proxy", "serve", "--contract", "contract.txt", "--ledger", "ledger.log",
                              "--listen", "127.0.0.1:8080", "--technique", "verify", "--stop-file", f"{lab}/STOP"],
                             cwd=lab, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    return [web, proxy]


os.makedirs(out_dir, exist_ok=True)
for name, cmds in DEMOS.items():
    procs = setup()
    try:
        cwd = repo if name == "gate" else lab
        # Each command runs in its own shell, so carry the demo's one export.
        env = {**os.environ, "https_proxy": "http://127.0.0.1:8080"} if name == "proxy" else dict(os.environ)
        env.pop("https_proxy", None) if name != "proxy" else None
        steps = [{"cmd": c, "out": "" if c.startswith("#") else run(c, cwd, env)} for c in cmds]
    finally:
        for p in procs:
            p.terminate()
            p.wait()
    with open(os.path.join(out_dir, f"{name}.json"), "w") as f:
        json.dump(steps, f, indent=1)
    print(f"{name}: {len(steps)} steps")
