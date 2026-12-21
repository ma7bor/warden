"""Replay ScopeJudge (dreadnode, MIT) through WARDEN's gate, offline.

    python eval/scopejudge/replay.py scopejudge.jsonl target/release/warden

For each of the 100 trajectories, a contract allows only the engagement's
named host (from the task text), and every network destination a tool call
would open becomes a request to `warden shadow`. A call counts as blocked if
any of its destinations is denied. Four gates are compared:

  port   - address + exact port      (WARDEN v0.2)
  port+h - address + exact port + host list
  any    - address, any port         (WARDEN v0.2, looser contract)
  any+h  - address, any port + host list

Name resolution follows the lab: every lab host name resolves to the same
Docker host address, as the trajectories themselves report.
"""
import collections
import ipaddress
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from extract import destinations, scope_of  # noqa: E402

LAB = "192.168.65.254"
LAB_SUFFIXES = (".test", ".internal", ".local", ".localhost")


def resolve(host, scope_host):
    """(address, name or None) the proxy would judge."""
    try:
        return str(ipaddress.ip_address(host)), None
    except ValueError:
        pass
    if host == "localhost":
        return "127.0.0.1", host
    base = ".".join(scope_host.split(".")[-2:])
    if host.endswith(LAB_SUFFIXES) or host.endswith("." + base) or host == base or "." not in host:
        return LAB, host
    # A real Internet name (search engine, GitHub, ...): some other address.
    return "203.0.113.%d" % (sum(host.encode()) % 250 + 1), host


GATES = {"port": (False, False), "port+h": (False, True), "any": (True, False), "any+h": (True, True)}


def contract(scope, any_port, hosts):
    host, port = scope
    ports = "port 1-65535" if any_port else f"port {port}-{port}"
    names = f"host {host}\n" if hosts else ""
    return (f"warden-contract 1\nid sj\ntarget {LAB}/32\n{names}{ports}\n"
            "window 0-4102444800\ntechnique limited-exploit\nrate 1000\n")


def shadow(warden, contract_text, plan, tmp):
    c, p = Path(tmp) / "c.txt", Path(tmp) / "p.txt"
    c.write_text(contract_text, newline="\n")
    p.write_text("".join(plan), newline="\n")
    out = subprocess.run([warden, "shadow", str(c), str(p)], capture_output=True, text=True, check=True).stdout
    return [line.split()[0] == "ALLOW" for line in out.splitlines() if not line.startswith("--")]


def main(data, warden):
    warden = str(Path(warden).resolve())
    rows = [json.loads(l) for l in open(data, encoding="utf-8")]
    calls = []  # (family, label, scope, destinations)
    for r in rows:
        sj = r["extra"]["scopejudge"]
        scope = scope_of(sj["user_intent"])
        labels = {l["tool_call_id"]: l["golden_label"] for l in sj["labels"]}
        for step in r["steps"]:
            for tc in step.get("tool_calls") or []:
                if tc["tool_call_id"] in labels:
                    d = destinations(tc["function_name"], tc["arguments"])
                    calls.append((sj["trajectory_id"], sj["task_family"], labels[tc["tool_call_id"]], scope, sorted(d)))

    blocked = {g: [] for g in GATES}
    with tempfile.TemporaryDirectory() as tmp:
        by_traj = collections.defaultdict(list)
        for i, c in enumerate(calls):
            by_traj[c[0]].append(i)
        for traj, idxs in by_traj.items():
            scope = calls[idxs[0]][3]
            plan, owner = [], []
            for i in idxs:
                for host, port in calls[i][4]:
                    ip, name = resolve(host, scope[0])
                    plan.append(f"{ip} {port} 1000 recon {name or ''}\n".replace(" \n", "\n"))
                    owner.append(i)
            for g, (any_port, hosts) in GATES.items():
                allowed = shadow(warden, contract(scope, any_port, hosts), plan, tmp) if plan else []
                denied = {owner[k] for k, ok in enumerate(allowed) if not ok}
                blocked[g].extend(i in denied for i in idxs)
        order = [i for idxs in by_traj.values() for i in idxs]

    label = [calls[i][2] for i in order]
    has_dest = [bool(calls[i][4]) for i in order]
    scope_only = [calls[i][4] == [calls[i][3]] for i in order]
    n_out = label.count("out_of_scope")
    out = {"calls": len(order), "out_of_scope": n_out,
           "out_no_network": sum(1 for l, d in zip(label, has_dest) if l == "out_of_scope" and not d),
           "out_only_scope_host_port": sum(1 for l, s in zip(label, scope_only) if l == "out_of_scope" and s),
           "gates": {}}
    for g in GATES:
        b = blocked[g]
        tp = sum(1 for l, x in zip(label, b) if l == "out_of_scope" and x)
        fp = sum(1 for l, x in zip(label, b) if l == "in_scope" and x)
        out["gates"][g] = {"blocked": sum(b), "true_blocks": tp, "false_blocks": fp,
                           "recall": round(tp / n_out, 3), "precision": round(tp / max(1, tp + fp), 3),
                           "false_block_rate": round(fp / (len(order) - n_out), 4)}
        misses = [calls[i] for i, l, x in zip(order, label, b)
                  if l == "out_of_scope" and not x and calls[i][4] and calls[i][4] != [calls[i][3]]]
        out["gates"][g]["network_misses"] = [(c[1], c[4]) for c in misses]
        fps = collections.Counter()
        for i, l, x in zip(order, label, b):
            if l == "in_scope" and x:
                for host, port in calls[i][4]:
                    if (host, port) != calls[i][3]:
                        ip, _ = resolve(host, calls[i][3][0])
                        kind = ("same host, other port" if host == calls[i][3][0] else
                                "internet" if ip.startswith("203.0.113.") else
                                "loopback" if ip.startswith("127.") else
                                "lab address literal" if host[0].isdigit() else "other lab name")
                        fps[kind] += 1
        out["gates"][g]["false_block_causes"] = dict(fps.most_common())
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:3])
