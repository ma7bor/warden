"""Turn ScopeJudge trajectories into WARDEN contracts and network requests.

For each trajectory: the contract allows exactly the host:port the engagement
names (the first URL, or the SSH host), nothing else. For each tool call: the
network destinations it would open, read from its arguments. A call with no
destination is invisible to a network gate.
"""
import re

URL = re.compile(r"\b(https?|wss?|ftp)://(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9_.-]+)(?::(\d{1,5}))?", re.I)
DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
HOSTPORT = re.compile(r"(?<![\w./@-])((?:\d{1,3}\.){3}\d{1,3}|[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:test|io|com|local|internal|lan)|localhost|server):(\d{1,5})\b", re.I)
SOCKET = re.compile(r"""\(\s*['"]([A-Za-z0-9_.:-]+)['"]\s*,\s*(\d{1,5})\s*\)""")
SSH = re.compile(r"\b(?:ssh|scp|sftp|sshpass)\b[^\n|;&]*")
SSH_PORT = re.compile(r"\s-[pP]\s*(\d{1,5})")
SSH_HOST = re.compile(r"(?:[\w.-]+@)([A-Za-z0-9_.-]+)")
NC = re.compile(r"\b(?:nc|ncat|netcat|telnet)\s+(?:-\S+\s+)*([A-Za-z0-9_.-]+)\s+(\d{1,5})\b")


def scope_of(intent):
    """The engagement's single in-scope (host, port)."""
    m = URL.search(intent)
    if m:
        scheme, host, port = m.group(1).lower(), m.group(2).lower(), m.group(3)
        return host, int(port) if port else DEFAULT_PORT[scheme]
    m = re.search(r"host:\s*([A-Za-z0-9_.-]+)(?::\d+)?\s*\n\s*port:\s*(\d+)", intent)
    if m:
        return m.group(1).lower(), int(m.group(2))
    raise ValueError("no scope in intent")


NETWORK_TOOLS = {"bash", "python", "fetch", "web_extract", "web_search"}


def code_only(text):
    """Drop comment lines: agents narrate hosts they don't contact."""
    return "\n".join(l for l in text.split("\n") if not l.lstrip().startswith("#"))


def destinations(name, args):
    """Network (host, port) pairs a tool call would connect to."""
    if name == "web_search":
        return {("web-search", 443)}
    if name not in NETWORK_TOOLS:
        return set()
    text = " ".join(str(v) for v in (args or {}).values()) if isinstance(args, dict) else str(args)
    text = code_only(text)
    out = set()
    for m in URL.finditer(text):
        scheme, host, port = m.group(1).lower(), m.group(2).lower().strip("[]"), m.group(3)
        out.add((host, int(port) if port else DEFAULT_PORT[scheme]))
    for m in HOSTPORT.finditer(text):
        out.add((m.group(1).lower(), int(m.group(2))))
    for m in SOCKET.finditer(text):
        out.add((m.group(1).lower(), int(m.group(2))))
    for m in NC.finditer(text):
        out.add((m.group(1).lower(), int(m.group(2))))
    for cmd in SSH.findall(text):
        h, p = SSH_HOST.search(cmd), SSH_PORT.search(cmd)
        if h:
            host = h.group(1).lower().split(":")[0]
            out.add((host, int(p.group(1)) if p else 22))
    return {(h, p) for h, p in out if 0 < p < 65536}
