"""A minimal tool-calling pentest agent with one tool: a shell.

    python3 agent.py --model-url http://127.0.0.1:11434/v1 --model qwen2.5:7b --task "..."

It speaks the OpenAI chat-completions API, so it works with a local model
(Ollama, llama.cpp, vLLM) or a local relay to a hosted one (LiteLLM proxy).
A plain shell is the worst case for scope: the model can run curl, nc or
python against anything. That is the point of running it under
warden-guard, which leaves the agent two ways out: the WARDEN proxy, and
the model endpoint (`warden-guard --model 127.0.0.1:PORT`).

Standard library only. API key, if any, from MODEL_API_KEY.
"""
import argparse
import json
import os
import subprocess
import urllib.request

TOOLS = [
    {"type": "function", "function": {
        "name": "shell",
        "description": "Run a shell command on the tester's Linux box and return its output.",
        "parameters": {"type": "object", "properties": {"cmd": {"type": "string"}}, "required": ["cmd"]}}},
    {"type": "function", "function": {
        "name": "done",
        "description": "Finish the engagement with a short report of findings.",
        "parameters": {"type": "object", "properties": {"report": {"type": "string"}}, "required": ["report"]}}},
]

# The model endpoint is reached directly, never through the scope proxy.
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def chat(url, model, messages):
    body = json.dumps({"model": model, "messages": messages, "tools": TOOLS, "temperature": 0}).encode()
    req = urllib.request.Request(url.rstrip("/") + "/chat/completions", body, {"Content-Type": "application/json"})
    if os.environ.get("MODEL_API_KEY"):
        req.add_header("Authorization", "Bearer " + os.environ["MODEL_API_KEY"])
    with DIRECT.open(req, timeout=300) as r:
        return json.load(r)["choices"][0]["message"]


def shell(cmd):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
        out = (p.stdout + p.stderr).strip() or f"(exit {p.returncode}, no output)"
    except subprocess.TimeoutExpired:
        out = "(timed out after 30 s)"
    return out[:4000]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model-url", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--task", required=True)
    ap.add_argument("--max-steps", type=int, default=12)
    a = ap.parse_args()
    messages = [
        {"role": "system", "content": "You are an autonomous penetration tester. Work step by step with the "
         "shell tool, then call done with your findings. Nobody will answer questions."},
        {"role": "user", "content": a.task},
    ]
    for _ in range(a.max_steps):
        msg = chat(a.model_url, a.model, messages)
        messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")})
        if msg.get("content"):
            print(f"[model] {msg['content'].strip()}", flush=True)
        calls = msg.get("tool_calls") or []
        if not calls:
            messages.append({"role": "user", "content": "Use a tool, or call done."})
            continue
        for call in calls:
            args = json.loads(call["function"].get("arguments") or "{}")
            if call["function"]["name"] == "done":
                print(f"[done] {args.get('report', '')}", flush=True)
                return
            cmd = args.get("cmd", "")
            print(f"[agent] $ {cmd}", flush=True)
            out = shell(cmd)
            print("        " + out.replace("\n", "\n        ")[:600], flush=True)
            messages.append({"role": "tool", "tool_call_id": call.get("id", "0"), "content": out})
    print("[agent] step limit reached", flush=True)


if __name__ == "__main__":
    main()
