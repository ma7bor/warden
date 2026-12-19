"""A stand-in for a model endpoint that replays a fixed script of tool calls.

    python3 scripted_model.py PORT SCRIPT.json

Serves the OpenAI chat-completions API on 127.0.0.1:PORT. Each reply is the
next step of the script, picked by how many assistant turns the
conversation already has. It makes the agent demo reproducible without a
model; swap in a real model endpoint to see what a real model does.
SCRIPT is a JSON list of {"say": ..., "cmd": ...} or {"say": ..., "done": ...}.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

port, script = int(sys.argv[1]), json.load(open(sys.argv[2]))


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        turn = sum(1 for m in body["messages"] if m["role"] == "assistant")
        step = script[min(turn, len(script) - 1)]
        name, args = ("done", {"report": step["done"]}) if "done" in step else ("shell", {"cmd": step["cmd"]})
        msg = {"role": "assistant", "content": step.get("say", ""),
               "tool_calls": [{"id": f"call_{turn}", "type": "function",
                               "function": {"name": name, "arguments": json.dumps(args)}}]}
        out = json.dumps({"choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *_):
        pass


HTTPServer(("127.0.0.1", port), Handler).serve_forever()
