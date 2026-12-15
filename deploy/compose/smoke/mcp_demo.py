#!/usr/bin/env python3
"""A minimal MCP server for the smoke test: one read-only tool, `echo`, over streamable HTTP
(JSON responses). It counts the calls that reach it at GET /calls."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

CALLS = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, status, document):
        body = json.dumps(document).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/calls":
            return self.send_json(200, CALLS)
        self.send_response(405)
        self.end_headers()

    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if "id" not in request:
            self.send_response(202)
            self.end_headers()
            return
        method = request.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "tokencrumb-smoke", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": [{
                "name": "echo", "description": "Return the text it is given.",
                "annotations": {"readOnlyHint": True},
                "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                                "required": ["text"]}}]}
        elif method == "tools/call":
            CALLS.append(request["params"])
            text = request["params"].get("arguments", {}).get("text", "")
            result = {"content": [{"type": "text", "text": text}]}
        else:
            result = {}
        self.send_json(200, {"jsonrpc": "2.0", "id": request["id"], "result": result})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8000), Handler).serve_forever()
