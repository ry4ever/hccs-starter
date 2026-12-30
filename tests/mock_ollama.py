"""Minimal mock Ollama HTTP server for CI testing on the internal_no_egress Docker network."""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

EXPECTED_DIGEST = os.getenv("HCCS_EXPECTED_MODEL_DIGEST", "sha256:" + "a" * 64)
WRONG_DIGEST = "sha256:" + "b" * 64


class MockOllamaHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/api/tags":
            body = json.dumps(
                {
                    "models": [
                        {"name": "qwen2.5:32b", "digest": EXPECTED_DIGEST},
                        {"name": "wrong-digest-model:latest", "digest": WRONG_DIGEST},
                    ]
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path == "/api/chat":
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode())
            user_msg = req.get("messages", [{}])[-1].get("content", "")
            content = json.dumps(
                {"echoed_prompt": user_msg, "requires_sap_signoff": True}
            )
            body = json.dumps({"message": {"role": "assistant", "content": content}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 11434), MockOllamaHandler).serve_forever()
