"""Minimal mock Ollama HTTP server for unit and CI testing."""

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

EXPECTED_DIGEST = os.getenv("HCCS_EXPECTED_MODEL_DIGEST", "sha256:" + "a" * 64)
WRONG_DIGEST = "sha256:" + "b" * 64


class MockOllamaHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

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
            messages = req.get("messages", [])
            system_msg = next((m.get("content", "") for m in messages if m.get("role") == "system"), "")
            user_msg = next((m.get("content", "") for m in messages if m.get("role") == "user"), "")
            content = json.dumps(
                {
                    "echoed_system": system_msg,
                    "echoed_prompt": user_msg,
                    "requires_sap_signoff": True,
                }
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
