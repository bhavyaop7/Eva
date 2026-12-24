"""A fake Messages API server for tests. Behaviour per server:
ok, 500, 529, timeout, 400, 401, refusal, or a scripted list of responses."""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeLLM:
    def __init__(self, mode: str = "ok", script: list | None = None, host: str = "127.0.0.1", port: int = 0,
                 log_path: str | None = None) -> None:
        self.mode = mode
        self.script = list(script or [])
        self.requests: list[dict] = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                outer.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                if log_path:
                    with open(log_path, "w", encoding="utf-8") as fh:
                        json.dump([{"path": r["path"], "x-api-key": r["headers"].get("x-api-key", "")}
                                   for r in outer.requests], fh)
                mode = outer.mode
                if mode == "timeout":
                    time.sleep(3)
                    return
                if mode in ("500", "529", "400", "401", "429"):
                    data = json.dumps({"type": "error", "error": {"type": "x", "message": mode}}).encode()
                    self.send_response(int(mode))
                else:
                    if outer.script:
                        msg = outer.script.pop(0)
                    elif mode == "refusal":
                        msg = {"content": [], "stop_reason": "refusal",
                               "stop_details": {"type": "refusal", "category": "cyber", "explanation": "declined"}}
                    elif self.path.endswith("/chat/completions"):  # the OpenAI shape
                        msg = None
                    else:
                        msg = {"content": [{"type": "text", "text": "hello from fake"}], "stop_reason": "end_turn"}
                    if msg is None:
                        msg = {"id": "chatcmpl_fake", "object": "chat.completion", "created": 0,
                               "model": body.get("model"),
                               "choices": [{"index": 0, "finish_reason": "stop",
                                            "message": {"role": "assistant", "content": "hello from fake"}}],
                               "usage": {"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500,
                                         "prompt_tokens_details": {"cached_tokens": 200}}}
                    else:
                        msg = {"id": "msg_fake", "type": "message", "role": "assistant", "model": body.get("model"),
                               "usage": {"input_tokens": 1000, "output_tokens": 500}, **msg}
                    data = json.dumps(msg).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer((host, port), H)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":  # used inside the gateway container by test_phase7_sandbox
    import sys
    fake = FakeLLM(port=int(sys.argv[1]), log_path=sys.argv[2])
    threading.Event().wait()
