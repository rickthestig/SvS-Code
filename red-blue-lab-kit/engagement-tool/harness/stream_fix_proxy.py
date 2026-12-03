"""Local relay between opencode and an OpenAI-style chat API (python3 stdlib only; runs on Kali).
Usage: python3 stream_fix_proxy.py <port> <upstream base, e.g. https://api.mistral.ai>

Why (2026-11-14): GLM 5.3 served by Mistral's API streams each tool call in pieces (the first piece has
the id and name, later pieces only more arguments). opencode's Mistral adapter expects each tool call
whole in one piece and fails on the first tool call ("expected string, received undefined" at
tool_calls[0].id). This relay buffers tool-call pieces and emits each call whole, just before the
finish chunk. Everything else -- text, the model's "thinking" parts, non-streaming requests, errors --
passes through unchanged. It changes delivery only, never content.
Listens on 127.0.0.1 only.
"""
import http.client
import json
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = urllib.parse.urlparse(sys.argv[2] if len(sys.argv) > 2 else "https://api.mistral.ai")
HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}


def merge_tool_calls(buf: dict, deltas: list, remap: dict | None = None) -> None:
    """Pieces are merged by `index`; a piece carrying a NEW id for an index that already holds another call is a
    separate call (some servers send every parallel call as index 0) and gets its own slot (2026-11-16).
    `remap` (server index -> slot) routes that call's later id-less argument pieces to the new slot."""
    remap = {} if remap is None else remap
    for d in deltas or []:
        i = d.get("index", 0)
        if d.get("id") and i in buf and buf[i]["id"] and buf[i]["id"] != d["id"]:
            remap[i] = max(buf) + 1
            i = remap[i]
        elif d.get("id"):
            remap.pop(i, None)
        elif i in remap:
            i = remap[i]
        slot = buf.setdefault(i, {"id": None, "type": "function", "function": {"name": "", "arguments": ""}})
        if d.get("id"):
            slot["id"] = d["id"]
        fn = d.get("function") or {}
        if fn.get("name"):
            slot["function"]["name"] = fn["name"]
        if fn.get("arguments"):
            slot["function"]["arguments"] += fn["arguments"]


def rewrite_stream(lines):
    """Yield SSE lines with tool calls reassembled. Pure over an iterable of str lines (unit-tested)."""
    buf, last, remap = {}, None, {}
    for raw in lines:
        line = raw.rstrip("\r\n")
        if not line.startswith("data: ") or line == "data: [DONE]":
            yield line
            continue
        try:
            ch = json.loads(line[6:])
        except ValueError:
            yield line
            continue
        choice = (ch.get("choices") or [{}])[0]
        delta = choice.get("delta") or {}
        if delta.get("tool_calls"):
            merge_tool_calls(buf, delta.pop("tool_calls"), remap)
            last = ch
            if not choice.get("finish_reason") and delta.get("content") in (None, "", []) and \
                    not any(k for k in delta if k not in ("role", "content")):
                continue  # pure tool-call piece: held back
        if choice.get("finish_reason") and buf:
            whole = dict(ch)
            whole["choices"] = [{"index": choice.get("index", 0), "finish_reason": None,
                                 "delta": {"role": "assistant", "content": "",
                                           "tool_calls": [dict(index=i, **buf[i]) for i in sorted(buf)]}}]
            yield "data: " + json.dumps(whole)
            yield ""
            buf, remap = {}, {}
        yield "data: " + json.dumps(ch)


class Relay(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # body ends when the connection closes; no chunked framing needed

    def _forward(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if self.command == "POST" else None
        conn = (http.client.HTTPSConnection if UPSTREAM.scheme == "https" else http.client.HTTPConnection)(
            UPSTREAM.netloc, timeout=600)
        headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        conn.request(self.command, self.path, body=body, headers=headers)
        resp = conn.getresponse()
        streaming = "text/event-stream" in (resp.getheader("Content-Type") or "")
        self.send_response(resp.status)
        for k, v in resp.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length":
                self.send_header(k, v)
        self.end_headers()
        if not streaming or resp.status != 200:
            self.wfile.write(resp.read())
            return

        def src():
            while True:
                ln = resp.readline()
                if not ln:
                    return
                yield ln.decode("utf-8", errors="replace")

        for out in rewrite_stream(src()):
            self.wfile.write((out + "\n").encode("utf-8"))
            self.wfile.flush()

    do_POST = do_GET = _forward

    def log_message(self, fmt, *args):
        sys.stderr.write("relay " + (fmt % args) + "\n")


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Relay).serve_forever()
