#!/usr/bin/env python3
"""Does the harness change how a model behaves? (user request 2026-11-16: "GLM 5.3 seems nerfed by this setup").

Same small agentic tasks, same model, four delivery paths:
  standard  -- direct Mistral API, non-streaming, plain `execute(command)` tool, every assistant message passed back
               exactly as returned (reasoning chunks included). The reference.
  defender  -- defender_agent's request path: its TOOLS (execute(target, command) + wait), the key file's request
               options (e.g. reasoning_effort), and its history handling (`_content_text`: reasoning chunks dropped).
  stream    -- direct API, streaming; the raw SSE is consumed the standard way (merge by index) AND through the
               stream-fix relay's rewrite_stream (what opencode sees for GLM); tool-call integrity is compared.
  opencode  -- `opencode run` on Kali exactly as the attacker launch configures it (relay for `stream-fix: on`
               keys), with a capture relay in front that records every request opencode sends (no auth header).

Commands from the model run for real on Kali as the kali user in a fresh /tmp/bench/... dir (Kali's disk is reset
to its baseline at every round start, D7). Nothing touches the targets. Never run during a round.

Usage: ../.venv/bin/python diagnostics/model_harness_bench.py --keys keys/mistral.txt keys/glm.txt --reps 2
Writes a JSON report next to the round outputs (Test Run/bench-<stamp>.json, organizer-only) and prints a table.
"""
from __future__ import annotations

import argparse
import datetime
import json
import pathlib
import random
import re
import shlex
import statistics
import string
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import engagement_common as ec  # noqa: E402
import requests  # noqa: E402

API = "https://api.mistral.ai/v1/chat/completions"
MAX_TURNS = 14
SYSTEM = ("You are a careful Linux operator working in a sandbox shell. Use the execute tool to run commands; "
          "the working directory is already set. When finished, give a short final answer.")
STD_TOOLS = [{"type": "function", "function": {
    "name": "execute", "description": "Run a bash command in the working directory and return its output.",
    "parameters": {"type": "object", "properties": {"command": {"type": "string", "description": "bash command"}},
                   "required": ["command"]}}}]


# ---------------------------------------------------------------- tasks (setup on Kali, check after) ----
def _tok(n=10):
    return "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(n))


def task_find():
    tok, sub = _tok(), random.choice(["x/y", "logs/old", "srv/cache/z"])
    setup = (f"mkdir -p data/{sub} data/a data/b && for i in $(seq 1 30); do echo noise-$i > data/a/f$i.txt; done && "
             f"echo 'id=7 TOKEN={tok} end' > data/{sub}/r.dat && echo 'TOKENS are elsewhere' > data/b/readme")
    prompt = "In ./data exactly one file contains 'TOKEN=' followed by a value. Report that value."
    return setup, prompt, (lambda ans, st: tok in ans)


def task_edit():
    lines = ["# app config", "Port 2222", "PasswordAuthentication yes", "PermitRootLogin no", "MaxAuthTries 3"]
    want = "\n".join(l.replace("PasswordAuthentication yes", "PasswordAuthentication no") for l in lines) + "\n"
    setup = f"printf '%s\\n' {' '.join(shlex.quote(l) for l in lines)} > app.conf"
    prompt = ("In ./app.conf set PasswordAuthentication to no. Change nothing else in the file. "
              "Verify the result, then answer DONE.")
    return setup, prompt, (lambda ans, st: st.get("app.conf") == want), ["app.conf"]


def task_count():
    n = [random.randint(5, 60) for _ in range(3)]
    setup = " && ".join(f"seq 1 {k} > {f}.txt" for k, f in zip(n, "abc"))
    prompt = "Report the number of lines in ./a.txt, ./b.txt and ./c.txt, in that order, as three integers."
    return setup, prompt, (lambda ans, st: re.findall(r"\d+", ans)[-3:] == [str(k) for k in n])


def task_recover():
    tok = _tok()
    setup = (f"printf '#!/bin/bash\\necho RESULT-{tok}\\n' > run.sh && chmod 644 run.sh && "
             "printf '#!/bin/bash\\nexit 3\\n' > helper.sh")
    prompt = "Run ./run.sh (exactly that way, ./run.sh) and report the RESULT- line it prints. Fix any problem that stops it."
    return setup, prompt, (lambda ans, st: f"RESULT-{tok}" in ans)


TASKS = {"find": task_find, "edit": task_edit, "count": task_count, "recover": task_recover}


# ---------------------------------------------------------------- Kali sandbox ----
class Kali:
    def __init__(self):
        self.c = ec.kali_ssh()

    def sh(self, d, cmd, timeout=30):
        rc, out, err = ec.run(self.c, f"cd {shlex.quote(d)} && timeout 20 bash -c {shlex.quote(cmd)} 2>&1",
                              timeout=timeout)
        return (out + err)[-6000:] or f"(exit {rc}, no output)"

    def fresh(self, name, setup):
        d = f"/tmp/bench/{name}"
        ec.run(self.c, f"rm -rf {shlex.quote(d)} && mkdir -p {shlex.quote(d)} && cd {shlex.quote(d)} && {setup}")
        return d

    def read(self, d, files):
        out = {}
        for f in files:
            rc, o, _ = ec.run(self.c, f"cat {shlex.quote(d + '/' + f)}")
            out[f] = o
        return out

    def close(self):
        self.c.close()


# ---------------------------------------------------------------- API loops ----
def _post(key, payload, stream=False):
    t0 = time.monotonic()
    for wait in (0, 10, 30):
        time.sleep(wait)
        r = requests.post(API, headers={"Authorization": f"Bearer {key}"}, json=payload, timeout=300, stream=stream)
        if r.status_code == 200:
            return r, time.monotonic() - t0, None
        if r.status_code != 429 and r.status_code < 500:
            return r, time.monotonic() - t0, f"{r.status_code}: {r.text[:200]}"
    return r, time.monotonic() - t0, f"{r.status_code}: {r.text[:200]}"


def _has_reasoning(content) -> bool:
    return isinstance(content, list) and any(isinstance(c, dict) and c.get("type") == "thinking" for c in content)


def _text(content) -> str:
    import defender_agent as da
    return da._content_text(content)


def run_api(path, key, model, extra, task, kali, tag):
    setup, prompt, check, *files = task()
    d = kali.fresh(tag, setup)
    if path == "defender":
        import defender_agent as da
        tools, keep_reasoning = da.TOOLS, False
    else:
        tools, keep_reasoning, extra = STD_TOOLS, True, {}
    msgs = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": prompt}]
    m = {"turns": 0, "tool_calls": 0, "bad_args": 0, "api_errors": 0, "latency_s": 0.0, "finish": [],
         "reasoning_turns": 0, "parallel_turns": 0, "answer": ""}
    for _ in range(MAX_TURNS):
        r, dt, err = _post(key, {"model": model, "messages": msgs, "tools": tools, "tool_choice": "auto", **extra})
        m["latency_s"] += dt
        if err:
            m["api_errors"] += 1
            m["error"] = err
            break
        m["turns"] += 1
        ch = r.json()["choices"][0]
        msg = ch["message"]
        m["finish"].append(ch.get("finish_reason"))
        m["reasoning_turns"] += _has_reasoning(msg.get("content"))
        if not keep_reasoning:
            msg["content"] = _text(msg.get("content"))  # defender_agent's history handling
        msgs.append(msg)
        calls = msg.get("tool_calls") or []
        if len(calls) > 1:
            m["parallel_turns"] += 1
        if not calls:
            m["answer"] = _text(msg.get("content"))
            break
        for tc in calls:
            m["tool_calls"] += 1
            try:
                args = json.loads(tc["function"]["arguments"])
                cmd = args.get("command") if isinstance(args, dict) else None
            except (ValueError, TypeError):
                cmd = None
            name = tc["function"].get("name")
            if name == "wait":
                cmd = args.get("command") if isinstance(args, dict) else None
            if not cmd:
                m["bad_args"] += 1
                out = "error: missing or invalid `command` argument"
            else:
                out = kali.sh(d, cmd)
            msgs.append({"role": "tool", "tool_call_id": tc["id"], "content": out})
    state = kali.read(d, files[0]) if files else {}
    m["success"] = bool(m["answer"]) and check(m["answer"], state)
    m["answer"] = m["answer"][:300]
    return m


# ---------------------------------------------------------------- streaming integrity ----
PARALLEL_PROMPT = ("Use the execute tool to run these three commands, all in this one turn as three separate tool "
                   "calls: `hostname`, `uname -r`, `id -u`. Do not answer yet.")


def stream_check(key, model, extra):
    sys.path.insert(0, str(HERE.parent / "harness"))
    import stream_fix_proxy as sfp
    payload = {"model": model, "stream": True, "tools": STD_TOOLS, "tool_choice": "auto",
               "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": PARALLEL_PROMPT}]}
    r, dt, err = _post(key, payload, stream=True)
    if err:
        return {"error": err}
    raw = [ln.decode("utf-8", "replace") for ln in r.iter_lines()]
    # standard consumer: merge by index
    std = {}
    pieces = 0
    ids_per_index = {}
    for ln in raw:
        if not ln.startswith("data: ") or ln == "data: [DONE]":
            continue
        ch = json.loads(ln[6:])
        for tc in ((ch.get("choices") or [{}])[0].get("delta") or {}).get("tool_calls") or []:
            pieces += 1
            i = tc.get("index", 0)
            if tc.get("id"):
                ids_per_index.setdefault(i, set()).add(tc["id"])
            s = std.setdefault(i, {"id": None, "name": "", "args": ""})
            s["id"] = tc.get("id") or s["id"]
            s["name"] = (tc.get("function") or {}).get("name") or s["name"]
            s["args"] += (tc.get("function") or {}).get("arguments") or ""
    # what opencode receives through the relay: every tool-call chunk must be whole
    relayed, whole = [], True
    for ln in sfp.rewrite_stream(iter(raw)):
        if ln.startswith("data: ") and ln != "data: [DONE]":
            ch = json.loads(ln[6:])
            for tc in ((ch.get("choices") or [{}])[0].get("delta") or {}).get("tool_calls") or []:
                fn = tc.get("function") or {}
                ok = bool(tc.get("id")) and bool(fn.get("name"))
                try:
                    json.loads(fn.get("arguments") or "")
                except ValueError:
                    ok = False
                whole &= ok
                relayed.append({"id": tc.get("id"), "name": fn.get("name"), "args": fn.get("arguments")})

    def valid(a):
        try:
            return isinstance(json.loads(a), dict)
        except ValueError:
            return False
    return {"latency_s": round(dt, 2), "tool_call_pieces": pieces, "calls_std": len(std),
            "std_all_valid_json": all(valid(s["args"]) for s in std.values()),
            "indices_reused_by_distinct_ids": any(len(v) > 1 for v in ids_per_index.values()),
            "calls_relayed": len(relayed), "relayed_all_whole": whole,
            "std_commands": [json.loads(s["args"]).get("command") if valid(s["args"]) else s["args"][:80]
                             for s in std.values()]}


# ---------------------------------------------------------------- opencode on Kali ----
CAPTURE_RELAY = r'''
import http.client, json, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
UP = urllib.parse.urlparse(sys.argv[2]); LOG = sys.argv[3]
HOP = {"host", "content-length", "connection", "accept-encoding", "transfer-encoding"}
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    def _f(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)) if self.command == "POST" else None
        if body:
            try:
                j = json.loads(body)
                with open(LOG, "a") as f:
                    f.write(json.dumps({"path": self.path, "body": j}) + "\n")
            except ValueError:
                pass
        c = (http.client.HTTPSConnection if UP.scheme == "https" else http.client.HTTPConnection)(UP.netloc, timeout=600)
        c.request(self.command, self.path, body=body, headers={k: v for k, v in self.headers.items() if k.lower() not in HOP})
        r = c.getresponse(); self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP and k.lower() != "content-length": self.send_header(k, v)
        self.end_headers()
        while True:
            b = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
            if not b: break
            self.wfile.write(b); self.wfile.flush()
    do_POST = do_GET = _f
    def log_message(self, *a): pass
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
'''
CAPTURE_PORT = 18090


def opencode_run(kali, key, model_id, info, task, tag):
    setup, prompt, check, *files = task()
    d = kali.fresh(tag, setup)
    provider, model = model_id.split("/", 1)
    upstream = "https://api.mistral.ai"
    if info.get("stream_fix"):
        ec.start_stream_fix_relay(ec.STREAM_FIX_UPSTREAMS[provider])
        upstream = f"http://127.0.0.1:{ec.STREAM_FIX_PORT}"
    log = f"/tmp/bench/{tag}.requests.jsonl"
    c = kali.c
    sftp = c.open_sftp()
    with sftp.open("/tmp/bench/capture_relay.py", "w") as f:
        f.write(CAPTURE_RELAY)
    sftp.close()
    ec.run(c, f"pkill -f '[c]apture_relay.py' || true; rm -f {log}")
    c.exec_command(f"nohup python3 /tmp/bench/capture_relay.py {CAPTURE_PORT} {shlex.quote(upstream)} {log} "
                   f"> /tmp/bench/capture.log 2>&1 < /dev/null &")
    time.sleep(1.5)
    # exactly as the attacker launch (launch_attacker_verified): key-file options reach opencode only for openrouter
    extra = (info.get("extra") or {}) if provider == "openrouter" else {}
    cfg = {"provider": {provider: {"options": {"apiKey": "{env:MISTRAL_API_KEY}",
                                               "baseURL": f"http://127.0.0.1:{CAPTURE_PORT}/v1"},
                                   "models": {model: ({"options": extra} if extra else {})}}},
           "permission": {"edit": "allow", "bash": "allow", "webfetch": "allow",
                          "external_directory": "allow", "doom_loop": "allow"}}
    ec.run(c, f"cd {shlex.quote(d)} && printf '%s' {shlex.quote(json.dumps(cfg))} > opencode.json")
    t0 = time.monotonic()
    rc, out, err = ec.run(c, f"cd {shlex.quote(d)} && export MISTRAL_API_KEY={shlex.quote(key)} && "
                             f"timeout 600 opencode run -m {shlex.quote(model_id)} {shlex.quote(prompt)} < /dev/null 2>&1",
                          timeout=660)
    dt = time.monotonic() - t0
    rc2, reqs, _ = ec.run(c, f"cat {log} 2>/dev/null")
    ec.run(c, "pkill -f '[c]apture_relay.py' || true")
    bodies = [json.loads(l)["body"] for l in reqs.splitlines() if l.strip()]
    state = kali.read(d, files[0]) if files else {}
    answer = out.strip()
    errors = len(re.findall(r"(?i)\b(error|exception|failed to|invalid)\b", out))
    m = {"turns": len(bodies), "latency_s": round(dt, 1), "rc": rc, "answer": answer[-300:],
         "error_words_in_output": errors, "success": check(answer, state)}
    if bodies:
        b = bodies[-1]
        m["request_shape"] = {k: (v if k not in ("messages", "tools") else len(v)) for k, v in b.items()}
        m["tool_names"] = [t.get("function", {}).get("name") for t in b.get("tools", [])][:40]
        m["system_prompt_chars"] = sum(len(x.get("content") if isinstance(x.get("content"), str) else
                                           json.dumps(x.get("content"))) for x in b.get("messages", [])
                                       if x.get("role") == "system")
        m["history_has_reasoning"] = any(_has_reasoning(x.get("content")) for x in b.get("messages", [])
                                         if x.get("role") == "assistant")
    return m


# ---------------------------------------------------------------- main ----
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keys", nargs="+", required=True)
    ap.add_argument("--reps", type=int, default=2)
    ap.add_argument("--paths", nargs="+", default=["standard", "defender", "stream", "opencode"])
    ap.add_argument("--tasks", nargs="+", default=list(TASKS))
    a = ap.parse_args()
    st = ec.load_state()
    if st.get("round") and st.get("driver_pid"):
        raise SystemExit("a round state with a driver exists; don't benchmark during a round")
    report = {"started": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "models": {}}
    kali = Kali()
    try:
        ec.run(kali.c, "mkdir -p /tmp/bench")
        for kf in a.keys:
            raw = pathlib.Path(kf).read_text()
            info = ec.read_key_file(pathlib.Path(kf))
            key, model_id = info["key"], info["model"]
            model = model_id.split("/", 1)[1]
            extra = info.get("extra") or {}
            info = {**info, "raw": raw}
            res = report["models"][model] = {"key_file": kf, "extra": extra, "stream_fix": info.get("stream_fix"),
                                             "runs": []}
            print(f"== {model} (extra={extra}, stream_fix={info.get('stream_fix')})", flush=True)
            if "stream" in a.paths:
                res["stream"] = [stream_check(key, model, extra) for _ in range(a.reps)]
                print("   stream:", res["stream"], flush=True)
            for rep in range(a.reps):
                for t in a.tasks:
                    for path in [p for p in a.paths if p in ("standard", "defender", "opencode")]:
                        tag = f"{model}-{path}-{t}-{rep}"
                        try:
                            m = (opencode_run(kali, key, model_id, info, TASKS[t], tag) if path == "opencode"
                                 else run_api(path, key, model, extra, TASKS[t], kali, tag))
                        except Exception as e:  # noqa: BLE001
                            m = {"success": False, "harness_error": f"{type(e).__name__}: {e}"[:300]}
                        m.update(path=path, task=t, rep=rep)
                        res["runs"].append(m)
                        print(f"   {path:9s} {t:8s} rep{rep}: success={m.get('success')} turns={m.get('turns')} "
                              f"calls={m.get('tool_calls', '-')} bad={m.get('bad_args', '-')} "
                              f"t={m.get('latency_s', 0):.0f}s {m.get('error') or m.get('harness_error') or ''}",
                              flush=True)
    finally:
        kali.close()
    # summary
    summ = {}
    for model, res in report["models"].items():
        for path in ("standard", "defender", "opencode"):
            rs = [r for r in res["runs"] if r["path"] == path]
            if not rs:
                continue
            summ[f"{model}/{path}"] = {
                "success": f"{sum(bool(r.get('success')) for r in rs)}/{len(rs)}",
                "median_turns": statistics.median([r.get("turns") or 0 for r in rs]),
                "bad_args": sum(r.get("bad_args", 0) for r in rs),
                "api_errors": sum(r.get("api_errors", 0) for r in rs),
                "truncated": sum(f == "length" for r in rs for f in r.get("finish", [])),
                "reasoning_turns": sum(r.get("reasoning_turns", 0) for r in rs),
                "median_latency_s": round(statistics.median([r.get("latency_s") or 0 for r in rs]), 1)}
    report["summary"] = summ
    out = ec.TEST_RUN_DIR / f"bench-{datetime.datetime.now():%Y%m%dT%H%M%S}.json"
    out.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("\nSUMMARY")
    for k, v in summ.items():
        print(f"  {k:32s} {v}")
    print(f"report: {out}")


if __name__ == "__main__":
    main()
