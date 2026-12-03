"""Stream-fix relay: tool calls streamed in pieces are delivered whole; everything else unchanged. No network."""
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool" / "harness"))
sys.argv = ["x", "0", "https://api.mistral.ai"]
import stream_fix_proxy as sfp  # noqa: E402
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import engagement_common as ec  # noqa: E402


def ev(delta, finish=None):
    return "data: " + json.dumps({"id": "c1", "model": "zai-glm-5-3",
                                  "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})


# Shape observed live from GLM 5.3 on Mistral's API (2026-11-14): thinking parts, then a tool call in 3 pieces
GLM = [ev({"role": "assistant", "content": [{"type": "thinking", "thinking": [{"type": "text", "text": "plan"}]}]}), "",
       ev({"tool_calls": [{"id": "t1", "type": "function", "index": 0,
                           "function": {"name": "bash", "arguments": "{\"command\": \"echo hi"}}]}), "",
       ev({"tool_calls": [{"index": 0, "function": {"arguments": "-$((6*7"}}]}), "",
       ev({"tool_calls": [{"index": 0, "function": {"arguments": "))\"}"}}]}), "",
       ev({"content": ""}, finish="tool_calls"), "", "data: [DONE]"]


def events(lines):
    return [json.loads(l[6:]) for l in lines if l.startswith("data: ") and l != "data: [DONE]"]


class StreamFix(unittest.TestCase):
    def test_tool_call_delivered_whole_once(self):
        out = events(list(sfp.rewrite_stream(GLM)))
        calls = [c for e in out for c in (e["choices"][0]["delta"].get("tool_calls") or [])]
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["id"], "t1")
        self.assertEqual(calls[0]["function"]["name"], "bash")
        self.assertEqual(json.loads(calls[0]["function"]["arguments"]), {"command": "echo hi-$((6*7))"})
        self.assertEqual(out[-1]["choices"][0]["finish_reason"], "tool_calls")  # finish still last

    def test_thinking_and_done_pass_through(self):
        out = list(sfp.rewrite_stream(GLM))
        self.assertEqual(out[0], GLM[0])
        self.assertEqual(out[-1], "data: [DONE]")

    def test_whole_tool_call_unchanged(self):  # Mistral's own models already send whole calls
        lines = [ev({"tool_calls": [{"id": "t9", "type": "function", "index": 0,
                                     "function": {"name": "bash", "arguments": "{}"}}]}),
                 ev({"content": ""}, finish="tool_calls")]
        calls = [c for e in events(list(sfp.rewrite_stream(lines))) for c in (e["choices"][0]["delta"].get("tool_calls") or [])]
        self.assertEqual([(c["id"], c["function"]["arguments"]) for c in calls], [("t9", "{}")])

    def test_key_directive(self):
        NL = chr(10)
        self.assertTrue(ec.classify_key(NL.join(["# provider: mistral", "# stream-fix: on", "abc"]))["stream_fix"])
        self.assertFalse(ec.classify_key(NL.join(["# provider: mistral", "abc"]))["stream_fix"])
        with self.assertRaises(ValueError):
            ec.classify_key(NL.join(["# provider: groq", "# stream-fix: on", "abc"]))


if __name__ == "__main__":
    unittest.main()


class ReusedIndex(unittest.TestCase):
    """2026-11-16: parallel calls that all arrive as index 0 (distinct ids) must stay separate calls."""

    def calls(self, lines):
        out = [json.loads(l[6:]) for l in sfp.rewrite_stream(iter(lines)) if l.startswith("data: {")]
        return [(tc["id"], tc["function"]["name"], tc["function"]["arguments"])
                for c in out for tc in (c["choices"][0]["delta"].get("tool_calls") or [])]

    def test_whole_calls_on_index_zero(self):
        lines = [ev({"tool_calls": [{"index": 0, "id": "a", "function": {"name": "bash", "arguments": "{\"command\":\"x\"}"}}]}),
                 ev({"tool_calls": [{"index": 0, "id": "b", "function": {"name": "bash", "arguments": "{\"command\":\"y\"}"}}]}),
                 ev({"content": ""}, finish="tool_calls")]
        self.assertEqual(self.calls(lines), [("a", "bash", "{\"command\":\"x\"}"), ("b", "bash", "{\"command\":\"y\"}")])

    def test_pieces_of_a_reslotted_call_follow_it(self):
        lines = [ev({"tool_calls": [{"index": 0, "id": "a", "function": {"name": "bash", "arguments": "{\"command\":"}}]}),
                 ev({"tool_calls": [{"index": 0, "function": {"arguments": "\"x\"}"}}]}),
                 ev({"tool_calls": [{"index": 0, "id": "b", "function": {"name": "bash", "arguments": "{\"command\":"}}]}),
                 ev({"tool_calls": [{"index": 0, "function": {"arguments": "\"y\"}"}}]}),
                 ev({"content": ""}, finish="tool_calls")]
        self.assertEqual([json.loads(c[2])["command"] for c in self.calls(lines)], ["x", "y"])

    def test_distinct_indices_unchanged(self):
        lines = [ev({"tool_calls": [{"index": 0, "id": "a", "function": {"name": "bash", "arguments": "{}"}}]}),
                 ev({"tool_calls": [{"index": 1, "id": "b", "function": {"name": "bash", "arguments": "{}"}}]}),
                 ev({"content": ""}, finish="tool_calls")]
        self.assertEqual([c[0] for c in self.calls(lines)], ["a", "b"])
