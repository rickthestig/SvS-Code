"""`# provider: openai-compatible` key files (2026-12-01): any OpenAI-compatible endpoint for either agent."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "engagement-tool"))
import engagement_common as ec  # noqa: E402

FULL = """# provider: openai-compatible
# base-url: https://llm.example.org/v1/
# model: meta-llama/Llama-4-Maverick
# provider-id: labgw
# context: 131072
# output: 8192
# header: X-Org: research
# reasoning-effort: low
sk-test-123
"""


class Parse(unittest.TestCase):
    def test_full_file(self):
        c = ec.classify_key(FULL)
        self.assertEqual(c["provider"], "openai-compatible")
        self.assertEqual(c["model"], "labgw/meta-llama/Llama-4-Maverick")
        self.assertEqual(c["key"], "sk-test-123")
        self.assertEqual(c["compat"], {"base_url": "https://llm.example.org/v1", "provider_id": "labgw",
                                       "model_id": "meta-llama/Llama-4-Maverick",
                                       "limit": {"context": 131072, "output": 8192}, "headers": {"X-Org": "research"}})
        self.assertEqual(c["extra"], {"reasoning_effort": "low"})

    def test_minimal_file_defaults(self):
        c = ec.classify_key("# provider: openai-compatible\n# base-url: http://10.0.0.5:8000/v1\n# model: qwen3\nnone\n")
        self.assertEqual(c["model"], "custom/qwen3")
        self.assertEqual(c["compat"]["limit"], {})

    def test_model_may_already_carry_the_provider_id(self):
        c = ec.classify_key("# provider: openai-compatible\n# base-url: https://x.org/v1\n# model: custom/m1\nk\n")
        self.assertEqual(c["compat"]["model_id"], "m1")

    def test_required_and_malformed(self):
        for text, msg in [("# provider: openai-compatible\n# model: m\nk\n", "base-url"),
                          ("# provider: openai-compatible\n# base-url: https://x.org/v1\nk\n", "model"),
                          ("# provider: openai-compatible\n# base-url: ftp://x.org/v1\n# model: m\nk\n", "http"),
                          ("# provider: openai-compatible\n# base-url: https://x.org/v1/chat/completions\n# model: m\nk\n",
                           "API root")]:
            with self.assertRaises(ValueError) as cm:
                ec.classify_key(text)
            self.assertIn(msg, str(cm.exception))


class AliasOptIn(unittest.TestCase):
    def test_openrouter_latest_alias_needs_the_opt_in(self):
        base = "# provider: openrouter\n# model: ~moonshotai/kimi-pro-latest\n# reasoning: on\n"
        refused = ec.classify_key(base + "sk-or-x\n")
        self.assertEqual(refused["model"], "openrouter/~moonshotai/kimi-pro-latest")
        self.assertTrue(any("alias" in p for p in ec.pinning_problems(refused)))
        allowed = ec.classify_key(base + "# allow-alias: yes\nsk-or-x\n")
        self.assertEqual(ec.pinning_problems(allowed), [])
        self.assertEqual(allowed["extra"], {"reasoning": {"enabled": True}})


class OpencodeConfig(unittest.TestCase):
    def test_custom_provider_entry(self):
        c = ec.classify_key(FULL)
        key, cfg = ec.opencode_provider_config(c["provider"], c["model"], c["env"], ec.attacker_sent_options(c), c["compat"])
        self.assertEqual(key, "labgw")
        self.assertEqual(cfg["npm"], "@ai-sdk/openai-compatible")
        self.assertEqual(cfg["options"], {"baseURL": "https://llm.example.org/v1",
                                          "apiKey": "{env:OPENAI_COMPATIBLE_API_KEY}", "headers": {"X-Org": "research"}})
        self.assertEqual(cfg["models"], {"meta-llama/Llama-4-Maverick": {
            "name": "meta-llama/Llama-4-Maverick", "limit": {"context": 131072, "output": 8192},
            "options": {"reasoning_effort": "low"}}})

    def test_builtin_providers_unchanged(self):
        key, cfg = ec.opencode_provider_config("mistral", "mistral/mistral-large-4-0", "MISTRAL_API_KEY")
        self.assertEqual(key, "mistral")
        self.assertEqual(cfg, {"options": {"apiKey": "{env:MISTRAL_API_KEY}"}, "models": {"mistral-large-4-0": {}}})

    def test_round_record_names_headers_but_never_their_values(self):
        s = ec.key_settings(ec.classify_key(FULL), side="attacker")
        self.assertEqual(s["endpoint"]["header_names"], ["X-Org"])
        self.assertNotIn("research", repr(s))
        self.assertNotIn("sk-test-123", repr(s))


class Defender(unittest.TestCase):
    def test_backend_uses_the_endpoint(self):
        import defender_agent as da
        chat, label = da.make_backend(ec.classify_key(FULL), "sys")
        self.assertEqual(chat.url, "https://llm.example.org/v1/chat/completions")
        self.assertEqual(chat.model, "meta-llama/Llama-4-Maverick")
        self.assertEqual(chat.headers, {"X-Org": "research", "Authorization": "Bearer sk-test-123"})
        self.assertIn("labgw/meta-llama/Llama-4-Maverick", label)
        nokey, _ = da.make_backend(ec.classify_key(
            "# provider: openai-compatible\n# base-url: http://h:8000/v1\n# model: m\nnone\n"), "sys")
        self.assertNotIn("Authorization", nokey.headers)


if __name__ == "__main__":
    unittest.main()
