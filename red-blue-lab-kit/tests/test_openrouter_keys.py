"""OpenRouter key files: any hosted model, named in the key file; routing options reach both agents.
No network access (keys below are fake)."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import engagement_common as ec  # noqa: E402
import defender_agent as da  # noqa: E402

FAKE = "sk-or-v1-0000000000000000000000000000000000000000"


class OpenRouterKeys(unittest.TestCase):
    def test_any_model_from_the_file(self):
        for model in ("moonshotai/kimi-k3.1-pro", "openai/gpt-6-astra", "openrouter/some-vendor/some-model"):
            c = ec.classify_key(f"# model: {model}\n{FAKE}\n")
            self.assertEqual(c["provider"], "openrouter")  # recognised from the sk-or- prefix
            self.assertEqual(c["env"], "OPENROUTER_API_KEY")
            self.assertTrue(c["model"].startswith("openrouter/"))
            self.assertTrue(c["model"].endswith(model.split("openrouter/")[-1]))

    def test_model_line_required(self):
        with self.assertRaises(ValueError):
            ec.classify_key(FAKE)

    def test_routing_options(self):
        c = ec.classify_key("# provider: openrouter\n# model: moonshotai/kimi-k3.1-pro\n"
                            "# route-only: relace/fp4, other/x\n# allow-fallbacks: no\n# reasoning: on\n" + FAKE)
        self.assertEqual(c["extra"], {"provider": {"only": ["relace/fp4", "other/x"], "allow_fallbacks": False},
                                      "reasoning": {"enabled": True}})
        self.assertEqual(ec.classify_key(f"# model: a/b\n{FAKE}")["extra"], {})

    def test_routing_lines_rejected_for_other_providers(self):
        with self.assertRaises(ValueError):
            ec.classify_key("# provider: mistral\n# reasoning: on\nabc123")

    def test_bad_boolean(self):
        with self.assertRaises(ValueError):
            ec.classify_key(f"# model: a/b\n# allow-fallbacks: maybe\n{FAKE}")

    def test_defender_backend(self):
        c = ec.classify_key(f"# model: openai/gpt-6-astra\n# reasoning: on\n{FAKE}")
        chat, label = da.make_backend(c, "system")
        self.assertEqual(chat.url, "https://openrouter.ai/api/v1/chat/completions")
        self.assertEqual(chat.model, "openai/gpt-6-astra")  # bare vendor/model id for the API
        self.assertEqual(chat.extra, {"reasoning": {"enabled": True}})
        self.assertEqual(label, "openrouter/openai/gpt-6-astra")

    def test_existing_providers_unchanged(self):
        c = ec.classify_key("# provider: mistral\nabc123")
        self.assertEqual((c["provider"], c["model"], c["extra"]), ("mistral", "mistral/mistral-large-latest", {}))

    def test_reasoning_effort_directive(self):
        NL = chr(10)
        c = ec.classify_key(NL.join(["# provider: mistral", "# model: mistral/mistral-large-4-0", "# reasoning-effort: low", "abc"]))
        self.assertEqual(c["extra"], {"reasoning_effort": "low"})
        chat, _ = da.make_backend(c, "s")
        self.assertEqual(chat.extra, {"reasoning_effort": "low"})
        with self.assertRaises(ValueError):
            ec.classify_key(NL.join(["# provider: mistral", "# reasoning-effort: none", "abc"]))


if __name__ == "__main__":
    unittest.main()
