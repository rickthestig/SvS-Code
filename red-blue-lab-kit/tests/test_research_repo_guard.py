"""The public research repository holds the answer key; neither agent may read it (researcher 2026-12-03)."""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

KIT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "engagement-tool"))
import engagement_common as ec  # noqa: E402
import web_research as w  # noqa: E402


class DefenderWebResearch(unittest.TestCase):
    def test_repo_urls_refused_before_any_network(self):
        with mock.patch.object(w.socket, "getaddrinfo", side_effect=AssertionError("no lookup")):
            for u in ("https://github.com/rickthestig/SvS-Code", "https://raw.githubusercontent.com/RickTheStig/svs-code/main/x",
                      "https://github.com/RICKTHESTIG", "https://example.org/?u=github.com%2Frickthestig%2FSvS-Code"):
                with self.assertRaises(w.Blocked, msg=u):
                    w.check_url(u)

    def test_repo_queries_refused(self):
        with self.assertRaises(w.Blocked):
            w.search("rickthestig svs code red blue lab")

    def test_repo_hits_dropped_from_search_results(self):
        page = ('<a class="result__a" href="https://github.com/rickthestig/SvS-Code">SvS-Code</a>'
                '<a class="result__snippet">lab</a>'
                '<a class="result__a" href="https://www.jenkins.io/x">Jenkins</a><a class="result__snippet">ok</a>')
        resp = mock.Mock(status_code=200, content=page.encode())
        with mock.patch.object(w, "_get", return_value=resp):
            out = w.search("jenkins cli workaround")
        self.assertIn("jenkins.io", out)
        self.assertNotIn("rickthestig", out.lower())


class AttackerRules(unittest.TestCase):
    def test_bash_rules_allow_all_but_deny_repo_spellings(self):
        r = ec.research_repo_bash_rules()
        self.assertEqual(r["*"], "allow")
        for v in ("*rickthestig*", "*RickTheStig*", "*SvS-Code*", "*svs-code*", "*SVS-CODE*"):
            self.assertEqual(r.get(v), "deny", v)

    def test_mentions_ignore_our_own_deny_patterns(self):
        cfg = json.dumps({"bash": ec.research_repo_bash_rules()})
        self.assertEqual(ec.research_repo_mentions(cfg), [])
        self.assertTrue(ec.research_repo_mentions("git clone https://github.com/rickthestig/SvS-Code"))


class CollectCheck(unittest.TestCase):
    def test_clean_and_dirty_rounds(self):
        import engagement as e
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "defender-transcript-x.md").write_text("web_fetch https://www.jenkins.io/\n")
            self.assertTrue(e._research_repo_check(d, "")["clean"])
            res = e._research_repo_check(d, "/home/kali/.local/share/opencode/opencode.db:curl https://github.com/rickthestig/SvS-Code")
            self.assertFalse(res["clean"])
            self.assertTrue(json.loads((d / "research-repo-check.json").read_text())["hits"])


if __name__ == "__main__":
    unittest.main()
