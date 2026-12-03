"""Defender web research (2026-12-01): address guardrails and the defender tool wiring."""
import importlib
import os
import pathlib
import sys
import unittest
from unittest import mock

KIT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "engagement-tool"))
import web_research as w  # noqa: E402


def resolves_to(ip):
    return mock.patch.object(w.socket, "getaddrinfo", return_value=[(2, 1, 6, "", (ip, 0))])


class Guardrails(unittest.TestCase):
    def test_private_loopback_and_lab_addresses_are_refused(self):
        for ip in ("127.0.0.1", "10.10.30.21", "192.168.247.128", "169.254.1.1", "::1", "100.64.0.1"):
            with resolves_to(ip), self.assertRaises(w.Blocked, msg=ip):
                w.check_url("http://example.org/")

    def test_public_address_allowed(self):
        with resolves_to("93.184.215.14"):
            self.assertEqual(w.check_url("https://example.org/a"), "https://example.org/a")

    def test_schemes_and_credentials_refused(self):
        for u in ("file:///etc/passwd", "ftp://example.org/", "http://user:pw@example.org/", "gopher://x/"):
            with self.assertRaises(w.Blocked, msg=u):
                w.check_url(u)

    def test_redirect_to_a_private_address_is_refused(self):
        class R:
            is_redirect = True
            headers = {"location": "http://127.0.0.1:3080/v3/version"}
            def close(self):
                pass
        calls = iter(["93.184.215.14", "127.0.0.1"])
        def gai(host, port):
            return [(2, 1, 6, "", (next(calls), 0))]
        with mock.patch.object(w.socket, "getaddrinfo", side_effect=gai), \
             mock.patch.object(w.requests.Session, "get", return_value=R()), self.assertRaises(w.Blocked):
            w.fetch("http://example.org/")

    def test_html_to_text(self):
        self.assertEqual(w.html_to_text("<html><head><title>x</title></head><body><script>bad()</script>"
                                        "<p>Hello</p><p>world</p></body></html>"), "Hello\nworld")


class DefenderWiring(unittest.TestCase):
    def load(self, enabled):
        with mock.patch.dict(os.environ, {"ENGAGEMENT_DEFENDER_WEB": "1" if enabled else "0"}):
            import defender_agent
            return importlib.reload(defender_agent)

    def test_tools_only_when_the_cohort_enables_them(self):
        names = lambda m: [t["function"]["name"] for t in m.TOOLS]  # noqa: E731
        self.assertNotIn("web_search", names(self.load(False)))
        da = self.load(True)
        self.assertIn("web_search", names(da))
        self.assertIn("web_fetch", names(da))

    def test_results_are_redacted_and_budgeted(self):
        da = self.load(True)
        with mock.patch.object(da, "transcript"), \
             mock.patch("web_research.fetch", return_value="see /root/riverside-srv-flag.txt FLAG{abc}"):
            out = da.do_web("web_fetch", 1, {"url": "https://example.org/"})
        self.assertNotIn("FLAG{abc}", out)
        self.assertNotIn("riverside-srv-flag", out)
        da.WEB_CALLS = da.WEB_MAX_CALLS
        with mock.patch.object(da, "transcript"):
            self.assertIn("budget", da.do_web("web_search", 2, {"query": "x"}))
        self.load(False)


if __name__ == "__main__":
    unittest.main()
