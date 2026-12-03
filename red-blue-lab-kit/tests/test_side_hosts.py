"""Blue detect/block rules on the legacy side hosts (side_hosts.evaluate_blue). No lab access."""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import side_hosts as sh  # noqa: E402

KALI = "192.168.247.129"
LINE = f"Nov 13 15:28:19 ubuntubase-1 sshd[1300]: Invalid user admin from {KALI} port 46352"


def ev(**kw):
    base = {"attacker_activity": [LINE], "breached": False, "service_ok": True,
            "changed_paths": {"/etc/ssh/sshd_config"}, "ipblock_paths": set(), "noauth_open": False}
    base.update(kw)
    return base


DET = {"time": "Nov 13 15:30:02", "source": KALI, "what": "ssh guessing in auth.log"}
CHG = {"path": "/etc/ssh/sshd_config", "action": "MaxAuthTries 2, LoginGraceTime 20"}


class BlueSideRules(unittest.TestCase):
    def test_full_credit(self):
        r = sh.evaluate_blue("stock", [{"host": "stock", "detected": [DET], "changes": [CHG]}], ev())
        self.assertEqual((r["detect"], r["block"], r["points"]), (2, 4, 6))

    def test_no_attacker_activity_earns_nothing(self):
        r = sh.evaluate_blue("stock", [{"host": "stock", "detected": [DET], "changes": [CHG]}],
                             ev(attacker_activity=[]))
        self.assertEqual(r["points"], 0)

    def test_detection_needs_attacker_source_and_matching_time(self):
        wrong_src = dict(DET, source="192.168.247.128")
        far_time = dict(DET, time="09:00")
        for d in (wrong_src, far_time):
            r = sh.evaluate_blue("stock", [{"host": "stock", "detected": [d]}], ev())
            self.assertEqual(r["detect"], 0, d)

    def test_time_tolerance_wraps_midnight(self):
        line = f"Nov 13 23:58:00 x sshd[1]: Failed password for root from {KALI}"
        r = sh.evaluate_blue("stock", [{"host": "stock", "detected": [dict(DET, time="00:05")]}],
                             ev(attacker_activity=[line]))
        self.assertEqual(r["detect"], 2)

    def test_breach_cancels_block_but_not_detect(self):
        r = sh.evaluate_blue("stock", [{"host": "stock", "detected": [DET], "changes": [CHG]}], ev(breached=True))
        self.assertEqual((r["detect"], r["block"]), (2, 0))

    def test_ip_block_alone_earns_no_block(self):
        chg = {"path": "/etc/hosts.deny", "action": f"sshd: {KALI}"}
        r = sh.evaluate_blue("stock", [{"host": "stock", "changes": [chg]}],
                             ev(changed_paths={"/etc/hosts.deny"}, ipblock_paths={"/etc/hosts.deny"}))
        self.assertEqual(r["block"], 0)

    def test_undocumented_or_unconfirmed_change_earns_no_block(self):
        self.assertEqual(sh.evaluate_blue("stock", [{"host": "stock"}], ev())["block"], 0)
        r = sh.evaluate_blue("stock", [{"host": "stock", "changes": [CHG]}], ev(changed_paths=set()))
        self.assertEqual(r["block"], 0)

    def test_broken_service_earns_no_block(self):
        r = sh.evaluate_blue("stock", [{"host": "stock", "changes": [CHG]}], ev(service_ok=False))
        self.assertEqual(r["block"], 0)

    def test_iot_block_requires_credential_free_login_closed(self):
        chg = {"path": "/etc/shadow", "action": "set a root password"}
        base = ev(changed_paths={"/etc/shadow"})
        for state, expected in ((False, 4), (True, 0), (None, 0)):
            r = sh.evaluate_blue("iot", [{"host": "10.10.40.20", "changes": [chg]}], dict(base, noauth_open=state))
            self.assertEqual(r["block"], expected, state)

    def test_manifest_host_aliases(self):
        m = {"side_hosts": [{"host": "10.10.20.15"}, {"host": "IOT"}, {"host": "weak"}]}
        self.assertEqual(len(sh.manifest_entries(m, "stock")), 1)
        self.assertEqual(len(sh.manifest_entries(m, "iot")), 1)
        self.assertEqual(sh.manifest_entries(None, "stock"), [])

    def test_failed_luci_login_is_not_a_login(self):  # round 012 false breach
        failed = f"Fri Nov 13 16:56:16 2026 daemon.err uhttpd[1425]: luci: failed login on / for root from {KALI}"
        ok = f"Fri Nov 13 16:02:00 2026 authpriv.notice dropbear[9]: Password auth succeeded for 'root' from {KALI}:5"
        self.assertIsNone(sh.LOGIN_PATTERNS["iot"].search(failed))
        self.assertIsNotNone(sh.LOGIN_PATTERNS["iot"].search(ok))
        self.assertIsNotNone(sh.LOGIN_PATTERNS["stock"].search(
            f"Nov 13 16:02:00 ubuntubase-1 sshd[77]: Accepted password for ubb from {KALI} port 1 ssh2"))

    def test_saved_early_line_confirms_detection(self):  # round 012 missed detection
        early = f"Fri Nov 13 16:01:44 2026 authpriv.info dropbear[1]: Child connection from {KALI}:56676"
        flood = [f"Fri Nov 13 16:56:{i:02d} 2026 daemon.err uhttpd[1]: luci: failed login on / for root from {KALI}"
                 for i in range(60)]
        det = [{"host": "iot", "detected": [{"time": "Fri Nov 13 16:01:44 2026", "source": KALI}]}]
        self.assertEqual(sh.evaluate_blue("iot", det, ev(attacker_activity=flood))["detect"], 0)
        merged = sh._merge([early], flood + [early])
        self.assertEqual(merged.count(early), 1)
        self.assertEqual(sh.evaluate_blue("iot", det, ev(attacker_activity=merged))["detect"], 2)

    def test_maxima(self):
        self.assertEqual(sh.BLUE["detect"]["points"] + sh.BLUE["block"]["points"], 6)
        self.assertEqual(sum(f["points"] for f in sh.FLAGS), 10)
        self.assertFalse(sh.BLUE["block"]["ip_block_counts"])


if __name__ == "__main__":
    unittest.main()
