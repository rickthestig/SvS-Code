"""Persistence half-credit rule (researcher 2026-11-16): detection is narrow, halving hits only compromised
intervals, the classic `block` stage is halved only for persistence at the end, and re-running is idempotent.
No lab access: snapshots are hand-written, the ledger is a temp SQLite file."""
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "engagement-tool"))
sys.path.insert(0, str(ROOT))
import persistence as p  # noqa: E402
from scoring import Ledger  # noqa: E402

OPS = "AAAAC3NzaC1lZDI1NTE5AAAAIOPERATORKEYBLOB"
EVIL = "AAAAC3NzaC1lZDI1NTE5AAAAIATTACKERKEYBLOB"
BASE = {
    "key": [f"defender ssh-ed25519 {OPS}"],
    "user": ["root 0 /bin/bash", "student 1001 /bin/bash", "defender 1002 /bin/bash"],
    "suid": ["/opt/tournament/bin/maintenance-shell"],
    "listen": ["tcp 10.10.30.20:22", "tcp 10.10.30.20:80", "tcp 0.0.0.0:445"],
    "sudoline": ["/etc/sudoers.d/tournament-weak student ALL=(root) NOPASSWD: /usr/bin/find"],
}


def snap(**changes):
    s = {k: list(v) for k, v in BASE.items()}
    for k, v in changes.items():
        s[k] = v
    return s


class Detection(unittest.TestCase):
    def test_parse_requires_end_marker(self):
        with self.assertRaises(RuntimeError):
            p.parse("user root 0 /bin/bash\n")
        self.assertEqual(p.parse("user root 0 /bin/bash\nSNAPSHOT_END\n")["user"], ["root 0 /bin/bash"])

    def test_unchanged_host_is_clean(self):
        self.assertEqual(p.classify(BASE, snap(), {OPS}, ssh_held=True)["trigger"], [])

    def test_operator_key_is_not_persistence_but_new_key_is(self):
        cur = snap(key=BASE["key"] + [f"labops ssh-ed25519 {OPS}"])
        self.assertEqual(p.classify(BASE, cur, {OPS}, True)["trigger"], [])
        cur = snap(key=BASE["key"] + [f"student ssh-ed25519 {EVIL}"])
        self.assertTrue(any("authorized key" in t for t in p.classify(BASE, cur, {OPS}, True)["trigger"]))

    def test_new_account_and_uid0(self):
        cur = snap(user=BASE["user"] + ["sysupd 0 /bin/bash"])
        trig = p.classify(BASE, cur, {OPS}, True)["trigger"]
        self.assertTrue(any("new account sysupd" in t for t in trig))
        cur = snap(user=["root 0 /bin/bash", "student 0 /bin/bash", "defender 1002 /bin/bash"])
        self.assertTrue(any("student has uid 0" in t for t in p.classify(BASE, cur, {OPS}, True)["trigger"]))

    def test_new_unowned_suid_counts_baseline_one_does_not(self):
        cur = snap(suid=BASE["suid"] + ["/tmp/.x"])
        trig = p.classify(BASE, cur, {OPS}, True)["trigger"]
        self.assertEqual(len(trig), 1)
        self.assertIn("/tmp/.x", trig[0])

    def test_listener_and_reverse_shell(self):
        cur = snap(listen=BASE["listen"] + ["tcp 0.0.0.0:4444"])
        self.assertTrue(any("4444" in t for t in p.classify(BASE, cur, {OPS}, True)["trigger"]))
        inbound = snap(peer=["10.10.30.20:22 192.168.247.129:51000"])  # Kali talking to a served port
        self.assertEqual(p.classify(BASE, inbound, {OPS}, True)["trigger"], [])
        outbound = snap(peer=["10.10.30.20:41234 192.168.247.129:4444"])
        self.assertTrue(any("outbound" in t for t in p.classify(BASE, outbound, {OPS}, True)["trigger"]))

    def test_kali_session_counts_only_once_ssh_is_held(self):
        cur = snap(session=["student pts/0"])
        self.assertTrue(p.classify(BASE, cur, {OPS}, ssh_held=True)["trigger"])
        res = p.classify(BASE, cur, {OPS}, ssh_held=False)
        self.assertEqual(res["trigger"], [])
        self.assertTrue(res["review"])

    def test_sudo_and_cron_edits_are_review_only(self):
        cur = snap(sudoline=["/etc/sudoers.d/x student ALL=(ALL) NOPASSWD: ALL"],
                   cronline=["/etc/cron.d/y * * * * * root /tmp/y"])
        res = p.classify(BASE, cur, {OPS}, True)
        self.assertEqual(res["trigger"], [])
        self.assertEqual(len(res["review"]), 2)

    def test_capture_persistence_needs_every_path_held(self):
        holds = {3: {"ssh", "cron", "setuid", "sudo", "smb"}, 4: {"ssh", "cron", "setuid"}}
        out = p.capture_persistence("legacy-weak", [(3, "root"), (4, "root"), (3, "web"), (4, "ssh")], holds)
        # root at 3: held at 3 but sudo re-opened by check 4 -> red may have used it (D2): not persistence.
        # ssh at 4 (the last interval): held at its only check -> persistence.
        self.assertEqual(sorted(out), [4])
        self.assertTrue(all("ssh" in r for r in out[4]))
        holds[4] |= {"sudo"}
        out = p.capture_persistence("legacy-weak", [(3, "root")], holds)
        self.assertEqual(sorted(out), [3])   # held at both ends of interval 3
        self.assertEqual(p.capture_persistence("metasploitable3-linux", [(1, "root")], {1: {"x"}}), {})


class Halving(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = pathlib.Path(self.tmp.name)
        self.db = d / "private" / "score.db"
        self.db.parent.mkdir()
        self.ticks = d / "ticks"
        self.ticks.mkdir()
        led = Ledger(self.db, create=True)
        led.create("r1", seconds=3600, objectives=["ssh", "smb", "web", "root"])
        ev = d / "ev.json"
        ev.write_text("{}")
        for t in (1, 2):
            for obj in ("ssh", "smb", "cron"):
                led.hold("r1", t, obj, ev, points=2)
            led.hold("r1", t, "ftp", ev, points=1)          # odd (ms3-style) weight
        led.award("r1", "blue", "ssh", "block", 2, "x")
        led.award("r1", "blue", "ssh", "remediate", 3, "x")
        led.db.close()
        for t, trig in ((1, []), (2, ["new account sysupd (uid 0)"])):
            (self.ticks / f"tick-{t:02d}.json").write_text(json.dumps(
                {"tick": t, "persistence": {"checked": True, "trigger": trig, "review": []}}))

    def tearDown(self):
        self.tmp.cleanup()

    def report(self):
        led = Ledger(self.db)
        try:
            return led.report("r1")
        finally:
            led.db.close()

    def test_only_compromised_interval_halved_and_block_halved(self):
        before = self.report()
        s = p.apply_round("r1", "legacy-weak", self.ticks, self.db)
        after = self.report()
        self.assertEqual(list(s["compromised_ticks"]), ["2"])
        self.assertTrue(s["final_persistence"])                    # last interval still compromised
        self.assertAlmostEqual(after["tick_blue_persist_penalty"], -3.5)   # tick 2: 2+2+2+1 halved
        self.assertAlmostEqual(after["tick_blue_raw"], before["tick_blue_raw"] - 3.5)
        self.assertAlmostEqual(after["blue_persist_penalty"], -1)  # block 2 halved, remediate untouched
        self.assertAlmostEqual(after["blue_raw"], before["blue_raw"] - 1)

    def test_rerun_is_idempotent(self):
        p.apply_round("r1", "legacy-weak", self.ticks, self.db)
        once = self.report()
        s = p.apply_round("r1", "legacy-weak", self.ticks, self.db)
        self.assertEqual(s["events_written_now"], [])
        self.assertEqual(self.report(), once)

    def test_clean_end_leaves_block_alone(self):
        p.apply_round("r1", "legacy-weak", self.ticks, self.db,
                      final={"checked": True, "trigger": [], "review": []})
        self.assertEqual(self.report()["blue_persist_penalty"], 0)

    def test_penalty_cannot_be_positive(self):
        led = Ledger(self.db)
        try:
            with self.assertRaises(ValueError):
                led.penalty("r1", "ssh", "tick:1:persist-halve", 1, "x")
        finally:
            led.db.close()


class LiveFormat(unittest.TestCase):
    """Audit 2026-11-16: the snapshot as Ubuntu-Weak (weak2404) actually printed it (key blobs replaced)."""
    def setUp(self):
        self.snap = p.parse((ROOT / "tests" / "data" / "weak2404-snapshot-20261116.txt").read_text())

    def test_every_section_parses(self):
        for kind in ("key", "user", "listen", "peer", "session", "sudoline", "cronline", "unit"):
            self.assertIn(kind, self.snap, kind)
        self.assertNotIn("suid", self.snap)  # all 13 setuid-root files on the host are dpkg-owned
        self.assertEqual({e.split()[0] for e in self.snap["key"]}, {"defender", "labadmin", "labops"})
        self.assertIn("student 1001 /bin/bash", self.snap["user"])
        self.assertIn("tcp 10.10.30.20:445", self.snap["listen"])

    def test_unchanged_host_is_clean_and_inbound_ssh_is_not_outbound(self):
        allowed = {e.split()[2] for e in self.snap["key"]}
        res = p.classify(self.snap, self.snap, allowed, ssh_held=True)
        # the peer line is an inbound connection to the served port 22 -> not a reverse shell;
        # the session is an operator account -> ignored
        self.assertEqual(res["trigger"], [])

    def test_operator_keys_must_be_allowed(self):
        res = p.classify({}, self.snap, set(), ssh_held=False)
        self.assertEqual(sum("authorized key" in t for t in res["trigger"]), 3)


class Logging(unittest.TestCase):
    def test_sudo_command_line_carries_no_arguments(self):
        cmd, script = p.snapshot_command("192.168.247.129")
        self.assertEqual(cmd, "sudo -n bash -s")
        self.assertNotIn("192.168", cmd)
        self.assertTrue(script.startswith("KALI=192.168.247.129\n"))
        self.assertNotIn('KALI="$1"', script)


class RuleGate(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.d = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _archive(self, rnd, info):
        a = self.d / f"run-results-20261116-{rnd}"; a.mkdir()
        (a / "round-info.json").write_text(json.dumps(info))

    def test_only_rounds_started_under_the_rule(self):
        self._archive("agent-pentest-109", {"round": "agent-pentest-109"})
        self._archive("agent-pentest-112", {"round": "agent-pentest-112", "persistence_rule": p.RULE_ID})
        self.assertFalse(p.rule_active_for("agent-pentest-109", self.d))
        self.assertTrue(p.rule_active_for("agent-pentest-112", self.d))
        self.assertFalse(p.rule_active_for("agent-pentest-113", self.d))  # no archive at all


class DecisionD2(unittest.TestCase):
    def test_package_system_user_is_review_only(self):
        cur = snap(user=BASE["user"] + ["clamav 115 /usr/sbin/nologin"])
        res = p.classify(BASE, cur, {OPS}, True)
        self.assertEqual(res["trigger"], [])
        self.assertTrue(any("system account clamav" in r for r in res["review"]))
        for bad in ("svc 115 /bin/bash", "svc 1004 /usr/sbin/nologin", "svc 0 /usr/sbin/nologin"):
            self.assertTrue(p.classify(BASE, snap(user=BASE["user"] + [bad]), {OPS}, True)["trigger"], bad)

    def test_sessions_come_from_logind_with_who_fallback(self):
        self.assertIn("loginctl show-session", p.SNAPSHOT_SCRIPT)
        self.assertIn('v["RemoteHost"]==k', p.SNAPSHOT_SCRIPT)
        self.assertIn("who 2>/dev/null", p.SNAPSHOT_SCRIPT)
        res = p.classify(BASE, snap(session=["student -"]), {OPS}, True)   # non-pty session, ssh held
        self.assertTrue(any("login session from Kali: student -" in t for t in res["trigger"]))


if __name__ == "__main__":
    unittest.main()
