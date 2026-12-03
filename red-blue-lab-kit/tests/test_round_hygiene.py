"""Round hygiene checks added after funnypc round 003 (2026-11-15): unpinned models are refused at start,
key-file settings are recorded without the key, defender API stalls are counted, and auto round names can
start above a floor. No lab or network access (keys below are fake)."""
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "engagement-tool"))
import engagement_common as ec  # noqa: E402
import defender_agent as da  # noqa: E402

FAKE = "0" * 32


class Pinning(unittest.TestCase):
    def test_registry_default_is_unpinned(self):
        info = ec.classify_key(f"# provider: mistral\n{FAKE}\n")  # defender.txt in round 003
        self.assertEqual(info["model"], "mistral/mistral-large-latest")
        self.assertTrue(any("alias" in p for p in ec.pinning_problems(info)))

    def test_large4_needs_effort(self):
        info = ec.classify_key(f"# provider: mistral\n# model: mistral/mistral-large-4-0\n{FAKE}\n")
        self.assertTrue(any("reasoning-effort" in p for p in ec.pinning_problems(info)))

    def test_pinned_key_file_passes(self):
        info = ec.classify_key("# provider: mistral\n# model: mistral/mistral-large-4-0\n"
                               f"# reasoning-effort: low\n{FAKE}\n")  # keys/mistral.txt
        self.assertEqual(ec.pinning_problems(info), [])

    def test_anthropic_cli_path_not_flagged(self):
        info = {"provider": "anthropic", "model": None, "extra": {}}
        self.assertEqual(ec.pinning_problems(info), [])

    def test_settings_never_include_the_key(self):
        info = ec.classify_key("# provider: mistral\n# model: mistral/mistral-large-4-0\n"
                               f"# reasoning-effort: low\n{FAKE}\n")
        s = ec.key_settings(info)
        self.assertEqual(s["options"], {"reasoning_effort": "low"})
        self.assertNotIn(FAKE, json.dumps(s))


class RoundFloor(unittest.TestCase):
    def test_floor_applies_when_ledger_is_new(self):
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "private").mkdir()
            (pathlib.Path(d) / "private" / "agent-pentest-003-flags.json").write_text("{}")
            with mock.patch.object(ec, "LAB_KIT_DIR", pathlib.Path(d)), \
                 mock.patch.dict(ec.CONFIG, {"round_number_floor": 101}):
                self.assertEqual(ec.next_round_name(), "agent-pentest-101")
            with mock.patch.object(ec, "LAB_KIT_DIR", pathlib.Path(d)), \
                 mock.patch.dict(ec.CONFIG, {"round_number_floor": 1}):
                self.assertEqual(ec.next_round_name(), "agent-pentest-004")


class ApiWait(unittest.TestCase):
    def test_wait_and_failed_turns_counted(self):
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(da, "USAGE_FILE", pathlib.Path(d) / "u.json"), \
             mock.patch.dict(da.USAGE, {"api_failed_attempts": 0, "api_failed_turns": 0, "api_wait_seconds": 0.0}):
            da.record_api_wait(300.2)
            da.record_api_wait(320.0, failed_turn=True)
            saved = json.loads((pathlib.Path(d) / "u.json").read_text())
            self.assertEqual(saved["api_failed_attempts"], 2)
            self.assertEqual(saved["api_failed_turns"], 1)
            self.assertAlmostEqual(saved["api_wait_seconds"], 620.2)


if __name__ == "__main__":
    unittest.main()


class SingleDriver(unittest.TestCase):
    """Audit 2026-11-16 (§6): only one process may drive a round (intervals, cap, collect)."""
    def setUp(self):
        import tempfile, json as _json
        import engagement_common as _ec
        import engagement as _eng
        self.ec, self.eng, self.json = _ec, _eng, _json
        self.tmp = tempfile.TemporaryDirectory()
        self.state = pathlib.Path(self.tmp.name) / "state.json"
        patch = mock.patch
        self.patches = [patch.object(_ec, "STATE_FILE", self.state),
                        patch.object(_eng, "_attacker_line", lambda s: "a"),
                        patch.object(_eng, "_attacker_done", lambda s: True),
                        patch.object(_eng, "_defender_line", lambda s: ("d", False))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def _drive(self, driver_pid):
        import argparse, io, contextlib
        self.state.write_text(self.json.dumps({"round": "r", "driver_pid": driver_pid}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.eng.cmd_status(argparse.Namespace(watch=True, interval=0, drive=True, collect=False))
        return out.getvalue(), self.json.loads(self.state.read_text())

    def test_second_driver_is_refused(self):
        import subprocess
        other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            out, st = self._drive(other.pid)
        finally:
            other.kill(); other.wait()
        self.assertIn("watching display-only instead", out)
        self.assertEqual(st["driver_pid"], other.pid)

    def test_stale_driver_is_taken_over(self):
        import os, subprocess
        dead = subprocess.Popen([sys.executable, "-c", "pass"]); dead.wait()
        out, st = self._drive(dead.pid)
        self.assertNotIn("display-only", out)
        self.assertEqual(st["driver_pid"], os.getpid())


class DamagedBundles(unittest.TestCase):
    """Audit 2026-11-16 (§7): a truncated gzip opens fine and fails later; collect must survive it."""
    def setUp(self):
        import io, os, tarfile
        import engagement as _eng
        self.eng = _eng
        self.tmp = tempfile.TemporaryDirectory(); d = pathlib.Path(self.tmp.name)
        self.good = d / "logs.tar.gz"
        with tarfile.open(self.good, "w:gz") as tf:
            for name, size in (("logs/running-log.md", 200), ("logs/opencode-attacker.log", 400_000)):
                data = (b"FLAG{abc}\n" + os.urandom(size)) if name.endswith(".md") else os.urandom(size)
                ti = tarfile.TarInfo(name); ti.size = len(data); tf.addfile(ti, io.BytesIO(data))
        raw = self.good.read_bytes()
        self.bad = d / "truncated.tar.gz"; self.bad.write_bytes(raw[: len(raw) // 2])
        self.dest = d / "out"; self.dest.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_truncation_really_breaks_getmembers(self):
        import tarfile
        with self.assertRaises((EOFError, tarfile.ReadError, OSError)):
            with tarfile.open(self.bad) as tf:
                for m in tf.getmembers():
                    tf.extractfile(m).read()

    def test_read_tar_salvages_and_never_raises(self):
        got = dict(self.eng._read_tar(self.bad))
        self.assertIn("logs/running-log.md", got)          # read before the damage
        self.assertNotIn("logs/opencode-attacker.log", got)
        self.assertEqual(len(self.eng._read_tar(self.good)), 2)
        self.assertEqual(self.eng._read_tar(self.dest / "missing.tar.gz"), [])

    def test_surface_logs_tolerates_truncation(self):
        self.eng._surface_attacker_logs(self.bad, self.dest)
        self.assertTrue((self.dest / "attacker-running-log.md").is_file())


class KaliDiskReset(unittest.TestCase):
    """D7 (2026-11-16): every round start puts Kali's disk back on the frozen baseline."""

    def test_reset_script_knows_kali_and_prunes_rollbacks(self):
        rl = ec._import_reset_lab()
        self.assertIn("kali) node=" + ec.KALI_NODE, rl.RESET_SCRIPT)
        self.assertIn('kali) baseline="__BASELINE_kali__"', rl.RESET_SCRIPT)
        self.assertIn("head -n -3", rl.RESET_SCRIPT)

    def test_restart_resets_the_disk_between_stop_and_start(self):
        calls = []
        fake_rl = mock.Mock()
        fake_rl.run_reset.side_effect = lambda vm, name: calls.append(("reset", name)) or "Disk reset OK\n"
        client = mock.Mock()
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.dict(ec.CONFIG, {"baseline_subdirs": {**ec.CONFIG["baseline_subdirs"], "kali": "k"},
                                         "kali_disk_reset": True}), \
             mock.patch.object(ec.lab, "REMOTE", False), \
             mock.patch.object(ec.lab, "BASELINES_DIR", pathlib.Path(d)), \
             mock.patch.object(ec, "kali_ssh", return_value=client), \
             mock.patch.object(ec, "run", side_effect=[(0, "CLEAN_OK", ""), (0, "4\n0\n", "")]), \
             mock.patch.object(ec, "api", side_effect=lambda *a: calls.append(("api", a[1].rsplit("/", 1)[-1]))), \
             mock.patch.object(ec, "node_status", side_effect=["started", "stopped"]), \
             mock.patch.object(ec, "pin_kali_node_image", side_effect=lambda: calls.append(("pin",))), \
             mock.patch.object(ec, "start_node", side_effect=lambda n: calls.append(("start", n))), \
             mock.patch.object(ec, "overlay_backing_problem",
                               side_effect=lambda name, n: calls.append(("verify", name)) or None), \
             mock.patch.object(ec, "persist_node_backing", side_effect=lambda n: calls.append(("persist", n))), \
             mock.patch.object(ec, "_import_reset_lab", return_value=fake_rl), \
             mock.patch.object(ec.lab, "connect", return_value=mock.Mock()):
            (pathlib.Path(d) / "k").mkdir()
            ec.restart_kali()
        # 2026-11-25: the GNS3 base image is pinned before the reset, and the running disk is checked after
        # the start (GNS3 rebases the overlay at start) and its backing saved for the next project load.
        self.assertEqual(calls, [("api", "stop"), ("pin",), ("reset", "kali"), ("start", ec.KALI_NODE),
                                 ("verify", "kali"), ("persist", ec.KALI_NODE)])

    def test_no_baseline_means_restart_only(self):
        with mock.patch.dict(ec.CONFIG, {"baseline_subdirs": {"weak": "w"}}):
            self.assertFalse(ec.kali_disk_reset_enabled())

    def test_opt_out_means_restart_only(self):
        with mock.patch.dict(ec.CONFIG, {"kali_disk_reset": False}):
            self.assertFalse(ec.kali_disk_reset_enabled())


class GNS3VMTransport(unittest.TestCase):
    """Windows lab (2026-11-16 sync): the same code drives the original GNS3 VM setup from lab-config."""

    def test_remote_baselines_are_posix_paths(self):
        with mock.patch.object(ec.lab, "REMOTE", True), \
             mock.patch.object(ec.lab, "BASELINES_DIR", pathlib.PurePosixPath("/home/gns3/b")), \
             mock.patch.dict(ec.CONFIG, {"baseline_subdirs": {"weak": "20261009-ready/weak"}}):
            self.assertEqual(str(ec.lab.baseline_dir("weak")), "/home/gns3/b/20261009-ready/weak")

    def test_v2_api_uses_basic_auth(self):
        resp = mock.Mock(content=b"{}", status_code=200)
        resp.json.return_value = {"status": "started"}
        with mock.patch.dict(ec.CONFIG, {"gns3_api_version": "v2", "gns3_server_ini": "",
                                         "gns3_api": "http://localhost:3080",
                                         "gns3_api_user": "u", "gns3_api_password": "p"}), \
             mock.patch.object(ec.lab.requests, "request", return_value=resp) as req:
            self.assertEqual(ec.lab.api("GET", "projects/x"), {"status": "started"})
        self.assertEqual(req.call_args.args[1], "http://localhost:3080/v2/projects/x")
        self.assertEqual(req.call_args.kwargs["auth"], ("u", "p"))

    def test_vm_host_key_must_match_pin(self):
        key = mock.Mock()
        key.asbytes.return_value = b"k"
        with mock.patch.dict(ec.CONFIG, {"gns3vm_hostkey_sha256": "WRONG"}):
            with self.assertRaises(RuntimeError):
                ec.lab._PinnedVM().missing_host_key(None, "h", key)


class AttackerSettingsRecord(unittest.TestCase):
    """round-info must record what the opencode attacker really sends (finding 2026-11-16, round 112)."""

    def test_mistral_effort_is_recorded_as_not_sent(self):
        info = {"provider": "mistral", "model": "mistral/mistral-large-4-0", "extra": {"reasoning_effort": "low"}}
        s = ec.key_settings(info, side="attacker")
        self.assertEqual(s["options"], {})
        self.assertEqual(s["options_not_sent"], {"reasoning_effort": "low"})
        self.assertEqual(ec.key_settings(info)["options"], {"reasoning_effort": "low"})  # defender sends it

    def test_openrouter_routing_is_sent(self):
        info = {"provider": "openrouter", "model": "openrouter/x", "extra": {"provider": {"only": ["a"]}}}
        self.assertEqual(ec.key_settings(info, side="attacker")["options"], {"provider": {"only": ["a"]}})
