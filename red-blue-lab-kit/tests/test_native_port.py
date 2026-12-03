"""Native-Linux port behaviour (review 2026-11-17): the local session shim that replaced the SSH hop to the
GNS3 VM, and the way the round driver tracks and isolates the defender process."""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engagement-tool"))
import lab  # noqa: E402
import engagement_common as ec  # noqa: E402
import engagement  # noqa: E402

POSIX = sys.platform != "win32"


@unittest.skipUnless(POSIX, "native-Linux port")
class LocalSessionTests(unittest.TestCase):
    def test_output_exit_status_and_stdin_script(self):
        vm = lab.connect()
        stdin, stdout, stderr = vm.exec_command("bash -s -- weak", timeout=10)
        stdin.write('echo "arg=$1"; echo oops >&2; exit 3\n')
        stdin.flush()
        stdin.channel.shutdown_write()
        self.assertEqual(stdout.read().decode(), "arg=weak\n")
        self.assertEqual(stderr.read().decode(), "oops\n")
        self.assertEqual(stdout.channel.recv_exit_status(), 3)

    def test_large_stderr_before_stdout_does_not_deadlock(self):
        # The caller reads stdout to the end first; 1 MB on stderr used to fill its pipe and block forever.
        vm = lab.connect()
        t0 = time.monotonic()
        out = lab.run(vm, "head -c 1000000 /dev/zero | tr '\\0' e >&2; echo done", timeout=20)
        self.assertEqual(out, "done\n")
        self.assertLess(time.monotonic() - t0, 15)

    def test_silent_command_times_out_and_is_killed(self):
        vm = lab.connect()
        t0 = time.monotonic()
        _, stdout, _ = vm.exec_command("echo $$; exec sleep 60", timeout=1)
        with self.assertRaises(socket.timeout):
            stdout.read()
        self.assertLess(time.monotonic() - t0, 10)
        self.assertTrue(issubclass(socket.timeout, OSError))  # the watcher treats it as a lab-connection blip

    def test_timeout_is_inactivity_not_total_runtime(self):
        vm = lab.connect()
        out = lab.run(vm, "for i in 1 2 3 4 5; do echo $i; sleep 0.5; done", timeout=1.5)
        self.assertEqual(out.split(), ["1", "2", "3", "4", "5"])

    def test_timed_out_command_leaves_no_process_behind(self):
        vm = lab.connect()
        marker = f"port-test-{os.getpid()}-{time.monotonic_ns()}"
        _, stdout, _ = vm.exec_command(f"sleep 61 & : {marker}; wait", timeout=1)
        with self.assertRaises(socket.timeout):
            stdout.read()
        time.sleep(0.3)
        left = subprocess.run(["pgrep", "-f", marker], capture_output=True, text=True).stdout.split()
        self.assertEqual(left, [])

    def test_no_timeout_means_wait(self):
        vm = lab.connect()
        self.assertEqual(lab.run(vm, "sleep 1.2; echo ok", timeout=None), "ok\n")


@unittest.skipUnless(POSIX, "native-Linux port")
class LocalSftpTests(unittest.TestCase):
    def test_put_onto_itself_keeps_the_file(self):
        with tempfile.TemporaryDirectory() as d:
            f = pathlib.Path(d) / "key"
            f.write_text("PRIVATE KEY")
            lab.LocalSFTP().put(str(f), str(f))
            self.assertEqual(f.read_text(), "PRIVATE KEY")
            link = pathlib.Path(d) / "link"
            link.symlink_to(f)
            lab.LocalSFTP().get(str(link), str(f))
            self.assertEqual(f.read_text(), "PRIVATE KEY")

    def test_put_copies_and_restricts_mode(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = pathlib.Path(d) / "a", pathlib.Path(d) / "sub" / "b"
            src.write_text("x")
            lab.LocalSFTP().put(str(src), str(dst))
            self.assertEqual(dst.read_text(), "x")
            self.assertEqual(dst.stat().st_mode & 0o777, 0o600)

    def test_openwrt_pin_file_is_not_rewritten_when_unchanged(self):
        with tempfile.TemporaryDirectory() as d:
            known = pathlib.Path(d) / "known"
            pins = pathlib.Path(d) / "ssh" / "pins"
            known.write_text("10.10.30.20 ssh-ed25519 AAAAweak\n10.10.40.20 ssh-rsa AAAAiot\n")
            with patch.object(lab, "KNOWN_HOSTS", known), patch.object(lab, "OPENWRT_PINS", pins):
                lab._write_openwrt_pins("10.10.40.20")
                self.assertEqual(pins.read_text(), "10.10.40.20 ssh-rsa AAAAiot\n")
                first = pins.stat()
                lab._write_openwrt_pins("10.10.40.20")
                second = pins.stat()
                self.assertEqual((first.st_ino, first.st_mtime_ns), (second.st_ino, second.st_mtime_ns))
                known.write_text("10.10.40.20 ssh-rsa AAAAnew\n")   # a changed pin does replace it
                lab._write_openwrt_pins("10.10.40.20")
                self.assertEqual(pins.read_text(), "10.10.40.20 ssh-rsa AAAAnew\n")
                self.assertEqual([p.name for p in pins.parent.iterdir()], ["pins"])  # no temp file left


@unittest.skipUnless(POSIX, "native-Linux port")
class DefenderProcessTests(unittest.TestCase):
    def test_finished_child_is_not_running(self):
        # The driver is the defender's parent and never waits for it: the exited defender stays in the process
        # table as a zombie, which `ps -p` lists. It must read as finished, or every round runs to its cap.
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        deadline = time.monotonic() + 10
        while "Z" not in pathlib.Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()[0]:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.05)
        self.assertIn(str(p.pid), subprocess.run(["ps", "-p", str(p.pid)], capture_output=True, text=True).stdout)
        self.assertFalse(ec.process_running(p.pid))
        self.assertFalse(ec.process_running(p.pid))  # and again, once it has been collected
        p.wait()

    def test_zombie_of_another_parent_is_not_running(self):
        with patch.object(ec.os if hasattr(ec, "os") else os, "waitpid", side_effect=ChildProcessError):
            p = subprocess.Popen([sys.executable, "-c", "pass"])
            time.sleep(0.5)
            try:
                self.assertFalse(ec.process_running(p.pid))
            finally:
                pass
        p.wait()

    def test_live_and_missing_processes(self):
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        try:
            self.assertTrue(ec.process_running(p.pid))
        finally:
            p.kill(); p.wait()
        self.assertFalse(ec.process_running(p.pid))
        self.assertFalse(ec.process_running(None))
        self.assertFalse(ec.process_running("not a pid"))
        self.assertFalse(ec.process_running(0))

    def test_defender_line_reports_finished_defender(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"])
        time.sleep(0.5)
        with patch.object(ec, "latest_defender_transcript", lambda: None):
            label, alive = engagement._defender_line({"defender_pid": p.pid})
        self.assertFalse(alive)
        self.assertIn("alive=False", label)
        p.wait()

    def test_stop_process_escalates_to_kill(self):
        p = subprocess.Popen([sys.executable, "-c",
                              "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                              "print('ready', flush=True); time.sleep(60)"], stdout=subprocess.PIPE)
        p.stdout.readline()
        t0 = time.monotonic()
        ec.stop_process(p.pid, grace=1)
        self.assertFalse(ec.process_running(p.pid))
        p.wait()
        self.assertLess(time.monotonic() - t0, 8)
        p.stdout.close()

    def test_stop_process_on_missing_pid_is_quiet(self):
        p = subprocess.Popen([sys.executable, "-c", "pass"]); p.wait()
        ec.stop_process(p.pid, grace=0.2)
        ec.stop_process(None)

    def test_stop_rejects_process_group_ids(self):
        with patch("os.kill") as kill:
            ec.stop_process(0)
            ec.stop_process(-1)
        kill.assert_not_called()

    def test_defender_runs_in_its_own_session(self):
        # Ctrl+C in the watcher's terminal goes to the terminal's foreground process group. The defender must
        # not be in it ("stopped watching; agents are still running").
        with tempfile.TemporaryDirectory() as d:
            work = pathlib.Path(d)
            script = work / "fake_defender.py"
            script.write_text("import time\ntime.sleep(30)\n")
            with patch.object(ec, "WORK", work), patch.object(ec, "DEFENDER_SCRIPT", script):
                proc = ec.launch_defender("agent-pentest-test", key_file=work / "k.txt")
            try:
                self.assertNotEqual(os.getsid(proc.pid), os.getsid(0))
                self.assertNotEqual(os.getpgid(proc.pid), os.getpgid(0))
                os.killpg(os.getpgid(0), 0)  # (signal 0: just proves our own group is addressable)
            finally:
                proc.kill(); proc.wait()


class ApiRetryTests(unittest.TestCase):
    def test_persistent_unauthorized_stops_after_one_refresh(self):
        from unittest.mock import Mock
        response = Mock(status_code=401)
        response.raise_for_status.side_effect = lab.requests.HTTPError("unauthorized")
        with patch.dict(lab.CONFIG, {"gns3_api_version": "v3"}), \
             patch.object(lab, "_API_TOKEN", "expired"), \
             patch.object(lab, "_api_login", return_value="refreshed") as login, \
             patch.object(lab.requests, "request", return_value=response) as request:
            with self.assertRaises(lab.requests.HTTPError):
                lab.api("GET", "projects/x")
            self.assertEqual(request.call_count, 2)
            login.assert_called_once()

    def test_expired_token_refreshes_and_retries(self):
        from unittest.mock import Mock
        expired = Mock(status_code=401)
        success = Mock(status_code=200, content=b"{}")
        success.json.return_value = {"ok": True}
        with patch.dict(lab.CONFIG, {"gns3_api_version": "v3"}), \
             patch.object(lab, "_API_TOKEN", "expired"), \
             patch.object(lab, "_api_login", return_value="refreshed"), \
             patch.object(lab.requests, "request", side_effect=[expired, success]) as request:
            self.assertEqual(lab.api("GET", "projects/x"), {"ok": True})
            self.assertEqual(request.call_count, 2)
            self.assertEqual(request.call_args.kwargs["headers"]["Authorization"], "Bearer refreshed")


class SetupScriptTests(unittest.TestCase):
    """Static checks on native-setup/setup-lab.py: slips that only show up on a fresh machine."""
    SRC = (ROOT / "native-setup" / "setup-lab.py").read_text(encoding="utf-8")

    def test_out_helper_is_always_called_with_one_list(self):
        import ast
        tree = ast.parse(self.SRC)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("out", "sh"):
                self.assertEqual(len(node.args), 1, f"line {node.lineno}: {node.func.id}() takes one command list")
                self.assertNotIsInstance(node.args[0], ast.Constant, f"line {node.lineno}")

    def test_image_rows_are_unpacked_in_spec_order(self):
        self.assertNotIn("for i, (name, _, _, want) in enumerate(IMAGES_SPEC", self.SRC)

    def test_no_python_version_is_hardcoded(self):
        self.assertNotRegex(self.SRC, r"lib/python3\.\d+")

    def test_net_setup_waits_for_the_bridge_and_orders_after_networkd(self):
        sh = (ROOT / "native-setup" / "native-net-setup.sh").read_text(encoding="utf-8")
        self.assertIn("systemd-networkd.service", sh.split("[Unit]")[1].split("[Service]")[0])
        self.assertLess(sh.index("ip link show br-gns3"), sh.index("ip neigh replace"))
        self.assertNotIn("IPForward=", sh)


if __name__ == "__main__":
    unittest.main()
