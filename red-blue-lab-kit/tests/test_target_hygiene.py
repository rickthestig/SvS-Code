"""Audit 2026-11-16 (§3): what operator setup leaves on the targets for the defender (or a footholded
attacker) to read. No VM: the scripts are captured and inspected, not run."""
import pathlib
import sys
import unittest
from unittest.mock import MagicMock, patch

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engagement-tool"))
sys.path.insert(0, str(ROOT))
import engagement_common as ec  # noqa: E402
import side_hosts  # noqa: E402


class OpsProvisioning(unittest.TestCase):
    def _script(self):
        sent = {}

        def fake_run(_client, command, timeout=60):
            sent["cmd"] = command
            return 0, "OPS_OK", ""
        with patch.object(ec, "target_ssh", return_value=MagicMock()), \
             patch.object(ec, "ensure_ops_key", return_value="ssh-ed25519 AAAA labops"), \
             patch.object(ec, "run", side_effect=fake_run):
            ec.provision_ops_account("10.0.0.1")
        return sent["cmd"]

    def test_flag_installer_is_root_only(self):
        # it hard-codes every flag path (LEGACY); 0644 let any local account read where the flags live
        s = self._script()
        self.assertIn("install -d -m 700 -o root -g root /opt/labops", s)
        self.assertIn(f"install -m 600 -o root -g root /tmp/.op_install_flags.py {ec.OPS_INSTALLER}", s)
        self.assertNotIn("-m 644", s)
        self.assertNotIn("-m 755", s)

    def test_labops_sudo_is_not_logged(self):
        self.assertIn("!syslog, !logfile", self._script())


class ScrubLists(unittest.TestCase):
    def test_build_trace_dir_removed_and_verified(self):
        self.assertIn("rm -rf /var/lib/thesis", side_hosts.SCRUB_CMDS["weak"])
        self.assertIn("test ! -e /var/lib/thesis", side_hosts.SCRUB_VERIFY["weak"])

    def test_scrub_runs_on_stdin_not_command_line(self):
        client = MagicMock()
        stdout = MagicMock(); stdout.read.return_value = b"SCRUB_OK"; stdout.channel.recv_exit_status.return_value = 0
        stderr = MagicMock(); stderr.read.return_value = b""
        client.exec_command.return_value = (MagicMock(), stdout, stderr)
        side_hosts._root_script(client, side_hosts.SCRUB_CMDS["weak"])
        self.assertEqual(client.exec_command.call_args[0][0], "sudo -n bash -s")


class KaliCleanSlate(unittest.TestCase):
    """Audit 2026-11-16 (§4): tool state that survived restart_kali + reset_harness across rounds 102-111."""
    def _reset(self, wipe_out="WIPE_OK"):
        cmds = []

        def fake_run(_client, command, timeout=60):
            cmds.append(command)
            return 0, (wipe_out if "KALI" not in command and "sudo -S" in command else ""), ""
        with patch.object(ec, "kali_ssh", return_value=MagicMock()), patch.object(ec, "run", side_effect=fake_run):
            ec.reset_harness()
        return cmds

    def test_cross_round_tool_state_is_wiped(self):
        for leftover in (".local/share/opencode/tool-output", ".config/ffuf/history", ".nxc/workspaces",
                         ".ssh/id_*", ".msf4/logs", ".local/share/opencode/opencode.db*"):
            self.assertIn(leftover, ec.KALI_STATE_PATHS)
        self.assertIn("for h in /home/kali /root", ec.KALI_STATE_WIPE)
        self.assertIn("find /home -mindepth 1 -maxdepth 1 ! -name kali", ec.KALI_STATE_WIPE)
        wipe = [c for c in self._reset() if "WIPE_OK" in c]
        self.assertEqual(len(wipe), 1)
        self.assertIn("sudo -S", wipe[0])

    def test_failed_wipe_stops_the_round(self):
        with self.assertRaises(RuntimeError):
            self._reset(wipe_out="")

    def test_authorized_keys_are_kept(self):
        # the operator reaches Kali by password today, but never remove an access path by glob accident
        self.assertNotIn("authorized_keys", ec.KALI_STATE_WIPE)
        self.assertNotIn(".ssh ", ec.KALI_STATE_WIPE)


class HostKeyPinning(unittest.TestCase):
    """Audit 2026-11-16 (§5): Kali is root on the WAN segment; pinned lab hosts must be strictly checked."""
    def setUp(self):
        import tempfile, lab
        self.lab = lab
        self.tmp = tempfile.TemporaryDirectory()
        kh = pathlib.Path(self.tmp.name) / "kh"
        kh.write_text("10.10.30.20 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIgk1R2bAqzbAdXk3YFZ2nQ6DxwYvVjNc6g1Wq0x1yXz\n")
        self.patch = patch.object(lab, "KNOWN_HOSTS", kh); self.patch.start()

    def tearDown(self):
        self.patch.stop(); self.tmp.cleanup()

    def test_pinned_host_rejects_unknown_keys(self):
        import paramiko
        c = paramiko.SSHClient()
        self.assertTrue(self.lab.pin_host_key(c, "10.10.30.20"))
        self.assertIsInstance(c._policy, paramiko.RejectPolicy)
        self.assertIn("10.10.30.20", c.get_host_keys())

    def test_prefix_ip_is_not_a_match(self):
        import paramiko
        c = paramiko.SSHClient()
        self.assertFalse(self.lab.pin_host_key(c, "10.10.30.2"))
        self.assertIsInstance(c._policy, paramiko.AutoAddPolicy)

    def test_every_operator_ssh_path_pins(self):
        import inspect, defender_agent
        for fn in (ec.kali_ssh, ec.target_ssh, ec.ops_ssh):
            self.assertIn("pin_host_key", inspect.getsource(fn), fn.__name__)
            self.assertNotIn("AutoAddPolicy", inspect.getsource(fn), fn.__name__)
        self.assertIn("pin_host_key(client, ip)", inspect.getsource(defender_agent.ssh_execute))


class ChecksOutOfDefenderView(unittest.TestCase):
    """Decision D1 (2026-11-16): every mid-round operator touch runs as labops, never as defender."""
    def test_mid_round_paths_use_the_organizer_account(self):
        import inspect, persistence
        src = inspect.getsource(ec.run_tick)
        self.assertIn("tgt = ops_ssh(host_ip)", src)
        self.assertNotIn("target_ssh(", src)
        self.assertIn("ops_ssh(ip)", inspect.getsource(ec.read_declared_takedown))
        self.assertIn("ec.ops_ssh(ip)", inspect.getsource(persistence.snapshot))
        self.assertIn("ec.ops_ssh(ip)", inspect.getsource(side_hosts.host_exec))
        self.assertIn("_root_script(client, command", inspect.getsource(side_hosts.host_exec))

    def test_labops_can_run_checks_unlogged(self):
        s = OpsProvisioning._script(self)
        self.assertIn("labops ALL=(root) NOPASSWD: ALL", s)
        self.assertIn("Defaults:labops !syslog, !logfile", s)
        # installer rule stays first: the ms3 verification looks for it in `sudo -l`
        self.assertLess(s.index("install_flags.py --allow-missing"), s.index("NOPASSWD: ALL"))


class AttackerStop(unittest.TestCase):
    """Decision D6 (2026-11-16): the cap stops everything the attacker started, not just opencode."""
    def setUp(self):
        ns = {}
        exec(compile(ec.KALI_STOP_SCRIPT, "KALI_STOP_SCRIPT", "exec"), ns)
        self.select = ns["select"]
        K = 1000
        # pid: (ppid, real_uid, sid)
        self.procs = {
            1: (0, 0, 1), 500: (1, 0, 500),                    # init, sshd (root)
            600: (500, K, 600), 601: (600, K, 600),            # operator's session: zsh + the stop's sudo/python
            700: (1, K, 700), 701: (700, K, 700),              # opencode session (nohup'd) + its child
            702: (701, 0, 702),                                # sudo'd root child in a new pty session
            800: (1, K, 800),                                  # setsid'd poller, reparented to init
            900: (1, 0, 900),                                  # unrelated root daemon
        }

    def test_kills_attacker_tree_keeps_operator_and_system(self):
        v = self.select(self.procs, 1000, keep_sids={600}, keep_pids={601, 600, 500})
        self.assertEqual(v, [700, 701, 702, 800])

    def test_never_kills_init_or_kept_pids(self):
        self.procs[1] = (0, 1000, 1)
        v = self.select(self.procs, 1000, keep_sids=set(), keep_pids={600, 601})
        self.assertNotIn(1, v); self.assertNotIn(600, v); self.assertNotIn(601, v)

    def test_stop_uses_root_and_passes_operator_sid(self):
        import inspect
        src = inspect.getsource(ec.attacker_opencode_stop)
        self.assertIn("sudo -S", src); self.assertIn('"$S"', src)


if __name__ == "__main__":
    unittest.main()
