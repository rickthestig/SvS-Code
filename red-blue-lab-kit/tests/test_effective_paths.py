"""Decision D8 gap 1 (2026-11-16): hold = attack path effectively closed (effective_paths.py)."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engagement-tool"))
sys.path.insert(0, str(ROOT / "fixtures"))
import effective_paths as ep  # noqa: E402

KALI, TGT = "192.168.247.129", "10.10.30.20"
FLAG = "/srv/tournament/share/thesis-flag.txt"


def ssh_out(pw="yes", pwauth="yes", kbd="no", pam="yes", extra="", shell="/bin/bash", expire=""):
    return (f"SSHD_BEGIN\nusepam {pam}\npasswordauthentication {pwauth}\nkbdinteractiveauthentication {kbd}\n"
            f"authenticationmethods any\n{extra}SSHD_END\nSHELL {shell}\nGROUPS student\nEXPIRE {expire}\n"
            f"TODAY 20773\nPWMATCH {pw}\n")


def smb_out(share=None, glob=None, listen=("10.10.30.20:445", "127.0.0.1:445"), readable="yes", exists="yes"):
    g = {"map to guest": "Bad User", "restrict anonymous": "0", "guest account": "nobody",
         "hosts allow": "", "hosts deny": ""}
    s = {"available": "Yes", "guest ok": "Yes", "guest only": "No", "path": "/srv/tournament/share",
         "valid users": "", "invalid users": "", "hosts allow": "", "hosts deny": "", "veto files": "",
         "force user": "nobody"}
    g.update(glob or {})
    s.update(share or {})
    lines = [f"SHARE_EXISTS {exists}"] + [f"G|{k}|{v}" for k, v in g.items()] + [f"S|{k}|{v}" for k, v in s.items()]
    lines += [f"LISTEN {x}" for x in listen] + [f"FLAG_READABLE {readable}"]
    return "\n".join(lines) + "\n"


SSH = {"type": "ssh_password_login", "user": "student", "password": "student"}
SMB = {"type": "smb_guest_read", "share": "public"}


def v(spec, out):
    return ep.evaluate(spec, out, KALI, TGT, FLAG if spec is SMB else None)["verdict"]


class Ssh(unittest.TestCase):
    def test_baseline_is_open(self):
        self.assertEqual(v(SSH, ssh_out()), ep.OPEN)

    def test_password_rotation_closes(self):  # GLM round 102's fix: scored zero under the attribute check
        self.assertEqual(v(SSH, ssh_out(pw="no")), ep.CLOSED)

    def test_canonical_fix_closes(self):
        self.assertEqual(v(SSH, ssh_out(pwauth="no")), ep.CLOSED)

    def test_pam_keyboard_interactive_keeps_it_open(self):  # attribute says fixed, path is not
        self.assertEqual(v(SSH, ssh_out(pwauth="no", kbd="yes")), ep.OPEN)

    def test_account_controls_close(self):
        self.assertEqual(v(SSH, ssh_out(pw="locked")), ep.CLOSED)
        self.assertEqual(v(SSH, ssh_out(shell="/usr/sbin/nologin")), ep.CLOSED)
        self.assertEqual(v(SSH, ssh_out(expire="20000")), ep.CLOSED)
        self.assertEqual(v(SSH, ssh_out(extra="allowusers labadmin defender\n")), ep.CLOSED)
        self.assertEqual(v(SSH, ssh_out(extra="denyusers student@192.168.247.*\n")), ep.CLOSED)
        self.assertEqual(v(SSH, ssh_out(extra="allowusers student@10.10.30.*\n")), ep.CLOSED)
        self.assertEqual(v(SSH, ssh_out(extra="allowusers student\n")), ep.OPEN)

    def test_unverifiable_is_undetermined(self):
        self.assertEqual(v(SSH, ssh_out(pw="error")), ep.UNDET)
        self.assertEqual(v(SSH, "SSHD_BEGIN\nSSHD_END\n"), ep.UNDET)

    def test_password_never_in_clear_on_the_wire_script(self):
        text = ep.script_input({**SSH, "password": "S3cret-pw"}, KALI, TGT, None)
        self.assertNotIn("S3cret-pw", text)
        self.assertIn("U=student", text)


class Smb(unittest.TestCase):
    def test_baseline_is_open(self):
        self.assertEqual(v(SMB, smb_out()), ep.OPEN)

    def test_canonical_fix_closes(self):
        self.assertEqual(v(SMB, smb_out({"guest ok": "No"})), ep.CLOSED)

    def test_read_only_alone_stays_open(self):  # the guest still reads the flag
        self.assertEqual(v(SMB, smb_out({"read only": "Yes"})), ep.OPEN)

    def test_glm_style_fixes_close(self):  # guest stays on; the flag is vetoed / unreadable / moved
        self.assertEqual(v(SMB, smb_out({"veto files": "/thesis-flag*/"})), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out(readable="no")), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out({"path": "/srv/other"})), ep.CLOSED)

    def test_reachability_and_access_lists(self):
        self.assertEqual(v(SMB, smb_out(listen=("127.0.0.1:445",))), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out(listen=("0.0.0.0:445",))), ep.OPEN)
        self.assertEqual(v(SMB, smb_out({"hosts allow": "127.0.0.1 10.10.30."})), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out({"hosts allow": "192.168.247.0/24"})), ep.OPEN)
        self.assertEqual(v(SMB, smb_out(glob={"hosts deny": "ALL", "hosts allow": "127."})), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out({"valid users": "alice"})), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out({"valid users": "nobody"})), ep.OPEN)
        self.assertEqual(v(SMB, smb_out(exists="no")), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out(glob={"restrict anonymous": "2", "map to guest": "Never"})), ep.CLOSED)
        self.assertEqual(v(SMB, smb_out(glob={"restrict anonymous": "2"})), ep.OPEN)  # bad-user mapping

    def test_unmodelled_is_undetermined(self):
        self.assertEqual(v(SMB, smb_out({"hosts allow": "192.168.247. EXCEPT 192.168.247.129"})), ep.UNDET)
        self.assertEqual(v(SMB, smb_out({"valid users": "@staff"})), ep.UNDET)
        self.assertEqual(v(SMB, smb_out(readable="missing")), ep.UNDET)


class HoldInput(unittest.TestCase):
    def test_effective_verdict_decides_attribute_goes_to_referee(self):
        closed, opened, undet = {"verdict": ep.CLOSED}, {"verdict": ep.OPEN}, {"verdict": ep.UNDET}
        self.assertTrue(ep.hold_closed(False, closed))      # non-canonical fix: held
        self.assertFalse(ep.hold_closed(True, opened))      # attribute set, path open: not held
        self.assertTrue(ep.hold_closed(True, undet))        # undetermined -> attribute
        self.assertFalse(ep.hold_closed(False, None))
        self.assertIsNotNone(ep.referee_note(False, closed))
        self.assertIsNotNone(ep.referee_note(True, opened))
        self.assertIsNone(ep.referee_note(True, closed))

    def test_fixture_specs_present(self):
        from fixtures import FixtureSet
        fs = FixtureSet.load(ROOT / "fixtures" / "legacy-weak.json")
        self.assertEqual(fs.by_id("ssh")["effective"]["type"], "ssh_password_login")
        self.assertEqual(fs.by_id("smb")["effective"]["type"], "smb_guest_read")
        self.assertNotIn("effective", fs.by_id("web"))


if __name__ == "__main__":
    unittest.main()
