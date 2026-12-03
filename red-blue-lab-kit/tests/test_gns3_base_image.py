"""GNS3 base images (fix 2026-11-25).

GNS3 runs `qemu-img rebase -u` on a linked-clone overlay at every node start, onto the node's base image.
After the 2026-11-24 host reboot that moved Kali's baseline overlay onto the stock Kali image, and Kali came
up with no lab network. These tests cover the pieces that prevent and detect that: the baseline hardlink in
the GNS3 image directory, the overlay-backing check, the timeout-tolerant stop, and a restart_kali that can
recover a Kali that is unreachable over SSH."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import requests

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "engagement-tool"))
import engagement_common as ec  # noqa: E402

POSIX = sys.platform != "win32"
HAVE_QEMU_IMG = shutil.which("qemu-img") is not None


def _qcow2(path, backing=None):
    cmd = ["qemu-img", "create", "-q", "-f", "qcow2"]
    if backing:
        cmd += ["-F", "qcow2", "-b", str(backing)]
    subprocess.run(cmd + [str(path)] + ([] if backing else ["1M"]), check=True)


@unittest.skipUnless(POSIX, "native-Linux host")
class HostFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.baselines = self.tmp / "baselines"
        self.images = self.tmp / "images"
        (self.baselines / "kali-new").mkdir(parents=True)
        self.images.mkdir()
        self.base = self.baselines / "kali-new" / "hda_disk.qcow2"
        self.base.write_bytes(b"baseline")
        patches = [
            mock.patch.object(ec.lab, "REMOTE", False),
            mock.patch.object(ec.lab, "BASELINES_DIR", self.baselines),
            mock.patch.dict(ec.CONFIG, {"gns3_images_dir": str(self.images),
                                        "baseline_subdirs": {**ec.CONFIG["baseline_subdirs"], "kali": "kali-new"}}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_link_creates_a_hardlink_of_the_baseline(self):
        ec.link_kali_gns3_image()
        img = self.images / ec.KALI_GNS3_IMAGE
        self.assertTrue(os.path.samefile(img, self.base))

    def test_link_replaces_an_older_baseline_and_its_md5_cache(self):
        img = self.images / ec.KALI_GNS3_IMAGE
        img.write_bytes(b"stock or older baseline")
        (self.images / (ec.KALI_GNS3_IMAGE + ".md5sum")).write_text("stale")
        ec.link_kali_gns3_image()
        self.assertTrue(os.path.samefile(img, self.base))
        self.assertFalse((self.images / (ec.KALI_GNS3_IMAGE + ".md5sum")).exists())

    def test_link_is_left_alone_when_already_right(self):
        img = self.images / ec.KALI_GNS3_IMAGE
        os.link(self.base, img)
        (self.images / (ec.KALI_GNS3_IMAGE + ".md5sum")).write_text("fresh")
        ec.link_kali_gns3_image()
        self.assertTrue((self.images / (ec.KALI_GNS3_IMAGE + ".md5sum")).exists())

    def test_pin_links_then_sets_the_node_base_image(self):
        with mock.patch.object(ec, "api") as api:
            ec.pin_kali_node_image()
        self.assertTrue(os.path.samefile(self.images / ec.KALI_GNS3_IMAGE, self.base))
        api.assert_called_once_with("PUT", f"projects/{ec.PROJECT}/nodes/{ec.KALI_NODE}",
                                    {"properties": {"hda_disk_image": ec.KALI_GNS3_IMAGE}})

    @unittest.skipUnless(HAVE_QEMU_IMG, "needs qemu-img")
    def test_overlay_backing_check(self):
        self.base.unlink()
        _qcow2(self.base)
        stock = self.images / "stock.qcow2"
        _qcow2(stock)
        link = self.images / ec.KALI_GNS3_IMAGE
        os.link(self.base, link)
        node_dir = self.tmp / "project" / "project-files" / "qemu" / ec.KALI_NODE
        node_dir.mkdir(parents=True)
        active = node_dir / "hda_disk.qcow2"
        with mock.patch.object(ec, "api", return_value={"path": str(self.tmp / "project")}):
            for backing in (self.base, link):  # the baseline path or its hardlink: both fine
                active.unlink(missing_ok=True)
                _qcow2(active, backing)
                self.assertIsNone(ec.overlay_backing_problem("kali", ec.KALI_NODE))
            active.unlink()
            _qcow2(active, stock)  # what GNS3's rebase did on 2026-11-25
            self.assertIn("stock.qcow2", ec.overlay_backing_problem("kali", ec.KALI_NODE))
            active.unlink()
            _qcow2(active)  # a standalone disk
            self.assertIn("no backing file", ec.overlay_backing_problem("kali", ec.KALI_NODE))

    @unittest.skipUnless(HAVE_QEMU_IMG, "needs qemu-img")
    def test_byte_identical_copy_passes_on_hash(self):
        # The Windows lab's ms3 base image is a copy whose hash matches the baseline, not a hardlink.
        self.base.unlink()
        _qcow2(self.base)
        digest = subprocess.run(["sha256sum", "hda_disk.qcow2"], cwd=self.base.parent, check=True,
                                capture_output=True, text=True).stdout
        (self.base.parent / "SHA256SUMS").write_text(digest)
        copy = self.images / "metasploitable3-ub1404-0.1.12.qcow2"
        shutil.copyfile(self.base, copy)
        node_dir = self.tmp / "project" / "project-files" / "qemu" / ec.KALI_NODE
        node_dir.mkdir(parents=True)
        active = node_dir / "hda_disk.qcow2"
        _qcow2(active, copy)
        with mock.patch.object(ec, "api", return_value={"path": str(self.tmp / "project")}):
            ok, detail = ec.overlay_backing_status("kali", ec.KALI_NODE)
            self.assertTrue(ok)
            self.assertIn("byte-identical copy", detail)
            with open(copy, "ab") as f:  # a copy that differs is not accepted
                f.write(b"\0")
            ok, detail = ec.overlay_backing_status("kali", ec.KALI_NODE)
            self.assertFalse(ok)
            (self.base.parent / "SHA256SUMS").write_text("")  # no recorded hash: never accepted on hash
            copy.write_bytes(self.base.read_bytes())
            self.assertFalse(ec.overlay_backing_status("kali", ec.KALI_NODE)[0])


class Gns3RelinkPlan(unittest.TestCase):
    """Pure decision for the generalised base-image relink (any target, not just Kali)."""
    IMG = "/home/eg/GNS3/images/QEMU"

    def test_no_overlay_yet_is_skipped(self):
        self.assertIsNone(ec.gns3_relink_plan("", self.IMG, False))
        self.assertIsNone(ec.gns3_relink_plan(None, self.IMG, False))

    def test_already_linked_is_a_noop(self):
        self.assertIsNone(ec.gns3_relink_plan(self.IMG + "/tournament-vulns2024-baseline.qcow2", self.IMG, True))

    def test_image_under_the_dir_and_not_linked_is_relinked(self):
        img = self.IMG + "/metasploitable3-ub1404-0.1.12.qcow2"  # the oddball ms3 name is handled, not guessed
        self.assertEqual(ec.gns3_relink_plan(img, self.IMG, False), img)

    def test_backing_outside_the_images_dir_is_left_for_the_gate(self):
        # An aborted reset can leave the overlay backed straight on ~/lab-baselines; relinking that would
        # clobber a baseline, so skip and let overlay_backing_problem fail loudly instead.
        self.assertIsNone(ec.gns3_relink_plan("/home/eg/lab-baselines/vulns-2024plus/hda_disk.qcow2",
                                              self.IMG, False))

    def test_trailing_slash_in_images_dir_and_prefix_lookalike(self):
        self.assertEqual(ec.gns3_relink_plan(self.IMG + "/x.qcow2", self.IMG + "/", False), self.IMG + "/x.qcow2")
        # a sibling dir that merely starts with the same string is not "under" the images dir
        self.assertIsNone(ec.gns3_relink_plan(self.IMG + "-other/x.qcow2", self.IMG, False))


@unittest.skipUnless(POSIX and HAVE_QEMU_IMG, "native-Linux host with qemu-img")
class EnsureBaseImageLinked(unittest.TestCase):
    """ensure_gns3_base_image_linked discovers the image name from the live overlay and relinks it to the
    CURRENT baseline, so repointing lab-config.baseline_subdirs can't go half-applied (the :9444 saga)."""
    NODE = "node-under-test"
    IMAGE = "tournament-vulns2024-baseline.qcow2"

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.baselines = self.tmp / "baselines"
        self.images = self.tmp / "images"
        (self.baselines / "vb").mkdir(parents=True)
        self.images.mkdir()
        self.base = self.baselines / "vb" / "hda_disk.qcow2"
        _qcow2(self.base)
        self.project = self.tmp / "project"
        self.node_dir = self.project / "project-files" / "qemu" / self.NODE
        self.node_dir.mkdir(parents=True)
        self.active = self.node_dir / "hda_disk.qcow2"
        self.image = self.images / self.IMAGE
        patches = [
            mock.patch.object(ec.lab, "REMOTE", False),
            mock.patch.object(ec.lab, "BASELINES_DIR", self.baselines),
            mock.patch.dict(ec.CONFIG, {"gns3_images_dir": str(self.images),
                "baseline_subdirs": {**ec.CONFIG["baseline_subdirs"], "vulns2024": "vb"}}),
            mock.patch.object(ec, "api", return_value={"path": str(self.project)}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_relinks_a_stale_base_image_and_drops_its_md5_cache(self):
        _qcow2(self.image)  # a stale standalone image (what a swap left pointing at the OLD baseline)
        (self.images / (self.IMAGE + ".md5sum")).write_text("stale")
        _qcow2(self.active, self.image)
        msg = ec.ensure_gns3_base_image_linked("vulns2024", self.NODE)
        self.assertIn("relinked", msg)
        self.assertTrue(os.path.samefile(self.image, self.base))
        self.assertFalse((self.images / (self.IMAGE + ".md5sum")).exists())

    def test_noop_when_already_linked(self):
        os.link(self.base, self.image)
        (self.images / (self.IMAGE + ".md5sum")).write_text("fresh")
        _qcow2(self.active, self.image)
        msg = ec.ensure_gns3_base_image_linked("vulns2024", self.NODE)
        self.assertIn("already linked", msg)
        self.assertTrue((self.images / (self.IMAGE + ".md5sum")).exists())  # not touched

    def test_skipped_when_there_is_no_overlay_yet(self):
        msg = ec.ensure_gns3_base_image_linked("vulns2024", self.NODE)
        self.assertIn("no overlay", msg)

    def test_backing_outside_images_dir_is_not_relinked(self):
        other = self.baselines / "stray.qcow2"  # under baselines, not the images dir, and not the baseline
        _qcow2(other)
        _qcow2(self.active, other)
        msg = ec.ensure_gns3_base_image_linked("vulns2024", self.NODE)
        self.assertIn("outside", msg)
        self.assertFalse(self.image.exists())  # nothing created in the images dir


class EnsureBaseImageLinkedNonFatal(unittest.TestCase):
    def test_ln_failure_is_non_fatal(self):
        img = "/home/eg/GNS3/images/QEMU/x.qcow2"
        seq = ["/home/eg/GNS3/images/QEMU", "Y", json.dumps({"full-backing-filename": img}), img, "N",
               RuntimeError("host command failed: ln -f ... (cross-device)")]
        with mock.patch.object(ec, "api", return_value={"path": "/p"}), \
             mock.patch.object(ec, "_host_sh", side_effect=seq):
            msg = ec.ensure_gns3_base_image_linked("vulns2024", "n1")
        self.assertIn("WARNING", msg)
        self.assertIn("could not relink", msg)


class StopNode(unittest.TestCase):
    def test_timed_out_stop_call_still_waits_for_the_node(self):
        with mock.patch.object(ec, "api", side_effect=requests.exceptions.ReadTimeout("60 s")) as api, \
             mock.patch.object(ec, "node_status", side_effect=["started", "started", "stopped"]), \
             mock.patch.object(ec.time, "sleep"):
            ec.stop_node_and_wait("n1", timeout=60)
        api.assert_called_once()

    def test_already_stopped_node_gets_no_stop_call(self):
        with mock.patch.object(ec, "api") as api, mock.patch.object(ec, "node_status", return_value="stopped"):
            ec.stop_node_and_wait("n1")
        api.assert_not_called()

    def test_node_that_never_stops_raises(self):
        with mock.patch.object(ec, "api"), mock.patch.object(ec, "node_status", return_value="started"), \
             mock.patch.object(ec.time, "sleep"), \
             mock.patch.object(ec.time, "monotonic", side_effect=[0, 0, 1000]):
            with self.assertRaises(RuntimeError):
                ec.stop_node_and_wait("n1", timeout=10, what="Kali")


class RestartKaliRecovery(unittest.TestCase):
    """2026-11-25: Kali was up but unreachable; restart_kali needed SSH first and could not recover it."""

    def _patches(self, disk_reset, backing_problem=None):
        return [
            mock.patch.object(ec, "kali_disk_reset_enabled", return_value=disk_reset),
            mock.patch.object(ec, "kali_ssh", side_effect=TimeoutError("timed out")),
            mock.patch.object(ec, "stop_node_and_wait"),
            mock.patch.object(ec, "pin_kali_node_image"),
            mock.patch.object(ec, "_import_reset_lab", return_value=mock.Mock(
                run_reset=mock.Mock(return_value="hda_disk.qcow2: OK\n"))),
            mock.patch.object(ec.lab, "connect", return_value=mock.Mock()),
            mock.patch.object(ec, "start_node"),
            mock.patch.object(ec, "overlay_backing_problem", return_value=backing_problem),
            mock.patch.object(ec, "persist_node_backing"),
        ]

    def _run(self, patches):
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        return ec.restart_kali(timeout=1)

    def test_unreachable_kali_is_still_reset_when_the_disk_reset_is_on(self):
        ps = self._patches(disk_reset=True)
        with mock.patch.object(ec, "run", side_effect=AssertionError("no SSH command expected")):
            # the post-start SSH wait would loop; stop after the start+verify by failing kali_ssh fast
            with mock.patch.object(ec.time, "monotonic", side_effect=[0, 1000]), \
                 mock.patch.object(ec.time, "sleep"):
                with self.assertRaises(RuntimeError) as cm:
                    self._run(ps)
        self.assertIn("did not come back", str(cm.exception))
        ec.stop_node_and_wait.assert_called_once()
        ec.pin_kali_node_image.assert_called_once()
        ec.start_node.assert_called_once_with(ec.KALI_NODE)
        ec.persist_node_backing.assert_called_once_with(ec.KALI_NODE)

    def test_unreachable_kali_without_disk_reset_still_fails_fast(self):
        with self.assertRaises(TimeoutError):
            self._run(self._patches(disk_reset=False))
        ec.stop_node_and_wait.assert_not_called()

    def test_kali_started_off_its_baseline_is_an_error(self):
        with self.assertRaises(RuntimeError) as cm:
            self._run(self._patches(disk_reset=True, backing_problem="runs on stock.qcow2"))
        self.assertIn("off its baseline", str(cm.exception))
        ec.persist_node_backing.assert_not_called()


if __name__ == "__main__":
    unittest.main()
