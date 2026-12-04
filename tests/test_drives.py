"""盘符探测测试：不碰真盘，全部 mock。"""
from __future__ import annotations

import os
import unittest
from unittest import mock

from core import drives


class DriveDataclassTests(unittest.TestCase):
    def test_labels(self):
        d = drives.Drive(letter="D:", total=500 * 1024 ** 3, free=100 * 1024 ** 3, drive_type=drives.DRIVE_FIXED)
        self.assertEqual(d.root, "D:\\")
        self.assertAlmostEqual(d.used_gb, 400.0, places=1)
        self.assertIn("D:", d.label)
        self.assertIn("100.0 GB", d.label)
        self.assertEqual(d.type_label, "本地磁盘")
        self.assertTrue(d.is_fixed)

    def test_unknown_size_label(self):
        d = drives.Drive(letter="E:", total=0, free=0, drive_type=drives.DRIVE_CDROM)
        self.assertIn("光驱", d.label)


class DriveRootTests(unittest.TestCase):
    def test_accepts_various_forms(self):
        for text in ("d", "D", "d:", "D:", "D:\\", " D: "):
            with self.subTest(text=text):
                self.assertEqual(drives.drive_root(text), "D:\\")

    def test_rejects_garbage(self):
        for text in ("", "1:", "DD:", "Z:\\folder"):
            with self.subTest(text=text):
                with self.assertRaises((ValueError, IndexError)):
                    drives.drive_root(text)

    def test_is_valid_drive_uses_real_fs(self):
        self.assertTrue(drives.is_valid_drive(os.environ.get("SystemDrive", "C:")))
        self.assertFalse(drives.is_valid_drive("Q"))


class ListDrivesTests(unittest.TestCase):
    def test_only_fixed_by_default(self):
        exists = {"C:\\": True, "D:\\": True, "Z:\\": True}
        types = {"C:": drives.DRIVE_FIXED, "D:": drives.DRIVE_FIXED, "Z:": drives.DRIVE_REMOTE}
        with mock.patch.object(drives.os.path, "exists", side_effect=lambda p: exists.get(p, False)), \
                mock.patch.object(drives, "_drive_type", side_effect=lambda root: types[root[:2]]), \
                mock.patch.object(drives, "_free_space", return_value=(1024 ** 3, 4 * 1024 ** 3)):
            got = drives.list_drives()
        self.assertEqual([d.letter for d in got], ["C:", "D:"])

    def test_includes_removable_when_asked(self):
        exists = {"C:\\": True, "E:\\": True}
        types = {"C:": drives.DRIVE_FIXED, "E:": drives.DRIVE_REMOVABLE}
        with mock.patch.object(drives.os.path, "exists", side_effect=lambda p: exists.get(p, False)), \
                mock.patch.object(drives, "_drive_type", side_effect=lambda root: types[root[:2]]), \
                mock.patch.object(drives, "_free_space", return_value=(0, 0)):
            got = drives.list_drives(fixed_only=False)
        self.assertEqual([d.letter for d in got], ["C:", "E:"])


class ScanRootsTests(unittest.TestCase):
    def test_system_drive_uses_user_profile(self):
        home = os.environ.get("USERPROFILE", "")
        if not os.path.isdir(home):
            self.skipTest("没有用户目录可测")
        roots = drives.scan_roots(os.environ.get("SystemDrive", "C:"))
        self.assertEqual(roots, [home])

    def test_other_drive_uses_root(self):
        others = [d for d in drives.list_drives() if d.letter.lower() != os.environ.get("SystemDrive", "C:").lower()[:2]]
        if not others:
            self.skipTest("本机只有系统盘")
        roots = drives.scan_roots(others[0].letter)
        self.assertEqual(roots, [others[0].root])
