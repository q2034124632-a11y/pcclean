"""其他盘垃圾扫描/清理的测试（只碰临时目录）。"""

from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest

from core import driveclean, guard


def touch(path: str, size: int = 64) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(b"x" * size)


def age(path: str, days: int) -> None:
    stamp = time.time() - days * 86400
    os.utime(path, (stamp, stamp))


class StrayTempfileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="pcclean_junk_")
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_only_old_temp_files_within_depth(self) -> None:
        old = os.path.join(self.root, "Downloads", "a.tmp")
        touch(old, 100)
        age(old, 10)
        fresh = os.path.join(self.root, "Downloads", "b.tmp")
        touch(fresh, 100)
        deep = os.path.join(self.root, "a", "b", "c", "d", "deep.tmp")
        touch(deep, 100)
        age(deep, 10)
        other = os.path.join(self.root, "Downloads", "keep.bak")
        touch(other, 100)
        age(other, 10)

        items = driveclean._stray_tempfiles("D", self.root, min_age_days=7)
        paths = {path for item in items for path in item.paths}
        self.assertIn(old, paths)
        self.assertNotIn(fresh, paths)
        self.assertNotIn(deep, paths)
        self.assertNotIn(other, paths)
        self.assertTrue(all(item.movable for item in items))

    def test_skips_windows_and_program_files(self) -> None:
        bad = os.path.join(self.root, "Windows", "x.tmp")
        touch(bad, 10)
        age(bad, 30)
        good = os.path.join(self.root, "Data", "y.tmp")
        touch(good, 10)
        age(good, 30)
        items = driveclean._stray_tempfiles("D", self.root, min_age_days=7)
        paths = {path for item in items for path in item.paths}
        self.assertNotIn(bad, paths)
        self.assertIn(good, paths)


class UpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="pcclean_upg_")
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_detects_windows_old(self) -> None:
        winold = os.path.join(self.root, "Windows.old", "Windows", "x.dll")
        touch(winold, 2048)
        items = driveclean._upgrade_items("D", self.root)
        names = {item.name for item in items}
        self.assertTrue(any("Windows.old" in name for name in names))
        self.assertTrue(all(item.movable for item in items))

    def test_ignores_unrelated_dirs(self) -> None:
        touch(os.path.join(self.root, "Movies", "a.mkv"), 100)
        self.assertEqual(driveclean._upgrade_items("D", self.root), [])


class TempDirTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="pcclean_tmpd_")
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_matches_temp_names_only(self) -> None:
        touch(os.path.join(self.root, "Temp", "a.tmp"), 100)
        touch(os.path.join(self.root, "tmp", "b.tmp"), 100)
        touch(os.path.join(self.root, "Data", "c.tmp"), 100)
        names = {item.name for item in driveclean._temp_dir_items("D", self.root)}
        self.assertEqual(len(names), 2)
        self.assertTrue(all("Temp" in name or "tmp" in name for name in names))


class RecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="pcclean_rec_")
        self.addCleanup(shutil.rmtree, self.root, True)

    def test_recycle_is_hint_only_and_system_drive_skipped(self) -> None:
        touch(os.path.join(self.root, "$Recycle.Bin", "x.dat"), 256)
        item = driveclean._recycle_item("D", self.root)
        self.assertIsNotNone(item)
        self.assertFalse(item.movable)
        self.assertFalse(item.default_on)
        system = guard.system_drive()
        self.assertIsNone(driveclean._recycle_item(system, self.root))

    def test_total_of_ignores_hint_items(self) -> None:
        touch(os.path.join(self.root, "$Recycle.Bin", "x.dat"), 256)
        item = driveclean._recycle_item("D", self.root)
        self.assertEqual(driveclean.total_of([item]), 0)


class GuardJunkBaseTests(unittest.TestCase):
    def test_data_drives_excludes_system_drive(self) -> None:
        letters = [letter for letter, _root in driveclean.data_drives()]
        system = guard.system_drive().rstrip(":\\").upper()
        self.assertNotIn(system, letters)
        self.assertIn(system, [letter for letter, _root in driveclean.data_drives(include_system=True)])

    def test_junk_bases_allowed_but_not_system_dirs(self) -> None:
        for path in (r"D:\Temp", r"D:\Windows.old", r"D:\$WINDOWS.~BT", r"D:\ESD\Download"):
            ok, _reason = guard.validate_base_dir(path)
            self.assertTrue(ok, path)
        for path in (r"D:\Program Files\app", r"D:\Windows", r"C:\Windows\System32"):
            ok, _reason = guard.validate_base_dir(path)
            self.assertFalse(ok, path)


class CleanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.home = tempfile.mkdtemp(prefix="pcclean_junkhome_")
        self.addCleanup(shutil.rmtree, self.home, True)
        self.env = mock_env("PCCLEAN_HOME", self.home)
        self.env.__enter__()

    def tearDown(self) -> None:
        self.env.stop()
        from core import paths

        paths.data_dir.cache_clear()

    def test_clean_moves_only_movable(self) -> None:
        work = os.path.join(self.home, "work")
        box = os.path.join(work, "box")
        touch(os.path.join(box, "old.tmp"), 128)
        hint = driveclean.JunkItem(
            kind="recycle", name="回收站（D 盘）", path=os.path.join(work, "recycle"),
            size=10, files=1, risk="medium", default_on=False,
            note="", paths=[], movable=False,
        )
        real = driveclean.JunkItem(
            kind="stray", name="散落的临时文件（1 个）", path=box,
            size=128, files=1, risk="low", default_on=True, note="",
            paths=[os.path.join(box, "old.tmp")], movable=True,
        )
        os.makedirs(hint.path, exist_ok=True)
        moved, failed, errors = driveclean.clean([hint, real])
        self.assertEqual((moved, failed), (1, 0), errors)
        self.assertFalse(os.path.exists(os.path.join(box, "old.tmp")))

        from core.cleaner import Quarantine

        quarantine = Quarantine()
        restored, _failed, errors = quarantine.restore(quarantine.list_batches()[0]["id"])
        self.assertGreaterEqual(restored, 1, errors)
        self.assertTrue(os.path.exists(os.path.join(box, "old.tmp")))


class EnvPatch:
    def __init__(self, key: str, value: str) -> None:
        self.key = key
        self.value = value

    def __enter__(self):
        self.old = os.environ.get(self.key)
        os.environ[self.key] = self.value
        from core import paths

        paths.data_dir.cache_clear()
        return self

    def stop(self) -> None:
        self.__exit__(None, None, None)

    def __exit__(self, *exc) -> None:
        if self.old is None:
            os.environ.pop(self.key, None)
        else:
            os.environ[self.key] = self.old
        from core import paths

        paths.data_dir.cache_clear()


def mock_env(key: str, value: str) -> EnvPatch:
    return EnvPatch(key, value)


if __name__ == "__main__":
    unittest.main()
