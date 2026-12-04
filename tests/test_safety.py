#!/usr/bin/env python3
"""安全护栏与隔离区回归测试。

只跑无副作用的用例：不碰真实系统目录，全部在临时沙箱里执行。
运行：py tests\\test_safety.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import guard, scanner  # noqa: E402
from core.cleaner import Quarantine  # noqa: E402
from core.rules import Rule  # noqa: E402


class GuardTests(unittest.TestCase):
    def test_other_drive_system_dirs_rejected(self):
        """双系统机器上 D:\\Windows\\System32 和 C 盘一样危险。"""
        for bad in (
            "D:\\Windows\\System32",
            "D:\\Windows",
            "D:\\",
            "D:\\Program Files\\App",
            "D:\\Users\\bob\\Documents",
            "D:\\$Recycle.Bin\\$R123",
        ):
            with self.subTest(path=bad):
                ok, reason = guard.validate_base_dir(bad)
                self.assertFalse(ok, "%s 应被拒绝：%s" % (bad, reason))

    def test_other_drive_user_folder_allowed(self):
        """数据盘上 D:\\电影 这种两层目录允许（但盘根不行）。"""
        ok, reason = guard.validate_base_dir("D:\\Movies")
        self.assertTrue(ok, reason)
        ok, _reason = guard.validate_base_dir("D:\\Movies\\a.txt")
        self.assertTrue(ok, "文件所在目录也可以作为移动基底")

    def test_target_on_other_drive_protected(self):
        ok, reason = guard.validate_target("D:\\Windows\\System32\\drivers", "D:\\Windows\\Temp")
        self.assertFalse(ok, reason)


    def test_rejects_system_dirs(self):
        for bad in (
            r"C:\Windows",
            r"C:\Windows\System32",
            r"C:\Windows\System32\config",
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            "C:\\",
            r"C:\Users",
        ):
            with self.subTest(path=bad):
                ok, _reason = guard.validate_base_dir(bad)
                self.assertFalse(ok, f"{bad} 应被拒绝")

    def test_rejects_shallow_paths(self):
        ok, _reason = guard.validate_base_dir(r"C:\Temp")
        self.assertFalse(ok, "2 层目录应被拒绝")

    def test_allows_windows_temp_but_not_windows(self):
        ok, reason = guard.validate_base_dir(r"C:\Windows\Temp")
        self.assertTrue(ok, reason)
        ok, _reason = guard.validate_base_dir(r"C:\Windows")
        self.assertFalse(ok, "C:\\Windows 本身必须拒绝")

    def test_accepts_deep_temp_dir(self):
        base = str(Path(tempfile.gettempdir()) / "pcclean-sandbox" / "deep")
        ok, reason = guard.validate_base_dir(base)
        self.assertTrue(ok, reason)

    def test_rejects_user_datadir_targets(self):
        base = r"C:\Users\someone\AppData\Local\Temp"
        ok, _reason = guard.validate_target(r"C:\Users\someone\Documents\report.docx", base)
        self.assertFalse(ok)

    def test_rejects_protected_names(self):
        base = str(Path(tempfile.gettempdir()) / "pcclean-sandbox" / "deep")
        ok, _reason = guard.validate_target(os.path.join(base, "pagefile.sys"), base)
        self.assertFalse(ok)

    def test_accepts_plain_file_in_base(self):
        base = str(Path(tempfile.gettempdir()) / "pcclean-sandbox" / "deep")
        ok, reason = guard.validate_target(os.path.join(base, "a.tmp"), base)
        self.assertTrue(ok, reason)


class QuarantineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pcclean-test-"))
        self.q = Quarantine(root=str(self.tmp / "q"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_roundtrip_restores_content(self):
        src_dir = self.tmp / "src"
        src_dir.mkdir()
        target = src_dir / "note.txt"
        target.write_text("hello pcclean", encoding="utf-8")
        items = [
            scanner.Item(
                path=str(target),
                size=target.stat().st_size,
                is_dir=False,
                mtime=target.stat().st_mtime,
                rule_id="sandbox",
                base=str(src_dir),
            )
        ]
        batch = self.q.create_batch()
        outcome = self.q.quarantine(items, batch)
        self.assertEqual(outcome.moved, 1)
        self.assertFalse(target.exists(), "文件应已被移走")
        self.assertEqual(outcome.freed, len("hello pcclean"))

        ok, failed, _errors = self.q.restore(batch)
        self.assertEqual((ok, failed), (1, 0))
        self.assertTrue(target.exists(), "还原后文件应回到原位")
        self.assertEqual(target.read_text(encoding="utf-8"), "hello pcclean")

    def test_purge_removes_batch(self):
        src = self.tmp / "src2"
        src.mkdir()
        f = src / "junk.tmp"
        f.write_bytes(b"x" * 1024)
        items = [
            scanner.Item(str(f), 1024, False, f.stat().st_mtime, "sandbox", str(src))
        ]
        batch = self.q.create_batch()
        self.q.quarantine(items, batch)
        self.assertTrue(self.q.purge(batch))
        self.assertEqual(self.q.list_batches(), [])

    def test_total_size_counts_quarantined_files(self):
        self.assertEqual(self.q.total_size(), 0)
        src = self.tmp / "src3"
        src.mkdir()
        f = src / "big.tmp"
        f.write_bytes(b"y" * 4096)
        batch = self.q.create_batch()
        self.q.quarantine(
            [scanner.Item(str(f), 4096, False, f.stat().st_mtime, "sandbox", str(src))], batch
        )
        self.assertEqual(self.q.total_size(), 4096)
        self.assertFalse(f.exists(), "文件应已搬走")

    def test_restored_files_stop_counting_as_occupied(self):
        """还原回原处的文件不能再算进"隔离区占用"（否则界面永远显示 3.5GB）。"""
        src = self.tmp / "src3b"
        src.mkdir()
        f = src / "back.tmp"
        f.write_bytes(b"z" * 2048)
        batch = self.q.create_batch()
        self.q.quarantine(
            [scanner.Item(str(f), 2048, False, f.stat().st_mtime, "sandbox", str(src))], batch
        )
        self.assertEqual(self.q.total_size(), 2048)
        self.q.restore(batch)
        self.assertTrue(f.exists(), "文件应已还原")
        self.assertEqual(self.q.total_size(), 0, "还原后不应再计占用")
        self.assertEqual(self.q.list_batches()[0]["restorable"], 0)

    def test_purge_all_clears_every_batch(self):
        for i in range(2):
            src = self.tmp / f"src4{i}"
            src.mkdir()
            f = src / "j.tmp"
            f.write_bytes(b"z" * 100)
            batch = self.q.create_batch()
            self.q.quarantine(
                [scanner.Item(str(f), 100, False, f.stat().st_mtime, "sandbox", str(src))], batch
            )
        self.assertEqual(len(self.q.list_batches()), 2)
        self.assertEqual(self.q.purge_all(), (2, 0))
        self.assertEqual(self.q.list_batches(), [])
        self.assertEqual(self.q.total_size(), 0)

    def test_pending_reboot_entries_survive_until_file_gone(self):
        target = self.tmp / "locked.log"
        target.write_bytes(b"q" * 2048)
        batch = self.q.create_batch()
        data = self.q.read_manifest(batch)
        data["entries"].append(
            {
                "seq": 1,
                "original": str(target),
                "stored": "",
                "size": 2048,
                "is_dir": False,
                "rule_id": "system_logs",
                "status": "pending_reboot",
                "moved_at": "2026-12-02 10:00:00",
            }
        )
        self.q._write_manifest(batch, data)

        pending = self.q.pending_reboot_entries()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["path"], str(target))
        self.assertEqual(pending[0]["size"], 2048)

        # 重启后再看：文件没了就不该继续挂在界面上，状态要落成 gone_after_reboot
        target.unlink()
        self.assertEqual(self.q.pending_reboot_entries(), [])
        statuses = [e["status"] for e in self.q.read_manifest(batch)["entries"]]
        self.assertIn("gone_after_reboot", statuses)


class ScannerTests(unittest.TestCase):
    def test_scan_contents_mode(self):
        base = Path(tempfile.mkdtemp(prefix="pcclean-scan-"))
        try:
            (base / "a.tmp").write_bytes(b"1" * 100)
            (base / "b.log").write_bytes(b"2" * 50)
            rule = Rule(
                id="sandbox",
                name="沙箱",
                category="测试",
                risk="low",
                mode="contents",
                paths=[str(base)],
                patterns=["*.tmp", "*.log"],
                default_on=False,
            )
            rs = scanner.scan_rule(rule)
            self.assertEqual(len(rs.items), 2)
            self.assertEqual(rs.total_size, 150)
        finally:
            shutil.rmtree(base, ignore_errors=True)

    def test_missing_path_is_skipped_not_crash(self):
        rule = Rule(
            id="ghost",
            name="不存在",
            category="测试",
            risk="low",
            mode="contents",
            paths=[r"C:\definitely-not-here-xyz"],
            patterns=["*"],
            default_on=False,
        )
        rs = scanner.scan_rule(rule)
        self.assertEqual(rs.items, [])

    def test_cancelled_scan_returns_without_visiting_rules(self):
        import threading

        event = threading.Event()
        event.set()
        result = scanner.scan_all(cancel=event)
        self.assertEqual(result.rules, [], "取消后不应再逐条扫规则")
        self.assertLess(result.elapsed, 5.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
