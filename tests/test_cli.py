"""命令行入口回归测试。

之前出过一次事故：main() 里用了 args.scan，但 argparse 没定义 --scan，
结果是 `PCClean.exe --scan` 和 README 里写的命令全部直接 AttributeError。
这类"参数没定义 / 参数改名"的问题必须由测试盯住。
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402
from core import paths, scanner  # noqa: E402


class CliDispatchTests(unittest.TestCase):
    def test_scan_flag_dispatches(self):
        with mock.patch.object(app, "cli_scan", return_value=0) as called:
            self.assertEqual(app.main(["--scan"]), 0)
        called.assert_called_once()

    def test_scan_json_passes_flag(self):
        with mock.patch.object(app, "cli_scan", return_value=0) as called:
            app.main(["--scan", "--json"])
        self.assertTrue(called.call_args[0][0])

    def test_batches_dispatches(self):
        with mock.patch.object(app, "cli_batches", return_value=0) as called:
            self.assertEqual(app.main(["--batches"]), 0)
        called.assert_called_once()

    def test_adscan_dispatches(self):
        with mock.patch.object(app, "cli_adscan", return_value=0) as called:
            self.assertEqual(app.main(["--adscan"]), 0)
        called.assert_called_once()

    def test_rules_flag_accepted_by_clean(self):
        with mock.patch.object(app, "cli_clean", return_value=0) as called:
            app.main(["--clean", "--rules", "user_temp,inet_cache", "--yes"])
        args = called.call_args[0]
        self.assertEqual(args[0], "user_temp,inet_cache")
        self.assertTrue(args[1])

    def test_unknown_flag_is_rejected(self):
        with self.assertRaises(SystemExit):
            app.main(["--no-such-flag"])

    def test_every_dispatch_flag_has_a_branch(self):
        """每个"只做一件事"的开关都必须有 dispatch 分支。

        出过一次事故：--soft-appx 定义了参数却没写分支，于是它一路落到
        图形界面，命令行看起来"卡住不动"。这里把这类漏网之鱼全钉住。
        """
        cases = {
            "--soft-appx": ("cli_soft", lambda c: c.call_args[0][2] is True),
            "--check-update": ("cli_check_update", None),
            "--pending": ("cli_pending", None),
            "--adscan": ("cli_adscan", None),
            "--soft": ("cli_soft", lambda c: c.call_args[0][2] is False),
            "--large": ("cli_large", None),
            "--dupes": ("cli_dupes", None),
            "--reinstall-info": ("cli_reinstall", None),
            "--startup": ("cli_startup", None),
            "--about": ("cli_about", None),
            "--feedback": ("cli_feedback", None),
            "--download-update": ("cli_download_update", None),
        }
        for flag, (target, check) in cases.items():
            with self.subTest(flag=flag), mock.patch.object(app, target, return_value=0) as called:
                argv = [flag]
                if flag == "--download-update":
                    argv.append("https://example.com/PCClean.zip")
                self.assertEqual(app.main(argv), 0)
                called.assert_called_once()
                if flag == "--download-update":
                    self.assertEqual(called.call_args[0][0], "https://example.com/PCClean.zip")
                if check is not None:
                    self.assertTrue(check(called), f"{flag} 没把参数传对")


class CliGuardTests(unittest.TestCase):
    """参数写错不能崩栈，也不能静默成功。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean-cli-")
        self.old_home = os.environ.get("PCCLEAN_HOME")
        os.environ["PCCLEAN_HOME"] = self.tmp
        paths.data_dir.cache_clear()

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("PCCLEAN_HOME", None)
        else:
            os.environ["PCCLEAN_HOME"] = self.old_home
        paths.data_dir.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_restore_unknown_batch_returns_1_without_traceback(self):
        self.assertEqual(app.cli_restore("no-such-batch"), 1)

    def test_purge_unknown_batch_returns_1_without_traceback(self):
        self.assertEqual(app.cli_purge("no-such-batch"), 1)

    def test_purge_all_is_accepted(self):
        self.assertEqual(app.cli_purge("all"), 0)

    def test_clean_without_tty_refuses_instead_of_crashing(self):
        item = scanner.Item(path=os.path.join(self.tmp, "x.tmp"), size=1, is_dir=False, mtime=0, rule_id="t")
        result = scanner.ScanResult(rules=[scanner.RuleScan(rule=mock.Mock(id="t"), items=[item])])
        with mock.patch.object(app.scanner, "scan_all", return_value=result), mock.patch(
            "builtins.input", side_effect=EOFError
        ), mock.patch.object(app, "Quarantine") as quarantine:
            self.assertEqual(app.cli_clean("all", assume_yes=False, dry_run=False), 1)
        quarantine.assert_not_called()


if __name__ == "__main__":
    unittest.main()
