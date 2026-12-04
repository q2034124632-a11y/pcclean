"""界面状态逻辑的单元测试（不需要真的开窗口）。

排序和三类勾选标记是纯逻辑，能脱离 Tk 测的都在这里测掉；
真正点表头、点分类行的行为由 tools\smoke_gui.py 覆盖。
"""

import os
import shutil
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app as app_mod  # noqa: E402
from core.rules import RISK_HIGH, RISK_LOW, RISK_MEDIUM  # noqa: E402


def _scan(rule_id: str, size: int, risk: str):
    return SimpleNamespace(
        rule=SimpleNamespace(id=rule_id, name=rule_id, risk=risk),
        total_size=size,
    )


class SortRulesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = [
            _scan("small", 10, RISK_LOW),
            _scan("huge", 900, RISK_HIGH),
            _scan("mid", 120, RISK_MEDIUM),
        ]

    def test_default_keeps_original_order(self) -> None:
        out = app_mod.sort_rules(self.rules, "default", False)
        self.assertEqual([rs.rule.id for rs in out], ["small", "huge", "mid"])

    def test_size_descending(self) -> None:
        out = app_mod.sort_rules(self.rules, "size", True)
        self.assertEqual([rs.rule.id for rs in out], ["huge", "mid", "small"])

    def test_size_ascending(self) -> None:
        out = app_mod.sort_rules(self.rules, "size", False)
        self.assertEqual([rs.rule.id for rs in out], ["small", "mid", "huge"])

    def test_risk_high_first(self) -> None:
        out = app_mod.sort_rules(self.rules, "risk", True)
        self.assertEqual([rs.rule.id for rs in out], ["huge", "mid", "small"])

    def test_risk_low_first(self) -> None:
        out = app_mod.sort_rules(self.rules, "risk", False)
        self.assertEqual([rs.rule.id for rs in out], ["small", "mid", "huge"])

    def test_does_not_mutate_input(self) -> None:
        app_mod.sort_rules(self.rules, "size", True)
        self.assertEqual([rs.rule.id for rs in self.rules], ["small", "huge", "mid"])

    def test_unknown_key_is_passthrough(self) -> None:
        out = app_mod.sort_rules(self.rules, "whatever", True)
        self.assertEqual(len(out), 3)

    def test_missing_size_does_not_crash(self) -> None:
        broken = [SimpleNamespace(rule=SimpleNamespace(id="x", risk=RISK_LOW))]
        out = app_mod.sort_rules(broken, "size", True)
        self.assertEqual(len(out), 1)


class FolderOpenTests(unittest.TestCase):
    """「打开隔离区」不能因为目录还没建过就报错。

    出过一次线上抱怨：新装完点「打开隔离区」，弹「系统找不到指定的文件」——
    `Quarantine()` 只算路径、不建目录，第一次清理之前那个目录确实不存在。
    """

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="pcclean-open-")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_missing_dir_is_created_then_opened(self) -> None:
        target = os.path.join(self.tmp, "quarantine", "batches")
        with mock.patch.object(app_mod.os, "startfile") as start:
            ok = app_mod._open_folder(target)
        self.assertTrue(ok)
        self.assertTrue(os.path.isdir(target))
        start.assert_called_once_with(target)

    def test_existing_dir_opens_without_touching_it(self) -> None:
        with mock.patch.object(app_mod.os, "startfile") as start:
            ok = app_mod._open_folder(self.tmp)
        self.assertTrue(ok)
        start.assert_called_once_with(self.tmp)

    def test_startfile_failure_falls_back_to_explorer(self) -> None:
        with mock.patch.object(app_mod.os, "startfile", side_effect=OSError("拒绝访问")), \
                mock.patch.object(app_mod.subprocess, "Popen") as popen:
            ok = app_mod._open_folder(self.tmp)
        self.assertTrue(ok)
        popen.assert_called_once()
        self.assertEqual(popen.call_args[0][0][0], "explorer")

    def test_startfile_failure_is_reported(self) -> None:
        with mock.patch.object(app_mod.os, "startfile", side_effect=OSError("拒绝访问")), \
                mock.patch.object(app_mod.subprocess, "Popen", side_effect=OSError("没有 explorer")), \
                mock.patch.object(app_mod.messagebox, "showerror") as err:
            ok = app_mod._open_folder(self.tmp)
        self.assertFalse(ok)
        self.assertIn("拒绝访问", err.call_args[0][1])

    def test_impossible_path_does_not_call_startfile(self) -> None:
        blocker = os.path.join(self.tmp, "file.txt")
        with open(blocker, "w", encoding="utf-8") as fh:
            fh.write("x")
        with mock.patch.object(app_mod.os, "startfile") as start, \
                mock.patch.object(app_mod.messagebox, "showerror") as err:
            ok = app_mod._open_folder(os.path.join(blocker, "sub"))
        self.assertFalse(ok)
        self.assertFalse(start.called)
        self.assertTrue(err.called)


if __name__ == "__main__":
    unittest.main()
