#!/usr/bin/env python3
"""左侧「用法 + 按钮说明」栏：内容齐全、按钮都有说明。

运行：py tests\\test_sidebar.py
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import app  # noqa: E402


class SidebarContentTests(unittest.TestCase):
    def test_text_has_usage_steps_and_headings(self):
        text = app.sidebar_text()
        self.assertIn("怎么用", text)
        self.assertIn("按钮是干什么的", text)
        self.assertIn("安全底线", text)
        for step in app.USAGE_STEPS:
            self.assertIn(step, text)

    def test_every_button_has_help(self):
        text = app.sidebar_text()
        labels = [name for name, _desc in app.BUTTON_HELP]
        for label in labels:
            self.assertIn(label, text)
        # 主界面上真正出现的按钮都应该有说明（不含「用法」这种纯开关）
        for label in (
            "扫描",
            "清理选中",
            "以管理员身份重试",
            "还原上次",
            "清空隔离区",
            "打开隔离区",
            "隔离区位置",
            "广告弹窗检查",
            "软件管理",
            "检查更新",
            "导出诊断",
            "大文件",
            "重复文件",
            "磁盘空间",
            "重装向导",
            "启动项管理",
        ):
            self.assertIn(label, labels, f"侧栏漏了「{label}」的说明")

    def test_help_is_short_enough_to_read(self):
        for name, desc in app.BUTTON_HELP:
            self.assertLessEqual(len(desc), 28, f"「{name}」的说明太长了")

    def test_text_is_plain_and_has_bullets(self):
        text = app.sidebar_text()
        self.assertNotIn("\t", text)
        self.assertGreaterEqual(text.count("·"), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
