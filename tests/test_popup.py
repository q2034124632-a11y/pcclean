# -*- coding: utf-8 -*-
"""弹窗诊断的单测：只测纯逻辑（不真的去枚举窗口）。"""

import os
import unittest

from core import popup


class FakeWin:
    def __init__(self, exe="ad.exe", pid=1234, title="今日推荐", path=r"D:\Apps\ad\ad.exe",
                 class_name="Chrome_WidgetWin_1"):
        self.exe = exe
        self.pid = pid
        self.title = title
        self.path = path
        self.class_name = class_name
        self.folder = os.path.dirname(path) if path else ""


class FakeFinding:
    def __init__(self, title, detail="", location=""):
        self.title = title
        self.detail = detail
        self.location = location


class FakeStartup:
    def __init__(self, name, command, location="", source="run"):
        self.name = name
        self.command = command
        self.location = location
        self.source = source


class ExeNameTests(unittest.TestCase):
    def test_basename(self):
        self.assertEqual(popup.exe_name(r"D:\Apps\ad\ad.exe"), "ad.exe")

    def test_empty(self):
        self.assertEqual(popup.exe_name(""), "")


class MatchTests(unittest.TestCase):
    def test_matches_startup_command(self):
        win = FakeWin(exe="ad.exe")
        hits = popup.match_sources(win, [FakeStartup("广告助手", r'C:\Temp\ad.exe --silent', r"HKCU\...\Run")])
        self.assertEqual(len(hits), 1)
        self.assertIn("广告助手", hits[0])

    def test_matches_finding_detail(self):
        win = FakeWin(exe="ad.exe")
        hits = popup.match_sources(win, [FakeFinding("计划任务", "命令：C:\\Temp\\ad.exe", r"\Evil")])
        self.assertEqual(len(hits), 1)

    def test_no_match_is_empty(self):
        win = FakeWin(exe="ad.exe")
        self.assertEqual(popup.match_sources(win, [FakeStartup("别的", r"C:\Temp\other.exe")]), [])

    def test_no_exe_returns_empty(self):
        self.assertEqual(popup.match_sources(FakeWin(exe=""), [FakeStartup("x", "ad.exe")]), [])

    def test_case_insensitive(self):
        win = FakeWin(exe="AD.EXE")
        hits = popup.match_sources(win, [FakeStartup("广告", r"C:\Temp\ad.exe")])
        self.assertEqual(len(hits), 1)


class DescribeTests(unittest.TestCase):
    def test_none_window_explains_countdown(self):
        text = popup.describe(None, [])
        self.assertIn("没抓到窗口", text)
        self.assertIn("3 秒", text)

    def test_hit_tells_disable_path(self):
        win = FakeWin()
        text = popup.describe(win, [FakeStartup("广告助手", r"D:\Apps\ad\ad.exe")])
        self.assertIn("ad.exe", text)
        self.assertIn("PID 1234", text)
        self.assertIn("启动项管理", text)

    def test_always_says_why_and_where(self):
        win = FakeWin()
        text = popup.describe(win, [])
        self.assertIn("为什么我们不能替你关掉", text)
        self.assertIn("你自己去哪儿关", text)

    def test_missing_path_is_honest(self):
        win = FakeWin(path="", exe="")
        text = popup.describe(win, [])
        self.assertIn("读不到路径", text)


class SettingsHintTests(unittest.TestCase):
    def test_known_software(self):
        win = FakeWin(exe="Thunder.exe", path=r"C:\Program Files\Thunder\Thunder.exe")
        name, hint = popup.settings_hint(win)
        self.assertEqual(name, "迅雷")
        self.assertIn("设置", hint)

    def test_unknown_software_returns_empty(self):
        win = FakeWin(exe="weird.exe", title="某弹窗", path=r"D:\x\weird.exe")
        self.assertEqual(popup.settings_hint(win), ("", ""))

    def test_browser_uses_browser_hint(self):
        win = FakeWin(exe="msedge.exe", title="通知", path=r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
        self.assertTrue(popup.looks_like_browser(win))
        self.assertIn("notifications", popup.describe_settings(win))

    def test_unknown_gets_generic_hint_not_fake_name(self):
        win = FakeWin(exe="weird.exe", title="某弹窗", path=r"D:\x\weird.exe")
        text = popup.describe_settings(win)
        self.assertIn("设置", text)
        self.assertNotIn("迅雷", text)

    def test_launch_target_requires_existing_file(self):
        win = FakeWin(path=r"D:\definitely\not\here.exe")
        self.assertEqual(popup.launch_target(win), "")
        self.assertEqual(popup.launch_target(FakeWin(path="")), "")


class WhyTests(unittest.TestCase):
    def test_out_of_startup_says_main_program(self):
        reasons = popup.why_cannot_disable(FakeWin(), [], False)
        self.assertTrue(any("主程序" in r for r in reasons))

    def test_service_source_explained(self):
        win = FakeWin(exe="helper.exe")
        reasons = popup.why_cannot_disable(
            win, [FakeStartup("helper", r'C:\Apps\helper.exe daemon', r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services", "service")], True
        )
        self.assertTrue(any("服务" in r for r in reasons))

    def test_browser_explained(self):
        win = FakeWin(exe="chrome.exe")
        reasons = popup.why_cannot_disable(win, [], False)
        self.assertTrue(any("网页通知" in r for r in reasons))

    def test_protected_dir_needs_admin(self):
        win = FakeWin(exe="a.exe", path=r"C:\Program Files\A\a.exe")
        reasons = popup.why_cannot_disable(win, [], False)
        self.assertTrue(any("管理员" in r for r in reasons))
        reasons_admin = popup.why_cannot_disable(win, [], True)
        self.assertFalse(any("管理员" in r for r in reasons_admin))

    def test_none_window(self):
        self.assertTrue(popup.why_cannot_disable(None, [], False))


class SelfWindowTests(unittest.TestCase):
    def test_self_by_pid(self):
        win = FakeWin(exe="whatever.exe", pid=os.getpid())
        self.assertTrue(popup.is_self(win))

    def test_self_by_exe_name(self):
        import sys
        name = os.path.basename(sys.executable)
        win = FakeWin(exe=name, pid=999999)
        self.assertTrue(popup.is_self(win))

    def test_other_window_not_self(self):
        self.assertFalse(popup.is_self(FakeWin()))

    def test_no_launch_for_self(self):
        win = FakeWin(exe="PCClean.exe", pid=os.getpid(), path=r"D:\软件制作\pcclean\dist\PCClean\PCClean.exe")
        self.assertEqual(popup.launch_target(win), "")

    def test_describe_self_explains_retry(self):
        win = FakeWin(exe="PCClean.exe", pid=os.getpid())
        text = popup.describe(win, [])
        self.assertIn("本工具自己", text)
        self.assertIn("3 秒", text)
        self.assertNotIn("你自己去哪儿关", text)

    def test_none_not_self(self):
        self.assertFalse(popup.is_self(None))


class ToastTests(unittest.TestCase):
    def test_shell_experience_host_is_toast(self):
        win = FakeWin(exe="ShellExperienceHost.exe", pid=100,
                      title="", path=r"C:\Windows\System32\ShellExperienceHost.exe")
        win.class_name = "Windows.UI.Core.CoreWindow"
        self.assertTrue(popup.is_toast_host(win))

    def test_toast_class_without_exe_still_toast(self):
        win = FakeWin(exe="explorer.exe", pid=101, title="", path=r"C:\Windows\explorer.exe")
        win.class_name = "ToastChildWindow"
        self.assertTrue(popup.is_toast_host(win))

    def test_browser_is_not_toast(self):
        win = FakeWin(exe="msedge.exe", pid=102, title="弹窗", path=r"C:\x\msedge.exe")
        win.class_name = "Chrome_WidgetWin_1"
        self.assertFalse(popup.is_toast_host(win))

    def test_describe_toast_explains_browser_settings(self):
        win = FakeWin(exe="ShellExperienceHost.exe", pid=103, title="")
        win.class_name = "Windows.UI.Core.CoreWindow"
        text = popup.describe(win, [])
        self.assertIn("Windows 通知", text)
        self.assertIn("edge://settings/content/notifications", text)
        self.assertNotIn("你自己去哪儿关", text)

    def test_picker_line_has_exe_and_pid(self):
        win = FakeWin(exe="WeChat.exe", pid=4567, title="微信")
        line = popup.describe_window_for_picker(win)
        self.assertIn("微信", line)
        self.assertIn("WeChat.exe", line)
        self.assertIn("4567", line)


if __name__ == "__main__":
    unittest.main()
