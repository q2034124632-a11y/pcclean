# -*- coding: utf-8 -*-
"""网页通知白名单：解析 / 移除 / 打开设置页。"""
import json
import os
import tempfile
import unittest
from unittest import mock

from core import notify


PREFS = {
    "profile": {
        "content_settings": {
            "exceptions": {
                "notifications": {
                    "https://ads.example.com:443,*": {"setting": 1, "last_modified": "13340000000000000"},
                    "https://news.example.com:443,*": {"setting": 1, "last_modified": "13330000000000000"},
                    "https://blocked.example.com:443,*": {"setting": 2, "last_modified": "13320000000000000"},
                }
            }
        }
    },
    "other": 1,
}


class ParseTests(unittest.TestCase):
    def test_allows_and_blocks(self):
        sites = notify.parse_prefs(json.dumps(PREFS), "Edge", "Default", "p.json")
        self.assertEqual(len(sites), 3)
        allowed = notify.allowed_sites(sites)
        self.assertEqual(len(allowed), 2)
        # 允许的排在前面，按时间倒序
        self.assertEqual(sites[0].site, "ads.example.com")
        self.assertEqual(sites[1].site, "news.example.com")

    def test_site_from_pattern_variants(self):
        self.assertEqual(notify._site_from_pattern("https://a.com:443,*"), "a.com")
        self.assertEqual(notify._site_from_pattern("a.com,*,*"), "a.com")
        self.assertEqual(notify._site_from_pattern("http://b.cn/path,*"), "b.cn")

    def test_bad_json_returns_empty(self):
        self.assertEqual(notify.parse_prefs("{not json", "Edge"), [])
        self.assertEqual(notify.parse_prefs("[]", "Edge"), [])

    def test_unknown_setting_skipped(self):
        raw = json.dumps({"profile": {"content_settings": {"exceptions": {"notifications": {
            "https://x.com:443,*": {"setting": 9}
        }}}}})
        self.assertEqual(notify.parse_prefs(raw, "Edge"), [])

    def test_when_converted(self):
        sites = notify.parse_prefs(json.dumps(PREFS), "Edge")
        self.assertGreater(sites[0].last_modified, 1_600_000_000)
        self.assertIn("20", sites[0].when_text)


class RemoveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "Preferences")
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(PREFS, fh)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_removes_only_selected_and_backs_up(self):
        sites = notify.parse_prefs(json.dumps(PREFS), "Edge", "Default", self.path)
        target = [s for s in sites if s.site == "ads.example.com"]
        with mock.patch.object(notify, "browser_running", return_value=False):
            removed, problems = notify.remove_sites(target)
        self.assertEqual(removed, 1)
        self.assertEqual(problems, [])
        data = json.load(open(self.path, encoding="utf-8"))
        exceptions = data["profile"]["content_settings"]["exceptions"]["notifications"]
        self.assertNotIn("https://ads.example.com:443,*", exceptions)
        self.assertIn("https://news.example.com:443,*", exceptions)
        backups = os.listdir(os.path.join(self.tmp, "PCCleanBackup"))
        self.assertEqual(len(backups), 1)

    def test_refuses_when_browser_running(self):
        sites = notify.parse_prefs(json.dumps(PREFS), "Edge", "Default", self.path)
        with mock.patch.object(notify, "browser_running", return_value=True):
            removed, problems = notify.remove_sites(sites)
        self.assertEqual(removed, 0)
        self.assertTrue(any("正在运行" in p for p in problems))
        data = json.load(open(self.path, encoding="utf-8"))
        self.assertEqual(
            len(data["profile"]["content_settings"]["exceptions"]["notifications"]), 3
        )

    def test_missing_file_reports(self):
        removed, problems = notify.remove_sites(
            [notify.NotifySite("Edge", "Default", os.path.join(self.tmp, "nope"), "p", "a.com", 1, 0)]
        )
        self.assertEqual(removed, 0)
        self.assertTrue(problems)

    def test_summarize_counts(self):
        sites = notify.parse_prefs(json.dumps(PREFS), "Edge")
        text = notify.summarize(sites)
        self.assertIn("2 个域名", text)


class SettingsTests(unittest.TestCase):
    def test_settings_available_has_system_entry(self):
        with mock.patch.object(notify, "installed_browsers", return_value=[("Edge", r"C:\e\msedge.exe")]):
            items = notify.settings_available()
        keys = [k for _label, k in items]
        self.assertIn("Edge", keys)
        self.assertIn("system", keys)

    def test_open_unknown_browser(self):
        ok, message = notify.open_notification_settings("Safari")
        self.assertFalse(ok)
        self.assertIn("不认识", message)

    def test_open_missing_browser(self):
        with mock.patch.object(notify, "installed_browsers", return_value=[]):
            ok, message = notify.open_notification_settings("Edge")
        self.assertFalse(ok)
        self.assertIn("没找到", message)

    def test_open_launches_exe_with_url(self):
        with mock.patch.object(notify, "installed_browsers", return_value=[("Edge", r"C:\e\msedge.exe")]), \
             mock.patch.object(notify.subprocess, "Popen") as popen:
            ok, message = notify.open_notification_settings("Edge")
        self.assertTrue(ok)
        self.assertIn("edge://settings/content/notifications", message)
        args = popen.call_args[0][0]
        self.assertEqual(args[0], r"C:\e\msedge.exe")
        self.assertIn("edge://settings/content/notifications", args[1])

    def test_open_system_settings(self):
        with mock.patch.object(notify.os, "startfile", create=True) as startfile:
            ok, message = notify.open_system_notifications()
        self.assertTrue(ok)
        startfile.assert_called_with("ms-settings:notifications")


if __name__ == "__main__":
    unittest.main()
