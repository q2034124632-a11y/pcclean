#!/usr/bin/env python3
"""广告排查模块回归测试：证据判定、hosts 解析、任务 XML 解析、启动项修复往返。"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import adware  # noqa: E402

SAMPLE_TASK = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>弹出优惠券提醒</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
  </Triggers>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>wscript.exe</Command>
      <Arguments>//B "C:\\Users\\public\\AppData\\Local\\Temp\\ad.vbs"</Arguments>
    </Exec>
  </Actions>
</Task>
"""


class EvidenceTests(unittest.TestCase):
    def test_temp_path_flagged(self):
        sus, why = adware._looks_suspicious('"%TEMP%\\helper.exe" /run')
        self.assertTrue(sus, why)

    def test_script_host_with_url_flagged(self):
        sus, why = adware._looks_suspicious('wscript.exe //B "C:\\Users\\x\\a.vbs"')
        self.assertTrue(sus, why)

    def test_normal_program_not_flagged(self):
        exe = sys.executable
        sus, why = adware._looks_suspicious(f'"{exe}" --autostart')
        self.assertFalse(sus, why)

    def test_exe_path_parsing(self):
        self.assertEqual(adware._exe_path('"C:\\a b\\x.exe" -k'), r"C:\a b\x.exe")
        self.assertEqual(adware._exe_path(r"C:\x\y.exe /silent"), r"C:\x\y.exe")
        self.assertEqual(adware._exe_path(""), "")


class ShortcutTests(unittest.TestCase):
    def test_powershell_ise_not_flagged(self):
        # 真实 ISE 快捷方式里含 "powershell.exe,-113"，不能被当劫持
        strings = [
            r"A@%SystemRoot%\system32\WindowsPowerShell\v1.0\powershell.exe,-113",
            r"%windir%\syswow64\WindowsPowerShell\v1.0\PowerShell_ISE.exe",
        ]
        severity, _ = adware._classify_lnk(strings)
        self.assertIsNone(severity)

    def test_script_target_flagged(self):
        severity, evidence = adware._classify_lnk([r"C:\Users\x\AppData\Local\Temp\ad.vbs"])
        self.assertEqual(severity, adware.SEVERITY_HIGH)
        self.assertIn(".vbs", evidence)

    def test_url_without_exe_flagged(self):
        severity, evidence = adware._classify_lnk(["http://hao.example.com/?src=1"])
        self.assertEqual(severity, adware.SEVERITY_HIGH)

    def test_url_opened_by_shell_flagged(self):
        severity, _ = adware._classify_lnk(
            ["cmd.exe", "/c start http://hao.example.com/?src=1"]
        )
        self.assertEqual(severity, adware.SEVERITY_HIGH)

    def test_legit_program_with_url_in_description(self):
        strings = [r"C:\Program Files\App\app.exe", "帮助文档 http://example.com/help"]
        severity, _ = adware._classify_lnk(strings)
        self.assertIsNone(severity)


class HostsTests(unittest.TestCase):
    def test_parses_only_blocking_entries(self):
        text = "\n".join(
            [
                "# 这是注释",
                "127.0.0.1 localhost",
                "127.0.0.1 hao.ads.example",
                "0.0.0.0 tracker.example # 拦截",
                "192.168.1.10 nas.local",
                "",
            ]
        )
        bad = adware.parse_hosts_suspicious(text)
        hosts = [b[2] for b in bad]
        self.assertIn("hao.ads.example", hosts)
        self.assertIn("tracker.example", hosts)
        self.assertNotIn("localhost", hosts)
        self.assertNotIn("nas.local", hosts)

    def test_line_numbers_are_1_based(self):
        text = "127.0.0.1 localhost\n\n127.0.0.1 bad.example\n"
        bad = adware.parse_hosts_suspicious(text)
        self.assertEqual(bad[0][0], 3)


class TaskParseTests(unittest.TestCase):
    def test_parse_sample_task(self):
        tmp = tempfile.mkdtemp(prefix="pcclean-task-")
        try:
            path = os.path.join(tmp, "Ad Task")
            with open(path, "w", encoding="utf-16") as fh:
                fh.write(SAMPLE_TASK)
            info = adware._parse_task_file(path)
            self.assertIsNotNone(info)
            self.assertEqual(info["command"], "wscript.exe")
            self.assertIn("ad.vbs", info["arguments"])
            self.assertTrue(info["enabled"])
            sus, _why = adware._looks_suspicious(f'{info["command"]} {info["arguments"]}')
            self.assertTrue(sus)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_non_task_file_returns_none(self):
        tmp = tempfile.mkdtemp(prefix="pcclean-task2-")
        try:
            path = os.path.join(tmp, "notatask")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("hello")
            self.assertIsNone(adware._parse_task_file(path))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class _FakeKey:
    def __init__(self, values: dict):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeWinreg:
    """最小注册表替身：沙箱里改不了真实注册表，用它在内存里跑同一套代码。"""

    HKEY_CURRENT_USER = 1
    HKEY_LOCAL_MACHINE = 2
    KEY_READ = 0x20019
    KEY_WRITE = 0x20006
    KEY_WOW64_64KEY = 0x100

    def __init__(self):
        self.store: dict[tuple[int, str], dict[str, str]] = {}

    def set_value(self, hive: int, sub: str, name: str, value: str) -> None:
        self.store.setdefault((hive, sub), {})[name] = value

    def OpenKey(self, hive, sub, reserved=0, access=0):
        return _FakeKey(self.store.setdefault((hive, sub), {}))

    def EnumValue(self, key, index):
        items = list(key.values.items())
        if index >= len(items):
            raise OSError(259, "No more data is available.")
        name, value = items[index]
        return name, value, 1

    def DeleteValue(self, key, name):
        if name not in key.values:
            raise OSError(2, "The system cannot find the file specified.")
        del key.values[name]

    def QueryValueEx(self, key, name):
        if name not in key.values:
            raise OSError(2, "The system cannot find the file specified.")
        return key.values[name], 1


class StartupFixTests(unittest.TestCase):
    """用假注册表验证扫描、修复、备份、重复修复的完整流程。"""

    RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
    NAME = "PCCleanTestAdwareEntry"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean-backup-")
        self.fake = FakeWinreg()
        self.fake.set_value(
            FakeWinreg.HKEY_CURRENT_USER, self.RUN, self.NAME, r"%TEMP%\q7z9x2.exe"
        )
        self.patcher = mock.patch.object(adware, "winreg", self.fake)
        self.patcher.start()
        # 固定 TEMP，避免测试依赖跑测试的机器把 TEMP 设到哪里
        self.env_patcher = mock.patch.dict(
            os.environ,
            {
                "TEMP": r"C:\Users\tester\AppData\Local\Temp",
                "TMP": r"C:\Users\tester\AppData\Local\Temp",
            },
        )
        self.env_patcher.start()

    def tearDown(self):
        self.env_patcher.stop()
        self.patcher.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _findings(self):
        return [f for f in adware.scan_startup() if f.payload.get("name") == self.NAME]

    def test_scan_finds_it(self):
        findings = self._findings()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, adware.SEVERITY_HIGH)
        self.assertEqual(findings[0].fix_kind, "delete_run_value")
        self.assertIn("临时", findings[0].detail)

    def test_normal_program_is_skipped(self):
        self.fake.set_value(
            FakeWinreg.HKEY_CURRENT_USER, self.RUN, "PCCleanTestNormal", f'"{sys.executable}"'
        )
        names = {f.payload.get("name") for f in adware.scan_startup()}
        self.assertNotIn("PCCleanTestNormal", names, "正常存在的程序不该出现在结果里")
        self.assertIn(self.NAME, names)

    def test_fix_removes_and_backs_up(self):
        findings = self._findings()
        fixer = adware.Fixer(root=self.tmp)
        ok, msg = fixer.fix(findings[0])
        self.assertTrue(ok, msg)
        self.assertEqual(self._findings(), [], "修复后不应再扫到该启动项")
        manifest = os.path.join(fixer.batch_dir, "manifest.json")
        self.assertTrue(os.path.exists(manifest))
        with open(manifest, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["entries"][0]["name"], self.NAME)
        self.assertIn("q7z9x2", data["entries"][0]["value"])

    def test_fix_twice_reports_failure_not_crash(self):
        findings = self._findings()
        fixer = adware.Fixer(root=self.tmp)
        self.assertTrue(fixer.fix(findings[0])[0])
        ok, _msg = fixer.fix(findings[0])
        self.assertFalse(ok, "重复修复应返回失败而不是抛异常")

    def test_permission_denied_is_friendly(self):
        findings = self._findings()
        fixer = adware.Fixer(root=self.tmp)

        def deny(*_a, **_k):
            raise PermissionError(5, "Access is denied")

        with mock.patch.object(self.fake, "OpenKey", side_effect=deny):
            ok, msg = fixer.fix(findings[0])
        self.assertFalse(ok)
        self.assertIn("管理员", msg)


class TaskScanFallbackTests(unittest.TestCase):
    """COM 不可用时走文件遍历；目录也读不到时必须明确说"没检查"。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean-tasks-")
        self.patcher_com = mock.patch.object(adware, "_iter_com_tasks", return_value=None)
        self.patcher_com.start()
        self.patcher_dir = mock.patch.object(adware, "TASKS_DIR", self.tmp)
        self.patcher_dir.start()

    def tearDown(self):
        self.patcher_dir.stop()
        self.patcher_com.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_reads_task_from_disk(self):
        sub = os.path.join(self.tmp, "Microsoft", "Windows", "广告")
        os.makedirs(sub)
        with open(os.path.join(sub, "Popup"), "w", encoding="utf-16") as fh:
            fh.write(SAMPLE_TASK)
        findings = adware.scan_tasks()
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(findings[0].kind, "task")
        self.assertIn("ad.vbs", findings[0].detail)
        self.assertEqual(findings[0].fix_kind, "disable_task")

    def test_unreadable_dir_is_reported_not_silent(self):
        unreadable = os.path.join(self.tmp, "locked")
        os.makedirs(unreadable)
        with mock.patch.object(adware, "TASKS_DIR", unreadable), mock.patch.object(
            adware.os, "listdir", side_effect=PermissionError(5, "Access is denied")
        ):
            findings = adware.scan_tasks()
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, adware.SEVERITY_LOW)
        self.assertIn("未能检查", findings[0].title)
        self.assertEqual(findings[0].fix_kind, "none")


if __name__ == "__main__":
    unittest.main(verbosity=2)
