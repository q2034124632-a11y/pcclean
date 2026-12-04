#!/usr/bin/env python3
"""软件管理回归测试：命令解析、过滤、体积统计、残留扫描与隔离。

不写注册表、不真的卸载任何东西；需要注册表的地方用假数据或只读不存在的键。
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import softmgr  # noqa: E402
from core.cleaner import Quarantine  # noqa: E402


def make_app(**kw) -> softmgr.AppInfo:
    base = dict(name="Demo App", version="1.0", publisher="Demo", hive="HKCU", wow=64,
                key_path=r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\DemoApp")
    base.update(kw)
    return softmgr.AppInfo(**base)


class CommandLineTests(unittest.TestCase):
    def test_quoted_program_with_args(self):
        parts = softmgr.split_command_line(r'"C:\Program Files\Demo\uninst.exe" /S /LOG="C:\t x.log"')
        self.assertEqual(parts[0], '"C:\\Program Files\\Demo\\uninst.exe"')
        self.assertEqual(parts[1], "/S")
        self.assertEqual(parts[2], '/LOG="C:\\t x.log"')

    def test_bare_program(self):
        self.assertEqual(softmgr.split_command_line("uninst.exe"), ["uninst.exe"])
        self.assertEqual(softmgr.split_command_line(""), [])

    def test_msi_install_becomes_remove(self):
        app = make_app(uninstall_string=r"MsiExec.exe /I{90160000-008C-0000-1000-0000000FF1CE}")
        cmd = softmgr.build_uninstall_command(app)
        self.assertIsNotNone(cmd)
        self.assertEqual(cmd.program, "MsiExec.exe")
        self.assertEqual(cmd.args, ["/X{90160000-008C-0000-1000-0000000FF1CE}"])

    def test_msi_keep_other_args(self):
        app = make_app(uninstall_string=r"MsiExec.exe /I{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE} /qb")
        cmd = softmgr.build_uninstall_command(app)
        self.assertEqual(cmd.args[0], "/X{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}")
        self.assertEqual(cmd.args[1], "/qb")

    def test_plain_exe_untouched(self):
        app = make_app(uninstall_string=r'"C:\Program Files\Demo\uninst.exe" --uninstall')
        cmd = softmgr.build_uninstall_command(app)
        self.assertEqual(cmd.program, r"C:\Program Files\Demo\uninst.exe")
        self.assertEqual(cmd.args, ["--uninstall"])

    def test_no_uninstall_string(self):
        self.assertIsNone(softmgr.build_uninstall_command(make_app(uninstall_string="")))

    def test_missing_program_detected(self):
        app = make_app(uninstall_string=r'"C:\No\Such\Dir\uninst.exe"')
        self.assertEqual(softmgr.uninstall_command_status(app), "卸载程序缺失")

    def test_resolve_bare_command_finds_system32(self):
        self.assertTrue(softmgr.resolve_program("cmd.exe").lower().endswith("cmd.exe"))
        self.assertEqual(softmgr.resolve_program("nonexistent-tool-xyz.exe"), "")


class FilterTests(unittest.TestCase):
    def test_keeps_normal_software(self):
        self.assertTrue(softmgr._is_real_software({"DisplayName": "WeChat", "DisplayVersion": "3.9"}))

    def test_drops_system_component(self):
        self.assertFalse(softmgr._is_real_software({"DisplayName": "VC Redist", "SystemComponent": 1}))

    def test_drops_child_entry(self):
        self.assertFalse(softmgr._is_real_software({"DisplayName": "Sub", "ParentKeyName": "Parent"}))

    def test_drops_updates_and_kb(self):
        self.assertFalse(softmgr._is_real_software({"DisplayName": "X", "ReleaseType": "Update"}))
        self.assertFalse(softmgr._is_real_software({"DisplayName": "KB5031234"}))
        self.assertFalse(softmgr._is_real_software({"DisplayName": "Security Update for Edge"}))

    def test_drops_empty_name(self):
        self.assertFalse(softmgr._is_real_software({"DisplayName": "   "}))


class SizeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean-soft-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_dir_size_counts_nested(self):
        os.makedirs(os.path.join(self.tmp, "a", "b"))
        Path(self.tmp, "f1.bin").write_bytes(b"x" * 100)
        Path(self.tmp, "a", "f2.bin").write_bytes(b"y" * 250)
        Path(self.tmp, "a", "b", "f3.bin").write_bytes(b"z" * 50)
        size, files, truncated = softmgr.dir_size(self.tmp)
        self.assertEqual(size, 400)
        self.assertEqual(files, 3)
        self.assertFalse(truncated)

    def test_measure_prefers_real_dir_over_estimate(self):
        os.makedirs(os.path.join(self.tmp, "app"))
        Path(self.tmp, "app", "data.bin").write_bytes(b"q" * 5000)
        app = make_app(install_location=os.path.join(self.tmp, "app"), estimated_kb=999)
        softmgr.measure_size(app)
        self.assertEqual(app.size_bytes, 5000)
        self.assertFalse(app.size_estimated)

    def test_measure_falls_back_to_estimate(self):
        app = make_app(install_location=os.path.join(self.tmp, "gone"), estimated_kb=2)
        softmgr.measure_size(app)
        self.assertEqual(app.size_bytes, 2048)
        self.assertTrue(app.size_estimated)

    def test_format_size(self):
        self.assertEqual(softmgr.format_size(0), "0 B")
        self.assertEqual(softmgr.format_size(2048), "2.0 KB")
        self.assertEqual(softmgr.format_size(3 * 1024 ** 3), "3.0 GB")


class ResidueTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean-res-")
        self._old_start = softmgr.START_MENU_DIRS

    def tearDown(self):
        softmgr.START_MENU_DIRS = self._old_start
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_finds_leftover_dir(self):
        target = os.path.join(self.tmp, "DemoApp")
        os.makedirs(target)
        Path(target, "a.bin").write_bytes(b"k" * 1024)
        softmgr.START_MENU_DIRS = (os.path.join(self.tmp, "menu"),)
        app = make_app(name="DemoApp", install_location=target, key_path=r"HKCU\SOFTWARE\Nope\DemoApp")
        res = softmgr.scan_residue(app)
        kinds = {r.kind for r in res}
        self.assertIn("dir", kinds)
        dir_res = next(r for r in res if r.kind == "dir")
        self.assertIn("1.0 KB", dir_res.detail)

    def test_matches_shortcut_by_name(self):
        menu = os.path.join(self.tmp, "menu", "DemoFolder")
        os.makedirs(menu)
        Path(menu, "Demo App.lnk").write_bytes(b"lnk")
        Path(menu, "Unrelated Tool.lnk").write_bytes(b"lnk")
        softmgr.START_MENU_DIRS = (os.path.join(self.tmp, "menu"),)
        app = make_app(name="Demo App", install_location="", key_path=r"HKCU\SOFTWARE\Nope\DemoApp")
        res = softmgr.scan_residue(app)
        paths = [r.path for r in res if r.kind == "shortcut"]
        self.assertEqual(len(paths), 1)
        self.assertTrue(paths[0].endswith("Demo App.lnk"))

    def test_no_false_registry_hit(self):
        app = make_app(key_path=r"HKLM\SOFTWARE\PCCleanNoSuchKey\Whatever")
        self.assertFalse(softmgr.is_still_installed(app))

    def test_quarantine_moves_dir_and_is_restorable(self):
        target = os.path.join(self.tmp, "leftover")
        os.makedirs(target)
        Path(target, "x.bin").write_bytes(b"m" * 10)
        q = Quarantine(root=os.path.join(self.tmp, "q"))
        res = softmgr.Residue("dir", target, "test")
        ok, errors = softmgr.quarantine_residue([res], q=q)
        self.assertEqual(ok, 1, errors)
        self.assertFalse(os.path.exists(target))
        batches = q.list_batches()
        self.assertEqual(len(batches), 1)
        restored, failed, _errs = q.restore(batches[0]["id"])
        self.assertEqual((restored, failed), (1, 0))
        self.assertTrue(os.path.isfile(os.path.join(target, "x.bin")))


class ShortcutMatchTests(unittest.TestCase):
    def test_exact_and_token(self):
        app = make_app(name="Tencent WeChat")
        self.assertTrue(softmgr._shortcut_matches("Tencent WeChat", app))
        self.assertTrue(softmgr._shortcut_matches("WeChat", app))
        self.assertFalse(softmgr._shortcut_matches("Notepad++", app))


if __name__ == "__main__":
    unittest.main(verbosity=1)

class AppxTests(unittest.TestCase):
    """商店应用：包名解析与 PowerShell 失败后的注册表兜底。"""

    def test_split_full_name(self):
        name, version, family = softmgr._split_full_name(
            "Microsoft.WindowsCalculator_11.2607.0.0_x64__8wekyb3d8bbwe"
        )
        self.assertEqual(name, "Microsoft.WindowsCalculator")
        self.assertEqual(version, "11.2607.0.0")
        self.assertEqual(family, "Microsoft.WindowsCalculator_8wekyb3d8bbwe")

    def test_resource_display_name_falls_back_to_package_name(self):
        self.assertEqual(
            softmgr._appx_display_name("ms-resource:AppDisplayName", "Contoso.Widget"),
            "Contoso.Widget",
        )
        self.assertEqual(softmgr._appx_display_name("@{x?}", "Contoso.Widget"), "Contoso.Widget")
        self.assertEqual(softmgr._appx_display_name("微信", "Tencent.WeChat"), "微信")

    def test_powershell_failure_falls_back_to_registry(self):
        fake = [softmgr.AppInfo(name="Contoso.Widget", kind="appx", package_full_name="Contoso.Widget_1.0.0.0_x64__abc")]
        with mock.patch.object(softmgr, "_run_powershell", return_value=""), mock.patch.object(
            softmgr, "scan_appx_registry", return_value=fake
        ) as fallback:
            self.assertEqual(softmgr.scan_appx(), fake)
        fallback.assert_called_once()

    def test_powershell_json_is_preferred(self):
        payload = '[{"Name":"Contoso.Widget","PackageFullName":"Contoso.Widget_1.0.0.0_x64__abc","Version":"1.0.0.0","PackageFamilyName":"Contoso.Widget_abc","InstallLocation":"C:\\\\x"}]'
        with mock.patch.object(softmgr, "_run_powershell", return_value=payload), mock.patch.object(
            softmgr, "scan_appx_registry", side_effect=AssertionError("不该走兜底")
        ):
            apps = softmgr.scan_appx()
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0].name, "Contoso.Widget")

    def test_framework_rows_are_dropped(self):
        payload = '[{"Name":"Microsoft.VCLibs.140.00","IsFramework":true},{"Name":"Contoso.Widget","IsFramework":false}]'
        apps = softmgr._parse_appx_json(payload)
        self.assertEqual([a.name for a in apps], ["Contoso.Widget"])

