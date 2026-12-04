"""更新脚本生成的回归测试：不真的跑 PowerShell，只检查生成的 apply_update.ps1 内容。

为什么值得测：这段脚本是"关掉程序后替换自己"，出错时用户什么都看不到。
历史上踩过的坑都在这里被钉住：不停进程就覆盖会被占用、包里多一层目录会覆盖到错误位置。
"""

from __future__ import annotations

import os
import tempfile
import unittest
import zipfile
from unittest import mock

from core import paths, updater


class UpdateScriptTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="pcc_upd_test_")
        self.home = os.path.join(self.tmp, "home")
        os.environ["PCCLEAN_HOME"] = self.home
        if hasattr(paths.data_dir, "cache_clear"):
            paths.data_dir.cache_clear()
        self.install = os.path.join(self.tmp, "PCClean")
        os.makedirs(os.path.join(self.install, "PCClean"))
        with open(os.path.join(self.install, "PCClean", "PCClean.exe"), "wb") as fh:
            fh.write(b"OLD")
        self.zip = os.path.join(self.tmp, "new.zip")
        with zipfile.ZipFile(self.zip, "w") as zf:
            zf.writestr("PCClean-1.2.0/PCClean/PCClean.exe", b"NEW")

    def tearDown(self) -> None:
        import shutil

        os.environ.pop("PCCLEAN_HOME", None)
        if hasattr(paths.data_dir, "cache_clear"):
            paths.data_dir.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _script(self, restart: bool = False) -> str:
        with mock.patch.object(updater.subprocess, "Popen") as popen:
            result = updater.apply_update_zip(self.zip, install_dir=self.install, restart=restart)
        self.assertTrue(result["ok"], result)
        self.assertTrue(popen.called)
        path = os.path.join(paths.data_dir("updates"), "apply_update.ps1")
        with open(path, encoding="utf-8-sig", newline="") as fh:
            return fh.read()

    def test_script_stops_running_process_first(self) -> None:
        body = self._script()
        stop = body.find("Stop-Process")
        expand = body.find("Expand-Archive")
        self.assertGreater(stop, 0)
        self.assertGreater(expand, 0)
        self.assertLess(stop, expand, "必须先停进程再解压覆盖，否则 exe/dll 被占用")

    def test_script_drills_into_top_folder(self) -> None:
        body = self._script()
        self.assertIn("Join-Path $subs[0].FullName 'PCClean'", body)
        self.assertIn("$dest = $dst", body, "覆盖目标是安装根目录本身，不是它的上一级")

    def test_restart_block_only_when_asked(self) -> None:
        self.assertNotIn("Start-Process -FilePath $exe", self._script(restart=False))
        self.assertIn("Start-Process -FilePath $exe", self._script(restart=True))

    def test_missing_zip_is_reported_not_crashed(self) -> None:
        result = updater.apply_update_zip(os.path.join(self.tmp, "nope.zip"), install_dir=self.install)
        self.assertFalse(result["ok"])
        self.assertIn("不见", result["message"])

    def test_single_file_build_refuses(self) -> None:
        with mock.patch.object(updater, "_frozen_dir", return_value=""):
            result = updater.apply_update_zip(self.zip, install_dir=None)
        self.assertFalse(result["ok"])
        self.assertIn("单文件版", result["message"])


if __name__ == "__main__":
    unittest.main()
