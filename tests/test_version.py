"""版本号、更新解析、下载校验、反馈文本——都是不用联网也能测的纯逻辑。"""

from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import paths, updater, version


class VersionTests(unittest.TestCase):
    def test_version_has_three_parts(self) -> None:
        parts = version.version_text().split(".")
        self.assertEqual(len(parts), 3)
        self.assertTrue(all(p.isdigit() for p in parts))

    def test_version_tuple_pads(self) -> None:
        self.assertEqual(updater.version_tuple("1.1"), (1, 1, 0))
        self.assertEqual(updater.version_tuple("2.0.0.1"), (2, 0, 0, 1))

    def test_newer_compares_numerically(self) -> None:
        self.assertTrue(updater.is_newer("1.10.0", "1.9.9"))
        self.assertFalse(updater.is_newer("1.1.0", "1.1.0"))

    def test_build_date_is_date_like(self) -> None:
        text = version.build_date()
        self.assertRegex(text, r"^\d{4}-\d{2}-\d{2}$|^未知$")


class ManifestTests(unittest.TestCase):
    def test_parse_newer(self) -> None:
        raw = json.dumps({"version": "9.9.9", "url": "https://x/y.zip", "sha256": "AB", "notes": "n"})
        info = updater.parse_manifest(raw, "1.0.0")
        self.assertEqual(info["status"], "newer")
        self.assertEqual(info["sha256"], "ab")
        self.assertEqual(info["notes"], "n")

    def test_parse_same_version(self) -> None:
        info = updater.parse_manifest(json.dumps({"version": "1.0.0"}), "1.0.0")
        self.assertEqual(info["status"], "latest")

    def test_parse_bad_json_reports_error(self) -> None:
        info = updater.parse_manifest("{not json", "1.0.0")
        self.assertEqual(info["status"], "error")
        self.assertIn("JSON", info["message"])

    def test_parse_missing_version(self) -> None:
        info = updater.parse_manifest("{}", "1.0.0")
        self.assertEqual(info["status"], "error")


class DownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = os.path.join(self.tmp.name, "home")
        os.environ["PCCLEAN_HOME"] = self.home
        paths.data_dir.cache_clear()
        self.payload = os.path.join(self.tmp.name, "pkg.zip")
        with open(self.payload, "wb") as handle:
            handle.write(b"PK\x03\x04abcdef" * 1000)
        with open(self.payload, "rb") as handle:
            self.digest = hashlib.sha256(handle.read()).hexdigest()

    def tearDown(self) -> None:
        os.environ.pop("PCCLEAN_HOME", None)
        paths.data_dir.cache_clear()

    def test_download_file_url(self) -> None:
        seen = []
        result = updater.download_update(
            "file:///" + self.payload.replace("\\", "/"),
            dest=os.path.join(self.tmp.name, "got.zip"),
            progress=seen.append,
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["sha256"], self.digest)
        self.assertTrue(os.path.isfile(result["path"]))
        self.assertTrue(seen)

    def test_download_rejects_bad_hash_and_deletes(self) -> None:
        target = os.path.join(self.tmp.name, "bad.zip")
        result = updater.download_update(
            "file:///" + self.payload.replace("\\", "/"), dest=target, expected_sha256="0" * 64
        )
        self.assertFalse(result["ok"])
        self.assertIn("校验不一致", result["message"])
        self.assertFalse(os.path.exists(target))

    def test_download_accepts_matching_hash(self) -> None:
        result = updater.download_update(
            "file:///" + self.payload.replace("\\", "/"),
            dest=os.path.join(self.tmp.name, "ok.zip"),
            expected_sha256=self.digest.upper(),
        )
        self.assertTrue(result["ok"], result)

    def test_download_missing_file(self) -> None:
        result = updater.download_update("file:///" + os.path.join(self.tmp.name, "nope.zip").replace("\\", "/"))
        self.assertFalse(result["ok"])
        self.assertIn("下载失败", result["message"])

    def test_apply_update_zip_requires_file(self) -> None:
        result = updater.apply_update_zip(os.path.join(self.tmp.name, "none.zip"))
        self.assertFalse(result["ok"])

    def test_cleanup_downloads_keeps_fresh(self) -> None:
        folder = paths.data_dir("updates")
        os.makedirs(folder, exist_ok=True)
        fresh = os.path.join(folder, "fresh.zip")
        open(fresh, "wb").close()
        self.assertEqual(updater.cleanup_downloads(7), 0)
        self.assertTrue(os.path.isfile(fresh))


class FeedbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.environ["PCCLEAN_HOME"] = os.path.join(self.tmp.name, "home")
        paths.data_dir.cache_clear()

    def tearDown(self) -> None:
        os.environ.pop("PCCLEAN_HOME", None)
        paths.data_dir.cache_clear()

    def test_feedback_text_has_key_fields(self) -> None:
        import app as app_mod

        text = app_mod._feedback_text()
        for token in ("反馈信息", "版本", "系统", "数据目录", "授权","隔离区"):
            self.assertIn(token, text)

    def test_cli_feedback_prints_text(self) -> None:
        import app as app_mod

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            rc = app_mod.cli_feedback()
        self.assertEqual(rc, 0)
        self.assertIn("机器码", buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
