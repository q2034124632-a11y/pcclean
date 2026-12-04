#!/usr/bin/env python3
"""授权模块回归测试：激活码格式、机器绑定、到期、试用期与时钟回拨。"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import license as lic  # noqa: E402
from core import machine as machine_mod  # noqa: E402
from core import paths  # noqa: E402


class KeyFormatTests(unittest.TestCase):
    def test_perpetual_roundtrip(self):
        key = lic.make_key(machine_mod.machine_id(), "P")
        info = lic.parse_key(key)
        self.assertIsNotNone(info)
        self.assertEqual(info.edition, "perpetual")
        self.assertIsNone(info.expiry)
        self.assertEqual(len(lic.normalize_key(key)), 35)

    def test_yearly_roundtrip(self):
        expiry = date.today() + timedelta(days=365)
        key = lic.make_key(machine_mod.machine_id(), "Y", expiry)
        info = lic.parse_key(key)
        self.assertIsNotNone(info)
        self.assertEqual(info.expiry, expiry)
        self.assertFalse(info.is_expired())

    def test_tampered_key_rejected(self):
        key = lic.make_key(machine_mod.machine_id(), "P")
        # 把签名最后一位改掉
        bad = key[:-1] + ("0" if key[-1] != "0" else "1")
        self.assertIsNone(lic.parse_key(bad))

    def test_wrong_length_rejected(self):
        self.assertIsNone(lic.parse_key("ABCDE-FGHIJ"))
        self.assertIsNone(lic.parse_key(""))

    def test_dashes_and_lowercase_tolerated(self):
        key = lic.make_key(machine_mod.machine_id(), "P")
        messy = " ".join(key.lower()[i : i + 5] for i in range(0, 35, 5))
        self.assertIsNotNone(lic.parse_key(messy))

    def test_other_machine_key_rejected(self):
        key = lic.make_key("FFFFFFFFFFFF", "P")
        info = lic.parse_key(key)
        self.assertIsNotNone(info)
        self.assertNotEqual(info.machine, machine_mod.machine_id())


class StrongKeyTests(unittest.TestCase):
    """Ed25519 新码：客户端只放公钥，逆向也造不出有效码。"""

    SEED = bytes(range(32))

    def setUp(self):
        from unittest import mock

        from core import ed25519 as ed

        self.public_hex = ed.public_key(self.SEED).hex()
        self._patch = mock.patch.object(lic, "PUBLIC_KEY_HEX", self.public_hex)
        self._patch.start()

    def tearDown(self):
        self._patch.stop()

    def test_strong_perpetual_roundtrip(self):
        key = lic.make_key(machine_mod.machine_id(), "P", seed=self.SEED)
        info = lic.parse_key(key)
        self.assertIsNotNone(info)
        self.assertEqual(info.edition, "perpetual")
        self.assertEqual(len(lic.normalize_key(key)), 19 + 103)

    def test_strong_yearly_roundtrip(self):
        expiry = date.today() + timedelta(days=30)
        key = lic.make_key(machine_mod.machine_id(), "Y", expiry, seed=self.SEED)
        info = lic.parse_key(key)
        self.assertIsNotNone(info)
        self.assertEqual(info.expiry, expiry)

    def test_strong_tampered_signature_rejected(self):
        key = lic.normalize_key(lic.make_key("AAAAAAAAAAAA", "P", seed=self.SEED))
        mid = 19 + 50
        bad = key[:mid] + ("A" if key[mid] != "A" else "B") + key[mid + 1 :]
        self.assertIsNone(lic.parse_key(bad))

    def test_strong_tampered_expiry_rejected(self):
        key = lic.normalize_key(lic.make_key("AAAAAAAAAAAA", "Y", date(2030, 1, 1), seed=self.SEED))
        # 把到期日改到 2099 年，签名就不再匹配
        forged = key[:13] + "990101" + key[19:]
        self.assertIsNone(lic.parse_key(forged))

    def test_key_signed_by_other_private_key_rejected(self):
        other = bytes(range(1, 33))
        key = lic.make_key("AAAAAAAAAAAA", "P", seed=other)
        self.assertIsNone(lic.parse_key(key))

    def test_legacy_hmac_key_still_accepted(self):
        legacy = lic.make_key("AAAAAAAAAAAA", "P")  # 不传 seed = 旧 35 位码
        self.assertEqual(len(lic.normalize_key(legacy)), 35)
        self.assertIsNotNone(lic.parse_key(legacy))


class StorageTests(unittest.TestCase):
    def setUp(self):
        from unittest import mock

        self.tmp = tempfile.mkdtemp(prefix="pcclean-lic-")
        self._old = os.environ.get("PCCLEAN_HOME")
        # 授权文件走 core.paths 的可写目录探测，测试用 PCCLEAN_HOME 钉死到临时目录
        os.environ["PCCLEAN_HOME"] = os.path.join(self.tmp, "PCClean")
        paths.data_dir.cache_clear()
        # 注册表锚点是本机真实状态（可能已存在），测试里关掉，只测文件逻辑
        self._winreg = mock.patch.object(lic, "_winreg", None)
        self._winreg.start()

    def tearDown(self):
        if getattr(self, "_winreg", None) is not None:
            self._winreg.stop()
        if self._old is None:
            os.environ.pop("PCCLEAN_HOME", None)
        else:
            os.environ["PCCLEAN_HOME"] = self._old
        paths.data_dir.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_activate_saves_and_loads(self):
        key = lic.make_key(machine_mod.machine_id(), "P")
        ok, msg = lic.activate(key)
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "PCClean", "license.key")))
        state = lic.current_state()
        self.assertEqual(state.edition, lic.EDITION_PRO)
        self.assertTrue(state.allows_pro_features)
        self.assertIn("永久", state.label)

    def test_activate_other_machine_message_contains_local_code(self):
        ok, msg = lic.activate(lic.make_key("FFFFFFFFFFFF", "P"))
        self.assertFalse(ok)
        self.assertIn(machine_mod.machine_id_grouped(), msg)

    def test_expired_key_rejected(self):
        key = lic.make_key(machine_mod.machine_id(), "Y", date.today() - timedelta(days=1))
        ok, msg = lic.activate(key)
        self.assertFalse(ok)
        self.assertIn("到期", msg)

    def test_deactivate(self):
        lic.activate(lic.make_key(machine_mod.machine_id(), "P"))
        self.assertTrue(lic.deactivate())
        self.assertEqual(lic.current_state().edition, lic.EDITION_FREE)

    # ---------- 试用期 ----------
    def test_trial_lifecycle(self):
        self.assertIsNone(lic.trial_days_left())
        lic.touch_trial()
        self.assertEqual(lic.current_state().edition, lic.EDITION_TRIAL)
        self.assertEqual(lic.trial_days_left(), 7)

    def test_trial_expires(self):
        lic.touch_trial()
        path = os.path.join(self.tmp, "PCClean", "trial.json")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        data["first"] = (datetime.now() - timedelta(days=8)).isoformat(timespec="seconds")
        data["sig"] = lic._trial_sign(data["first"], data["last"])
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertEqual(lic.trial_days_left(), 0)
        self.assertEqual(lic.current_state().edition, lic.EDITION_FREE)

    def test_clock_rollback_invalidates_trial(self):
        lic.touch_trial()
        path = os.path.join(self.tmp, "PCClean", "trial.json")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        data["last"] = (datetime.now() + timedelta(days=5)).isoformat(timespec="seconds")
        data["sig"] = lic._trial_sign(data["first"], data["last"])
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertEqual(lic.trial_days_left(), 0)

    def test_tampered_trial_file_ignored(self):
        lic.touch_trial()
        path = os.path.join(self.tmp, "PCClean", "trial.json")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        data["first"] = "2000-01-01T00:00:00"  # 改日期但不动签名
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        self.assertIsNone(lic.trial_days_left(), "签名不符时应当视为从未试用")


class GatingTests(unittest.TestCase):
    def test_pro_only_flags(self):
        from core.rules import DEFAULT_RULES

        pro = {r.id for r in DEFAULT_RULES if r.pro_only}
        self.assertEqual(pro, {"memory_dmp", "wechat_cache", "wechat4_cache", "recycle_bin", "windows_old"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
