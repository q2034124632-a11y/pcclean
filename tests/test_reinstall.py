import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import reinstall, softmgr, winutil


class FirmwareTests(unittest.TestCase):
    def test_describe(self):
        self.assertIn("UEFI", reinstall.describe_firmware(reinstall.FIRMWARE_UEFI))
        self.assertIn("BIOS", reinstall.describe_firmware(reinstall.FIRMWARE_BIOS))
        self.assertIn("没识别", reinstall.describe_firmware(0))

    def test_bios_key_hint(self):
        self.assertEqual(reinstall.bios_key_hint("ASUSTeK COMPUTER INC."), "F2 / Del")
        self.assertIn("F1", reinstall.bios_key_hint("LENOVO"))
        self.assertIn("F10", reinstall.bios_key_hint("Hewlett-Packard"))
        self.assertIn("F2", reinstall.bios_key_hint(None))


class LabelTests(unittest.TestCase):
    def test_win10_stays(self):
        self.assertEqual(
            reinstall.windows_label("Windows 10 Home China", "19045"), "Windows 10 Home China"
        )

    def test_win11_is_fixed_by_build(self):
        self.assertEqual(
            reinstall.windows_label("Windows 10 Home China", "26200"), "Windows 11 Home China"
        )

    def test_unrelated_product_untouched(self):
        self.assertEqual(reinstall.windows_label("Windows Server 2022", "20348"), "Windows Server 2022")


class ParserTests(unittest.TestCase):
    def test_secure_boot(self):
        self.assertIs(reinstall.parse_secure_boot("True"), True)
        self.assertIs(reinstall.parse_secure_boot("False"), False)
        self.assertIsNone(reinstall.parse_secure_boot(""))
        self.assertIsNone(reinstall.parse_secure_boot("Confirm-SecureBootUEFI : 找不到"))

    def test_tpm(self):
        self.assertEqual(reinstall.parse_tpm("2.0"), "2.0")
        self.assertEqual(reinstall.parse_tpm("SpecVersion\n2.0\n"), "2.0")
        self.assertIsNone(reinstall.parse_tpm(""))

    def test_manage_bde_chinese(self):
        self.assertEqual(reinstall.parse_manage_bde("转换状态: 完全加密"), "已加密")
        self.assertEqual(reinstall.parse_manage_bde("转换状态: 已解密"), "未加密")
        self.assertEqual(reinstall.parse_manage_bde("转换状态: 加密进行中"), "正在加密")
        self.assertEqual(reinstall.parse_manage_bde(""), "未知")

    def test_manage_bde_english(self):
        self.assertEqual(
            reinstall.parse_manage_bde("Conversion Status: Fully Encrypted"), "已加密"
        )
        self.assertEqual(
            reinstall.parse_manage_bde("Conversion Status: Fully Decrypted"), "未加密"
        )
        self.assertEqual(reinstall.parse_manage_bde("ERROR: not admin"), "未知")


class WarningTests(unittest.TestCase):
    def test_bitlocker_and_ram(self):
        report = reinstall.SystemReport(bitlocker="已加密", ram_gb=3.0, is_admin=True)
        text = " ".join(reinstall.warnings(report))
        self.assertIn("BitLocker", text)
        self.assertIn("内存", text)

    def test_admin_missing(self):
        report = reinstall.SystemReport(is_admin=False)
        self.assertTrue(any("管理员" in item for item in reinstall.warnings(report)))

    def test_uefi_without_secure_boot(self):
        report = reinstall.SystemReport(
            firmware_code=reinstall.FIRMWARE_UEFI, secure_boot=False, is_admin=True
        )
        self.assertTrue(any("安全启动" in item for item in reinstall.warnings(report)))

    def test_uefi_without_tpm(self):
        report = reinstall.SystemReport(firmware_code=reinstall.FIRMWARE_UEFI, tpm_version=None)
        self.assertTrue(any("TPM" in item for item in reinstall.warnings(report)))

    def test_low_space(self):
        report = reinstall.SystemReport(
            disks=[reinstall.Disk("C:", 100.0, 5.0)], system_drive="C:", is_admin=True
        )
        self.assertTrue(any("20 GB" in item for item in reinstall.warnings(report)))
        self.assertEqual(report.free_gb, 5.0)

    def test_oem_key_missing(self):
        report = reinstall.SystemReport(oem_key_present=False)
        self.assertTrue(any("OEM 密钥" in item for item in reinstall.warnings(report)))


class DataBackupTests(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="pcclean-home-")
        self.dest = tempfile.mkdtemp(prefix="pcclean-dest-")
        os.makedirs(os.path.join(self.home, "Documents", "sub"))
        with open(os.path.join(self.home, "Documents", "a.txt"), "wb") as fh:
            fh.write(b"a" * 10)
        with open(os.path.join(self.home, "Documents", "sub", "b.txt"), "wb") as fh:
            fh.write(b"b" * 20)
        os.makedirs(os.path.join(self.home, "Downloads"))
        with open(os.path.join(self.home, "Downloads", "big.bin"), "wb") as fh:
            fh.write(b"c" * 30)
        self.old_home = os.environ.get("USERPROFILE")
        os.environ["USERPROFILE"] = self.home

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("USERPROFILE", None)
        else:
            os.environ["USERPROFILE"] = self.old_home

    def test_list_user_folders(self):
        folders = dict((name, size) for name, size, _path in reinstall.list_user_folders())
        self.assertEqual(folders["Documents"], 30)
        self.assertEqual(folders["Downloads"], 30)
        self.assertNotIn("Music", folders)

    def test_plan_filters_names(self):
        plan = reinstall.plan_data_backup(["Documents"], self.dest)
        self.assertEqual([item["name"] for item in plan], ["Documents"])
        self.assertTrue(plan[0]["dest"].startswith(self.dest))

    def test_copy_user_data(self):
        result = reinstall.copy_user_data(self.dest, ["Documents"])
        self.assertEqual(result["copied_files"], 2)
        self.assertEqual(result["copied_bytes"], 30)
        self.assertEqual(result["errors"], [])
        copied = os.path.join(self.dest, "Documents", "sub", "b.txt")
        self.assertTrue(os.path.isfile(copied))

    def test_copy_refuses_dest_inside_source(self):
        result = reinstall.copy_user_data(os.path.join(self.home, "Documents", "backup"), ["Documents"])
        self.assertTrue(any("无限复制" in reason for _path, reason in result["errors"]))

    def test_copy_without_dest(self):
        result = reinstall.copy_user_data("", ["Documents"])
        self.assertTrue(result["errors"])


class DriverTests(unittest.TestCase):
    def test_needs_admin(self):
        with mock.patch.object(winutil, "is_admin", return_value=False):
            info = reinstall.backup_drivers(tempfile.mkdtemp(prefix="pcclean-drv-"))
        self.assertFalse(info["ok"])
        self.assertIn("管理员", info["message"])

    def test_missing_dest(self):
        with mock.patch.object(winutil, "is_admin", return_value=True):
            info = reinstall.backup_drivers("")
        self.assertFalse(info["ok"])
        self.assertIn("目录", info["message"])


class AppListTests(unittest.TestCase):
    def test_export_csv(self):
        apps = [
            softmgr.AppInfo(
                name='Weird, "Name"',
                version="1.0",
                publisher="P",
                size_bytes=1024,
                install_date="20260102",
            ),
            softmgr.AppInfo(name="微信", version="4.0", kind="appx", size_bytes=2048),
        ]
        target = os.path.join(tempfile.mkdtemp(prefix="pcclean-csv-"), "apps.csv")
        with mock.patch.object(softmgr, "scan_installed", return_value=apps):
            reinstall.export_app_list(target)
        with open(target, encoding="utf-8-sig") as fh:
            text = fh.read()
        self.assertIn("名称,版本,发布者", text)
        self.assertIn('"Weird, ""Name"""', text)
        self.assertIn("商店应用", text)
        self.assertIn("2026-01-02", text)


class GuideTests(unittest.TestCase):
    def test_media_guide_is_official_only(self):
        text = "\n".join(reinstall.media_guide(reinstall.SystemReport(manufacturer="LENOVO")))
        self.assertIn("microsoft.com/zh-cn/software-download", text)
        self.assertIn("不提供 Windows 镜像", text)
        self.assertIn("F1", text)

    def test_post_install_mentions_pnputil(self):
        text = "\n".join(reinstall.post_install_steps(reinstall.SystemReport()))
        self.assertIn("pnputil", text)
        self.assertIn("激活", text)

    def test_text_report_has_sections(self):
        with mock.patch.object(reinstall, "plan_data_backup", return_value=[]):
            text = reinstall.build_text_report(reinstall.SystemReport(windows_name="Windows 11"))
        for section in ("=== 现状 ===", "=== 要先处理的事 ===", "=== 做启动盘 ===", "=== 重装之后 ==="):
            self.assertIn(section, text)

    def test_run_capture(self):
        out = reinstall.run_capture([sys.executable, "-c", "print('hello-capture')"], timeout=30)
        self.assertIn("hello-capture", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
