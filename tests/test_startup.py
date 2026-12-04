"""启动项管理的单元测试（不碰真实注册表与真实计划任务）。"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
import unittest.mock

from core import paths, startup


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean-startup-")
        self._old_home = os.environ.get("PCCLEAN_HOME")
        os.environ["PCCLEAN_HOME"] = os.path.join(self.tmp, "data")
        paths.data_dir.cache_clear()

    def tearDown(self):
        if self._old_home is None:
            os.environ.pop("PCCLEAN_HOME", None)
        else:
            os.environ["PCCLEAN_HOME"] = self._old_home
        paths.data_dir.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)


TASK_XML_LOGON = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>示例登录任务</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions><Exec><Command>C:\\Tools\\hello.exe</Command><Arguments>-silent</Arguments></Exec></Actions>
</Task>
"""

TASK_XML_DAILY = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><CalendarTrigger><StartBoundary>2026-01-01T03:00:00</StartBoundary></CalendarTrigger></Triggers>
  <Settings><Enabled>true</Enabled></Settings>
  <Actions><Exec><Command>C:\\Tools\\nightly.exe</Command></Exec></Actions>
</Task>
"""

TASK_XML_DISABLED = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><BootTrigger /></Triggers>
  <Settings><Enabled>false</Enabled></Settings>
  <Actions><Exec><Command>C:\\Tools\\boot.exe</Command></Exec></Actions>
</Task>
"""


class TaskXmlTests(unittest.TestCase):
    def test_logon_trigger_detected(self):
        info = startup.parse_task_xml(TASK_XML_LOGON)
        self.assertIsNotNone(info)
        self.assertTrue(info["is_logon"])
        self.assertTrue(info["enabled"])
        self.assertEqual(info["command"], r"C:\Tools\hello.exe -silent")
        self.assertEqual(info["description"], "示例登录任务")

    def test_calendar_trigger_is_not_startup_item(self):
        info = startup.parse_task_xml(TASK_XML_DAILY)
        self.assertFalse(info["is_logon"])

    def test_boot_trigger_and_disabled_flag(self):
        info = startup.parse_task_xml(TASK_XML_DISABLED)
        self.assertTrue(info["is_logon"])
        self.assertFalse(info["enabled"])

    def test_broken_xml_returns_none(self):
        self.assertIsNone(startup.parse_task_xml("<Task><broken>"))


class FolderTests(Base):
    def test_scan_disable_and_enable_folder_item(self):
        folder = os.path.join(self.tmp, "Startup")
        os.makedirs(folder)
        lnk = os.path.join(folder, "SomeApp.lnk")
        with open(lnk, "wb") as fh:
            fh.write(b"MZ fake shortcut")
        with unittest.mock.patch.object(startup, "startup_folders", return_value=[folder]):
            items = startup.scan_folders()
            self.assertEqual(len(items), 1)
            item = items[0]
            self.assertTrue(item.enabled)
            self.assertEqual(item.source, startup.SOURCE_FOLDER)

            self.assertEqual(startup.disable(item), "")
            self.assertFalse(os.path.exists(lnk))
            self.assertEqual(len(startup.load_backup()), 1)

            again = startup.scan_folders()
            self.assertTrue(again and again[0].enabled is False)

            self.assertEqual(startup.enable(item), "")
            self.assertTrue(os.path.exists(lnk))
            self.assertEqual(startup.load_backup(), [])

    def test_enable_without_backup_is_refused(self):
        item = startup.StartupItem(
            id="folder:C:\\nope\\x.lnk",
            name="x.lnk",
            command=r"C:\nope\x.lnk",
            source=startup.SOURCE_FOLDER,
            location=r"C:\nope",
        )
        self.assertIn("没有找到", startup.enable(item))


class RegistryTests(Base):
    def setUp(self):
        super().setUp()
        self.deleted = []
        self.written = []
        self.rows = [
            {
                "hive": "HKCU",
                "subkey": startup._RUN_SUBKEYS[0],
                "view": 0,
                "where": "当前用户 · Run",
                "name": "OneDrive",
                "data": r"C:\Users\me\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background",
                "kind": 1,
            },
            {
                "hive": "HKLM",
                "subkey": startup._RUN_SUBKEYS[0],
                "view": 0,
                "where": "所有用户 · Run",
                "name": "Evil",
                "data": r"C:\Users\me\AppData\Local\Temp\qx7z2k9m.exe",
                "kind": 1,
            },
        ]

    def _patch(self):
        return unittest.mock.patch.multiple(
            startup,
            _iter_run_values=lambda: list(self.rows),
            _delete_run_value=lambda h, s, v, n: self.deleted.append(n),
            _set_run_value=lambda h, s, v, n, d, k: self.written.append((h, n, d, k)),
        )

    def test_scan_marks_suspicious_temp_path(self):
        with self._patch():
            items = startup.scan_registry()
        self.assertEqual(len(items), 2)
        by_name = {it.name: it for it in items}
        self.assertFalse(by_name["OneDrive"].suspicious)
        self.assertTrue(by_name["Evil"].suspicious)

    def test_disable_then_enable_registry_item(self):
        with self._patch():
            item = [it for it in startup.scan_registry() if it.name == "OneDrive"][0]
            self.assertEqual(startup.disable(item), "")
            self.assertEqual(self.deleted, ["OneDrive"])
            record = startup.load_backup()[0]
            self.assertEqual(record["kind"], "registry")
            self.assertEqual(record["value_name"], "OneDrive")

            items = startup.apply_disabled_state(startup.scan_registry(), startup.load_backup())
            self.assertFalse([it for it in items if it.name == "OneDrive"][0].enabled)

            self.assertEqual(startup.enable(item), "")
            self.assertEqual(len(self.written), 1)
            self.assertEqual(self.written[0][1], "OneDrive")
            self.assertEqual(startup.load_backup(), [])

    def test_disable_reports_error_instead_of_lying(self):
        def boom(*_args, **_kwargs):
            raise OSError("Access is denied")

        with unittest.mock.patch.multiple(startup, _iter_run_values=lambda: list(self.rows), _delete_run_value=boom):
            item = [it for it in startup.scan_registry() if it.name == "Evil"][0]
            message = startup.disable(item)
        self.assertIn("Access is denied", message)
        self.assertEqual(startup.load_backup(), [])


class TaskItemTests(Base):
    def test_scan_tasks_filters_non_logon_and_reads_disabled(self):
        root = os.path.join(self.tmp, "Tasks")
        os.makedirs(os.path.join(root, "Microsoft"))
        for name, body in (
            ("Logon Task.xml", TASK_XML_LOGON),
            ("Daily Task.xml", TASK_XML_DAILY),
            ("Boot Task.xml", TASK_XML_DISABLED),
        ):
            with open(os.path.join(root, "Microsoft", name), "w", encoding="utf-16") as fh:
                fh.write(body)
        with unittest.mock.patch.object(startup, "tasks_dir", return_value=root):
            items = startup.scan_tasks()
        names = sorted(it.name for it in items)
        self.assertEqual(names, ["Boot Task", "Logon Task"])
        boot = [it for it in items if it.name == "Boot Task"][0]
        self.assertFalse(boot.enabled)
        self.assertEqual(boot.location, "\\Microsoft\\Boot Task")
        self.assertIn("BootTrigger", boot.detail)

    def test_task_toggle_uses_schtasks(self):
        calls = []
        item = startup.StartupItem(
            id="task:\\Microsoft\\X",
            name="X",
            command="x.exe",
            source=startup.SOURCE_TASK,
            location="\\Microsoft\\X",
        )

        def fake(path, action):
            calls.append((path, action))
            return True

        with unittest.mock.patch.object(startup, "_task_cmd", fake):
            self.assertEqual(startup.disable(item), "")
            self.assertEqual(startup.enable(item), "")
        self.assertEqual(calls, [("\\Microsoft\\X", "DISABLE"), ("\\Microsoft\\X", "ENABLE")])

    def test_task_toggle_failure_is_reported(self):
        item = startup.StartupItem(
            id="task:\\X", name="X", command="x", source=startup.SOURCE_TASK, location="\\X"
        )
        with unittest.mock.patch.object(startup, "_task_cmd", lambda *_: False):
            self.assertIn("失败", startup.disable(item))


class TotalsTests(Base):
    def test_totals_and_ids_are_stable(self):
        items = [
            startup.StartupItem("run:HKCU:a:1", "a", "x", startup.SOURCE_RUN, "l"),
            startup.StartupItem("run:HKCU:a:2", "b", "y", startup.SOURCE_RUN, "l", enabled=False),
            startup.StartupItem("task:\\t", "t", "z", startup.SOURCE_TASK, "l", suspicious=True),
        ]
        result = startup.totals(items)
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["enabled"], 2)
        self.assertEqual(result["disabled"], 1)
        self.assertEqual(result["suspicious"], 1)
        self.assertEqual(result["by_source"]["注册表启动项"], 2)


class PurgeTests(Base):
    def test_purge_backup_clears_folder_and_list(self):
        folder = os.path.join(self.tmp, "Startup")
        os.makedirs(folder)
        lnk = os.path.join(folder, "App.lnk")
        open(lnk, "wb").close()
        with unittest.mock.patch.object(startup, "startup_folders", return_value=[folder]):
            item = startup.scan_folders()[0]
            startup.disable(item)
        self.assertTrue(startup.load_backup())
        removed = startup.purge_backup()
        self.assertEqual(removed, 1)
        self.assertEqual(startup.load_backup(), [])

if __name__ == "__main__":
    unittest.main()

# ---------------------------------------------------------------------------
# 自动服务
# ---------------------------------------------------------------------------

_SERVICES_PATH = startup._SERVICES_KEY


class _FakeKey(object):
    def __init__(self, values=None, names=None):
        self.values = values or {}
        self.names = names or []


class _FakeRoot(_FakeKey):
    pass


class FakeWinreg(object):
    """只实现 scan_services 用到的四个 API。"""

    HKEY_LOCAL_MACHINE = "HKLM"
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x0100

    def __init__(self, services):
        self.services = services  # name -> dict of values

    def OpenKey(self, root, path, *args):
        if isinstance(root, _FakeRoot):
            if path not in self.services:
                raise FileNotFoundError(path)
            return _FakeKey(self.services[path])
        raise FileNotFoundError(path)

    def EnumKey(self, key, index):
        if index < len(key.names):
            return key.names[index]
        raise OSError("no more data")

    def QueryValueEx(self, key, name):
        if name in key.values:
            return key.values[name], 1
        raise FileNotFoundError(name)

    def CloseKey(self, key):
        pass


def make_fake_winreg():
    services = {
        "SystemSvc": {
            "Start": 2,
            "Type": 0x10,
            "ImagePath": r"%windir%\system32\svchost.exe -k netsvcs",
            "DisplayName": "Windows 系统服务",
        },
        "ThirdPartySvc": {
            "Start": 2,
            "Type": 0x10,
            "ImagePath": r"C:\Program Files\Acme\acme.exe",
            "DisplayName": "Acme 更新服务",
            "DelayedAutostart": 1,
        },
        "ManualOnly": {
            "Start": 3,
            "Type": 0x10,
            "ImagePath": r"C:\Program Files\Acme\off.exe",
            "DisplayName": "手动服务",
        },
    }
    module = FakeWinreg(services)
    root = _FakeRoot(names=["SystemSvc", "ThirdPartySvc", "ManualOnly"])
    module.OpenKey = lambda r, p, *a: root if p == _SERVICES_PATH else FakeWinreg.OpenKey(module, r, p, *a)
    return module


class ServicesTests(Base):
    def test_only_third_party_and_auto_listed(self):
        fake = make_fake_winreg()
        with unittest.mock.patch.object(startup, "winreg", fake), unittest.mock.patch.object(
            startup.winutil, "is_admin", return_value=False
        ):
            items = startup.scan_services()
        names = [item.name for item in items]
        self.assertEqual(names, ["Acme 更新服务"])
        self.assertEqual(startup.scan_services.hidden_system, 1)
        item = items[0]
        self.assertFalse(item.system)
        self.assertTrue(item.delayed)
        self.assertFalse(item.can_toggle)  # 非管理员
        self.assertEqual(item.status_text, "需管理员")

    def test_known_disabled_service_is_listed(self):
        fake = make_fake_winreg()
        fake.services["ThirdPartySvc"]["Start"] = 3
        records = [
            {
                "id": "service:ThirdPartySvc",
                "kind": "service",
                "service_name": "ThirdPartySvc",
                "start_type": 2,
                "disabled_at": "2026-12-02 22:00:00",
            }
        ]
        with unittest.mock.patch.object(startup, "winreg", fake), unittest.mock.patch.object(
            startup, "load_backup", return_value=records
        ), unittest.mock.patch.object(startup.winutil, "is_admin", return_value=True):
            items = startup.scan_services()
        self.assertEqual([item.name for item in items], ["Acme 更新服务"])
        self.assertFalse(items[0].enabled)
        self.assertEqual(items[0].status_text, "已改手动")

    def test_disable_service_records_backup(self):
        item = startup.StartupItem(
            id="service:ThirdPartySvc",
            name="Acme 更新服务",
            command=r"C:\Program Files\Acme\acme.exe",
            source=startup.SOURCE_SERVICE,
            location="服务名：ThirdPartySvc",
            enabled=True,
            can_toggle=True,
        )
        saved = []
        with unittest.mock.patch.object(startup, "_sc", return_value=(True, "")), unittest.mock.patch.object(
            startup, "load_backup", return_value=[]
        ), unittest.mock.patch.object(startup, "save_backup", side_effect=saved.append):
            error = startup.disable_service(item)
        self.assertEqual(error, "")
        self.assertEqual(len(saved), 1)
        self.assertEqual(saved[0][0]["kind"], "service")
        self.assertEqual(saved[0][0]["service_name"], "ThirdPartySvc")

    def test_disable_service_failure_is_reported(self):
        item = startup.StartupItem(
            id="service:ThirdPartySvc",
            name="Acme",
            command="x",
            source=startup.SOURCE_SERVICE,
            location="",
            enabled=True,
            can_toggle=False,
        )
        saved = []
        with unittest.mock.patch.object(startup, "_sc", return_value=(False, "拒绝访问")), unittest.mock.patch.object(
            startup, "save_backup", side_effect=saved.append
        ):
            error = startup.disable_service(item)
        self.assertIn("需要管理员", error)
        self.assertEqual(saved, [])

    def test_enable_without_backup_refuses(self):
        item = startup.StartupItem(
            id="service:ThirdPartySvc",
            name="Acme",
            command="x",
            source=startup.SOURCE_SERVICE,
            location="",
            enabled=False,
            can_toggle=True,
        )
        with unittest.mock.patch.object(startup, "load_backup", return_value=[]):
            self.assertIn("没有找到这一项的备份", startup.enable_service(item))

    def test_status_text_variants(self):
        def make(**kwargs):
            base = dict(
                id="x",
                name="n",
                command="c",
                source=startup.SOURCE_SERVICE,
                location="",
                enabled=True,
                can_toggle=True,
            )
            base.update(kwargs)
            return startup.StartupItem(**base)

        self.assertEqual(make(system=True, can_toggle=False).status_text, "系统组件")
        self.assertEqual(make(can_toggle=False).status_text, "需管理员")
        self.assertEqual(make(source=startup.SOURCE_DEEP, can_toggle=False).status_text, "只读")
        self.assertEqual(make(enabled=False).status_text, "已改手动")
        self.assertEqual(make(delayed=True).status_text, "自动(延迟)")


class DeepTests(unittest.TestCase):
    def test_clean_winlogon_is_not_suspicious(self):
        def fake(subkey, value, view=0):
            if value == "Shell":
                return "explorer.exe"
            if value == "Userinit":
                return r"C:\Windows\system32\userinit.exe,"
            return ""

        with unittest.mock.patch.object(startup, "_winreg_string", side_effect=fake):
            items = startup.scan_deep()
        self.assertEqual(len(items), 4)  # Shell/Userinit/两条 AppInit 都在，只是都不标可疑
        self.assertFalse(any(item.suspicious for item in items))

    def test_hijacked_shell_is_flagged(self):
        def fake(subkey, value, view=0):
            if value == "Shell":
                return r"C:\Users\x\AppData\Local\Temp\boot.exe"
            if value == "Userinit":
                return r"C:\Windows\system32\userinit.exe,"
            return ""

        with unittest.mock.patch.object(startup, "_winreg_string", side_effect=fake):
            items = startup.scan_deep()
        shell = [item for item in items if "Shell" in item.name]
        self.assertEqual(len(shell), 1)
        self.assertTrue(shell[0].suspicious)
        self.assertFalse(shell[0].can_toggle)
        self.assertEqual(shell[0].status_text, "只读")

    def test_appinit_dlls_listing_is_readonly(self):
        def fake(subkey, value, view=0):
            if value == "Shell":
                return "explorer.exe"
            if value == "Userinit":
                return r"C:\Windows\system32\userinit.exe,"
            return "C:\\hook\\inject.dll"

        with unittest.mock.patch.object(startup, "_winreg_string", side_effect=fake):
            items = startup.scan_deep()
        appinit = [item for item in items if "AppInit" in item.name]
        self.assertEqual(len(appinit), 2)
        self.assertTrue(all(not item.can_toggle for item in appinit))


class PurposeTests(unittest.TestCase):
    def _item(self, name="x", command="y", source=startup.SOURCE_RUN):
        return startup.StartupItem(
            id="t", name=name, command=command, source=source, location="", enabled=True
        )

    def test_netdisk(self):
        text = startup.purpose_of(self._item("BaiduYunDetect", r"C:\Users\a\baidu\YunDetect\YunDetect.exe"))
        self.assertIn("网盘", text)

    def test_cleanup_command_beats_path_keyword(self):
        text = startup.purpose_of(
            self._item("Delete Cached Update", 'cmd.exe /q /c del /q "C:\\Users\\a\\AppData\\Local\\Microsoft\\OneDrive\\x"')
        )
        self.assertIn("清理命令", text)

    def test_antivirus(self):
        text = startup.purpose_of(self._item("kxesc", r"c:\program files (x86)\kingsoft\kxetray.exe"))
        self.assertIn("安全软件", text)

    def test_vpn_and_ai(self):
        self.assertIn("VPN", startup.purpose_of(self._item("LetsPRO", r"C:\Program Files\letsvpn\LetsPRO.exe")))
        self.assertIn("AI", startup.purpose_of(self._item("doubao", r"C:\Users\a\Doubao\Doubao.exe")))

    def test_fallback_by_source(self):
        self.assertIn("随登录启动", startup.purpose_of(self._item("MysteryApp", r"C:\Apps\mystery.exe")))
        self.assertIn(
            "后台服务",
            startup.purpose_of(self._item("MysterySvc", r"C:\Apps\svc.exe", startup.SOURCE_SERVICE)),
        )
        self.assertIn(
            "系统登录入口",
            startup.purpose_of(self._item("Winlogon Shell", "explorer.exe", startup.SOURCE_DEEP)),
        )

    def test_every_scanned_item_has_a_purpose(self):
        items = startup.scan_all()
        for item in items:
            self.assertTrue(startup.purpose_of(item).strip(), item.name)
