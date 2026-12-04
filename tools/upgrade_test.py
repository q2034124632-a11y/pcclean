"""升级路径验证：真的走一遍「旧版本 → 新包覆盖」，而不是只检查脚本文字。

用法：
    py tools\\upgrade_test.py            # 跑完输出 PASS 行，失败退出码 1
    py tools\\upgrade_test.py --keep     # 保留临时目录便于查看

它做的事：
  1. 造一个「旧安装目录」：PCClean\\PCClean.exe（内容 OLD）、_internal\\old.dll、README.md
  2. 造一个「客户包」update.zip：带顶层目录 PCClean-1.2.0\\，里面有新的 PCClean\\PCClean.exe（内容 NEW）、_internal\\new.dll
  3. 调用 core.updater.apply_update_zip(..., restart=False)，等它自己跑完
  4. 校验：exe 内容变成 NEW、没有 PCClean\\PCClean 嵌套、new.dll 到位、old.dll 保留、
     备份目录里有旧 exe、日志四行齐全
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

HERE = os.path.dirname(os.path.abspath(__file__))


def make_old_install(target: str) -> None:
    os.makedirs(os.path.join(target, "_internal"), exist_ok=True)
    with open(os.path.join(target, "PCClean.exe"), "wb") as handle:
        handle.write(b"OLD-1.0.0")
    with open(os.path.join(target, "_internal", "old.dll"), "wb") as handle:
        handle.write(b"old-dll")
    with open(os.path.join(target, "README.md"), "w", encoding="utf-8") as handle:
        handle.write("旧版说明\n")


def make_package(path: str) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("PCClean-1.2.0/PCClean/PCClean.exe", b"NEW-1.2.0")
        zf.writestr("PCClean-1.2.0/PCClean/_internal/new.dll", b"new-dll")
        zf.writestr("PCClean-1.2.0/README.md", "新版说明\n".encode("utf-8"))
        zf.writestr("PCClean-1.2.0/安装.bat", b"@echo off\n")


def wait_log(log_path: str, needle: str, timeout: float = 90.0) -> str:
    deadline = time.time() + timeout
    text = ""
    while time.time() < deadline:
        if os.path.isfile(log_path):
            try:
                with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                text = ""
            if needle in text:
                return text
        time.sleep(0.4)
    return text


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true", help="保留临时目录")
    args = parser.parse_args()

    work = tempfile.mkdtemp(prefix="pcclean-upgrade-")
    home = os.path.join(work, "home")
    os.makedirs(home, exist_ok=True)
    os.environ["PCCLEAN_HOME"] = home            # 日志/脚本都落在临时目录，不碰真数据
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")

    import core.paths as paths  # noqa: E402

    paths.data_dir.cache_clear()
    import core.updater as updater  # noqa: E402

    install = os.path.join(work, "Install", "PCClean")
    package = os.path.join(work, "update.zip")
    make_old_install(install)
    make_package(package)

    log_path = os.path.join(paths.data_dir("updates"), "apply_update.log")
    if os.path.isfile(log_path):
        os.remove(log_path)

    result = updater.apply_update_zip(package, install_dir=install, restart=False)
    if not result.get("ok"):
        print(f"FAIL 启动更新脚本失败：{result.get('message')}")
        return 1

    text = wait_log(log_path, "覆盖完成")
    failures = []

    with open(os.path.join(install, "PCClean.exe"), "rb") as handle:
        exe = handle.read()
    if exe != b"NEW-1.2.0":
        failures.append(f"主程序没有换成新版（实际 {exe[:24]!r}）")
    else:
        print("PASS 主程序已替换为新版")

    if os.path.isdir(os.path.join(install, "PCClean")):
        failures.append("出现了 PCClean\\PCClean 嵌套目录")
    else:
        print("PASS 没有多套一层目录")

    if not os.path.isfile(os.path.join(install, "_internal", "new.dll")):
        failures.append("新的 _internal\\new.dll 没到位")
    else:
        print("PASS 新组件已到位")

    if not os.path.isfile(os.path.join(install, "_internal", "old.dll")):
        failures.append("旧组件 old.dll 被误删")
    else:
        print("PASS 旧组件保留（覆盖不是清空）")

    backups = [name for name in os.listdir(work)
               if name.startswith("backup-")]
    ok_backup = False
    for name in backups:
        old_exe = os.path.join(work, name, "PCClean", "PCClean.exe")
        if os.path.isfile(old_exe):
            with open(old_exe, "rb") as handle:
                if handle.read() == b"OLD-1.0.0":
                    ok_backup = True
    if ok_backup:
        print(f"PASS 有旧版本备份（{len(backups)} 个 backup-*）")
    else:
        failures.append("没找到含旧 exe 的备份目录")

    for needle in ("开始更新", "旧版本备份", "解压根", "覆盖完成"):
        if needle not in text:
            failures.append(f"日志缺少「{needle}」")
    if not failures:
        print("PASS 更新日志四行齐全")

    if args.keep:
        print(f"临时目录：{work}")
    else:
        shutil.rmtree(work, ignore_errors=True)

    if failures:
        print("\n失败：")
        for item in failures:
            print(" - " + item)
        return 1
    print("\n升级路径：全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
