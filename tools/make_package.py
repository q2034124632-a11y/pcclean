# -*- coding: utf-8 -*-
"""打客户包（zip）。

为什么不用 Compress-Archive：build.bat 是 GBK 批处理，把中文文件名（安装.bat/卸载.bat）
经 cmd 传给 Windows PowerShell 时会被转码搞坏，压缩会**静默失败**、包根本没生成，
而批处理的退出码还是 0。python 的 zipfile 处理 Unicode 文件名没有这个问题。
"""
from __future__ import annotations

import hashlib
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIST = os.path.join(ROOT, "dist")

TOP_FILES = ["README.md", "setup.ps1", "uninstall.ps1", "install.ps1", "安装.bat", "卸载.bat"]
TOP_DIRS = ["PCClean", "PCClean-cli", "docs"]
PACKAGE_ROOT = "PCClean-1.1.0"  # 解压后得到的顶层文件夹名
HASH_DIRS = ["PCClean", "PCClean-cli"]
FIRST_RUN = "首次运行说明.txt"

FIRST_RUN_TEXT = """PCClean 首次运行说明
====================

一、怎么开始（推荐）
  1. 把整个压缩包解压到一个普通文件夹（例如 D:\\PCClean），
     不要放在 C:\\Program Files 下面。
  2. 双击 安装.bat。它会：
       - 校验每个文件的 SHA256（确认没被改过）
       - 把程序装到 %LOCALAPPDATA%\\PCClean
       - 去掉文件上的"来自 Internet"标记（所以之后启动不会再弹 SmartScreen）
       - 在桌面和开始菜单建快捷方式
  3. 从桌面图标启动即可。

二、不想安装
  直接进 PCClean\\ 文件夹，双击 PCClean.exe。
  这种"绿色"跑法会带下载标记，Windows 可能弹一次
  「Windows 已保护你的电脑」——点「更多信息 → 仍要运行」。
  想让这个提示消失：右键 安装.bat → 运行一次即可（以后用快捷方式启动）。

三、核对文件没被改过
  在解压目录打开 PowerShell，执行：
      Get-FileHash PCClean-<版本>-win64.zip -Algorithm SHA256
  把结果与下载页公布的 SHA256 对比，一致才用。

四、为什么会看到"未知发布者"
  本版本还没有买代码签名证书，所以 Windows 显示发布者未知。
  安装脚本已经做了完整性校验（MANIFEST.sha256），
  你也可以自己核对上面的 SHA256。买了证书的版本不会再有这个提示。

五、卸载
  右键开始菜单 → 应用和功能 → 搜 PCClean → 卸载；
  或运行 卸载.bat（可选是否保留隔离区里的备份文件）。

官方地址：<填你的下载页>
问题反馈：<填你的邮箱或微信>
"""


def write_first_run_note() -> str:
    """在 dist 下写一份纯文本说明，并打进包里。

    用 UTF-8 BOM：老版记事本读无 BOM 的 UTF-8 会乱码，而这份文件是给
    "不敢点 exe" 的用户看的，乱码等于白写。
    """
    path = os.path.join(DIST, FIRST_RUN, )
    with open(path, "w", encoding="utf-8-sig", newline="\r\n") as fh:
        fh.write(FIRST_RUN_TEXT)
    return path



def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest() -> tuple[str, int]:
    """按 setup.ps1 能读的格式重算清单（文件名沿用 MANIFEST.sha256）：`小写哈希  相对路径`，两空格分隔。

    清单必须在打包**这一刻**重算：先打包再算，或者沿用上一次的清单，
    客户机安装时就会因为 exe 变了而校验失败——"正品被判成假货"。
    """
    path = os.path.join(DIST, "MANIFEST.sha256")
    count = 0
    lines = []
    for name in HASH_DIRS:
        root = os.path.join(DIST, name)
        for folder, _dirs, files in os.walk(root):
            for filename in sorted(files):
                full = os.path.join(folder, filename)
                rel = os.path.relpath(full, DIST)
                lines.append(f"{sha256_of(full)}  {rel}")
                count += 1
    with open(path, "w", encoding="ascii", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    return path, count


def version() -> str:
    sys.path.insert(0, ROOT)
    from core.version import __version__  # noqa: WPS433

    return __version__


def build() -> int:
    target = os.path.join(DIST, f"PCClean-{version()}-win64.zip")
    if os.path.exists(target):
        os.remove(target)

    manifest, hashed = build_manifest()
    print(f"完整性清单：{manifest}（{hashed} 个文件）")

    note = write_first_run_note()
    print(f"首次运行说明：{note}")

    count = 0
    missing = []
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.write(note, PACKAGE_ROOT + "/" + FIRST_RUN)
        count += 1
        for name in TOP_FILES:
            path = os.path.join(ROOT, name)
            if not os.path.isfile(path):
                missing.append(name)
                continue
            zf.write(path, PACKAGE_ROOT + "/" + name)
            count += 1
        for name in TOP_DIRS:
            path = os.path.join(DIST, name) if name.startswith("PCClean") else os.path.join(ROOT, name)
            if not os.path.isdir(path):
                missing.append(name + "/")
                continue
            for folder, _dirs, files in os.walk(path):
                for filename in files:
                    full = os.path.join(folder, filename)
                    arc = os.path.relpath(full, DIST if path.startswith(DIST) else ROOT)
                    zf.write(full, PACKAGE_ROOT + "/" + arc.replace(os.sep, "/"))
                    count += 1
        manifest = os.path.join(DIST, "MANIFEST.sha256")
        if os.path.isfile(manifest):
            zf.write(manifest, PACKAGE_ROOT + "/MANIFEST.sha256")
            count += 1
        else:
            print("警告：dist\\MANIFEST.sha256 不存在，客户安装时会跳过完整性校验")

    size = os.path.getsize(target)
    print(f"客户包：{target}")
    print(f"  文件数：{count}")
    print(f"  体积  ：{size:,} 字节")
    if missing:
        print("  缺少：" + "、".join(missing))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(build())
