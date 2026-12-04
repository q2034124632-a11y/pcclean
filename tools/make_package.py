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
HASH_DIRS = ["PCClean", "PCClean-cli"]


def sha256_of(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest() -> tuple[str, int]:
    """按 setup.ps1 能读的格式重算清单：`小写哈希  相对路径`，两空格分隔。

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

    count = 0
    missing = []
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name in TOP_FILES:
            path = os.path.join(ROOT, name)
            if not os.path.isfile(path):
                missing.append(name)
                continue
            zf.write(path, name)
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
                    zf.write(full, arc.replace(os.sep, "/"))
                    count += 1
        manifest = os.path.join(DIST, "MANIFEST.sha256")
        if os.path.isfile(manifest):
            zf.write(manifest, "MANIFEST.sha256")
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
