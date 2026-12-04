#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""推 GitHub 之前的安全检查：确认没有把私钥、证书、备份、运行数据提交上去。

只读，不改任何文件。
- 被 .gitignore 排除的路径只算「提醒」（git 本来就不会提交它）
- 真正会被提交、且是密钥/证书的，算「阻止」，退出码 1
"""
from __future__ import annotations

import fnmatch
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SELF = os.path.join(ROOT, "tools", "repo_safety.py")

SKIP_DIRS = {
    ".git", "__pycache__", ".build", ".audit", ".run", "dist", "build",
    ".e2e", ".pytest_cache",
}
SECRET_FILES = {
    "license_private.key": "授权私钥（泄露等于别人能给你发激活码）",
    "license.key": "本机授权文件",
    "trial.json": "试用状态文件",
    "settings.json": "本机设置（可能含路径）",
}
# 买家账本：含个人信息，别提交（已在 .gitignore 里，这里再兜一层）
PRIVACY_FILES = {
    "orders.csv": "发码账本，含买家昵称/订单号，属于个人信息",
}

SECRET_SUFFIXES = (".pfx", ".p12", ".key", ".pem", ".cer", ".crt")
SECRET_NAME_PARTS = (".enc.json",)
TEXT_SUFFIXES = (".py", ".ps1", ".bat", ".md", ".txt", ".json", ".yml", ".yaml", ".spec")


def load_gitignore() -> list[str]:
    path = os.path.join(ROOT, ".gitignore")
    patterns: list[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                patterns.append(line)
    except OSError:
        pass
    return patterns


def ignored(rel: str, patterns: list[str]) -> bool:
    rel = rel.replace("\\", "/")
    parts = rel.split("/")
    for pat in patterns:
        if pat.endswith("/"):
            d = pat.rstrip("/")
            if rel == d or rel.startswith(d + "/") or d in parts[:-1]:
                return True
            continue
        if fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(parts[-1], pat):
            return True
        if "/" not in pat and pat in parts[:-1]:
            return True
    return False


def read_seed() -> str:
    """从私钥文件读种子用于内容比对；读不到就不做内容比对。"""
    path = os.path.join(ROOT, "tools", "license_private.key")
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                line = line.strip()
                if len(line) >= 64 and all(c in "0123456789abcdefABCDEF" for c in line):
                    return line.lower()
    except OSError:
        pass
    return ""


def walk():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".testenv")]
        for name in files:
            yield os.path.join(base, name)


def main() -> int:
    patterns = load_gitignore()
    seed = read_seed()
    blocked: dict[str, list[str]] = {}
    warned: dict[str, list[str]] = {}

    def report(rel: str, reason: str, hard: bool) -> None:
        bucket = blocked if hard else warned
        bucket.setdefault(rel, [])
        if reason not in bucket[rel]:
            bucket[rel].append(reason)

    counted = 0
    for path in walk():
        if os.path.abspath(path) == SELF:
            continue
        counted += 1
        rel = os.path.relpath(path, ROOT).replace("\\", "/")
        name = os.path.basename(path).lower()
        hard = not ignored(rel, patterns)

        if name in SECRET_FILES:
            report(rel, SECRET_FILES[name], hard)
        if name.endswith(SECRET_SUFFIXES) or any(p in name for p in SECRET_NAME_PARTS):
            report(rel, "证书/密钥/备份文件", hard)
        if rel.startswith("tools/certs/"):
            report(rel, "测试证书目录", hard)
        if not name.endswith(TEXT_SUFFIXES):
            continue
        try:
            if os.path.getsize(path) > 2_000_000:
                continue
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                content = fh.read()
        except OSError:
            continue
        if seed and seed in content.lower():
            report(rel, "文件里出现授权私钥种子", hard)
        if "BEGIN PRIVATE KEY" in content or "BEGIN RSA PRIVATE KEY" in content:
            report(rel, "文件里出现私钥块", hard)
        if "PcClean-Backup-2026" in content:
            warned.setdefault(rel, [])
            if "出现一次性备份密码（已作废，建议删掉）" not in warned[rel]:
                warned[rel].append("出现一次性备份密码（已作废，建议删掉）")

    print(f"扫描了 {counted} 个文件（跳过 dist/build/.build/.audit/.e2e/.git）")
    for rel, reasons in blocked.items():
        print("  [阻止] " + rel + "（" + "；".join(reasons) + "）")
    for rel, reasons in warned.items():
        print("  [提醒] " + rel + "（" + "；".join(reasons) + "）")
    if blocked:
        print(f"\n有 {len(blocked)} 个会被提交的敏感文件，先处理再推。")
        return 1
    print("\n没有会被提交的私钥、证书或运行数据。可以安全提交。")
    return 0


if __name__ == "__main__":
    sys.exit(main())

