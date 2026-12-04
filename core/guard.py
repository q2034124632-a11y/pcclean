"""安全护栏：所有删除动作在执行前必须经过这里。

设计原则（比市面上的清理工具更保守）：
1. 只允许删除"规则显式声明目录"内部的东西，绝不允许删除目录本身；
2. 系统核心目录、程序目录、用户文档目录永远不碰，即使规则写错；
3. 符号链接 / 目录联接一律不跟随，避免顺着链接删到别处；
4. 路径层级过浅（如 C:\\Windows）直接拒绝；
5. **保护规则按"盘内相对位置"判断，不是只认 C 盘**——双系统机器上
   D:\\Windows\\System32 和 C:\\Windows\\System32 一样危险。
"""
from __future__ import annotations

import os
import re

# 这些目录本身（不是子目录）永远不允许作为清理基底。
# 按"盘符 + 相对位置"拆开写：任何盘的这些位置都算系统/根目录。
_DENY_ROOTS = {
    "",  # 盘符根目录本身
    "windows",
    "users",
    "programdata",
    "perflogs",
    "recovery",
    "system volume information",
    "program files",
    "program files (x86)",
}

# 基底目录的最小层级：C:\temp 这种只有 2 层的目录一律拒绝。
# 数据盘（非系统盘）放宽到 2 层：D:\电影 这种目录是用户真实会清的地方，
# 但仍然拒绝盘符根目录本身（见 _DENY_ROOTS 的 ""）。
MIN_BASE_DEPTH = 3
MIN_BASE_DEPTH_DATA = 2

# 无论规则怎么写，这些位置及其子目录永远不允许作为清理目标。
# 同样是盘内相对位置，任何盘都适用。
_DENY_PREFIXES = (
    "windows\\system32",
    "windows\\syswow64",
    "windows\\winsxs",
    "windows\\servicing",
    "program files",
    "program files (x86)",
    "programdata\\microsoft\\windows defender",
    "$recycle.bin",  # 回收站单独走 SHEmptyRecycleBin，不按文件搬
)

# 用户资料目录：任何情况下不作为清理目标
USER_DATA_DIRS = (
    "documents",
    "desktop",
    "pictures",
    "videos",
    "music",
    "onedrive",
    "dropbox",
)

# 这些文件名是系统启动/休眠文件，绝不清理
PROTECTED_NAMES = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "bootmgr",
    "ntldr",
    "boot.ini",
    "desktop.ini",
}

# 极少数"应用把缓存放在用户资料目录里"的情况，按精确路径开一个窄口子。
# 微信 4.x 把 cache/temp 放在 文档\xwechat_files\<账号>\ 下（实测确认），
# 不开这个口子，清理规则永远命中不了、用户看到"清了 0 字节"。
# 只放 cache/temp，msg（聊天图片视频）仍然一律拒绝。
_ALLOWED_APP_CACHE = (
    re.compile(r"^[a-z]:\\users\\[^\\]+\\documents\\xwechat_files\\[^\\]+\\(cache|temp)(\\|$)"),
)


def _is_allowed_app_cache(path: str) -> bool:
    p = normalize(path)
    return any(rx.match(p) for rx in _ALLOWED_APP_CACHE)


def normalize(path: str) -> str:
    """统一成绝对路径 + 小写 + 去掉结尾分隔符，便于比较。"""
    p = os.path.normcase(os.path.abspath(os.path.expandvars(path)))
    if len(p) > 3:
        p = p.rstrip("\\/")
    return p


def split_drive(path: str) -> tuple[str, str]:
    """把 c:\\windows\\system32 拆成 ("c:", "windows\\\\system32")。"""
    p = normalize(path)
    drive = p[:2]
    rest = p[2:].lstrip("\\")
    return drive, rest


def _depth(path: str) -> int:
    return len([x for x in normalize(path).split("\\") if x])


def _is_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
        return bool(getattr(st, "st_file_attributes", 0) & 0x400)
    except OSError:
        return False


def system_drive() -> str:
    """系统盘盘符（小写，带冒号），默认 c:。"""
    root = os.environ.get("SystemDrive", "C:")
    return (root or "C:").strip().rstrip("\\").lower()[:2]


def is_user_data_dir(path: str) -> bool:
    parts = [x.lower() for x in normalize(path).split("\\") if x]
    if len(parts) < 4:
        return False
    # <盘符>:\users\<name>\<dir>
    if parts[1] == "users" and parts[3] in USER_DATA_DIRS:
        return True
    return False


def is_user_profile_root(path: str) -> bool:
    """<盘符>:\\users\\<name> 这种整个用户配置目录，绝不允许作为清理基底。"""
    parts = [x.lower() for x in normalize(path).split("\\") if x]
    return len(parts) == 3 and parts[1] == "users"


def _denied_as_root(rest: str) -> bool:
    return rest in _DENY_ROOTS


# 其他盘上"确定是垃圾"的目录：它们的层级天然很浅（D:\Temp、D:\Windows.old），
# 按层级规则会被拒绝，所以单独放行——但只放行这几个名字，且仍然禁止删除目录本身。
_JUNK_BASES = tuple(
    re.compile(pattern)
    for pattern in (
        r"^[a-z]:\\(windows\.old|\$windows\.~bt|\$windows\.~ws)(\\|$)",
        r"^[a-z]:\\esd\\download(\\|$)",
        r"^[a-z]:\\(temp|tmp|temp files|临时文件)(\\|$)",
    )
)


_TEMP_BASE = re.compile(r"^[a-z]:\\(temp|tmp|temp files|临时文件)(\\|$)")


def _is_temp_base(path: str) -> bool:
    return bool(_TEMP_BASE.match(path))


def is_junk_base(path: str) -> bool:
    """是不是其他盘上允许清理的浅层垃圾目录（白名单）。

    只对数据盘放行盘根下的 Temp/tmp；系统盘上的 C:\\Temp 仍然按
    "层级过浅" 拒绝，免得把清理边界放宽到 C 盘根目录。
    """
    p = normalize(path).lower()
    if not any(pattern.match(p) for pattern in _JUNK_BASES):
        return False
    drive, _rest = split_drive(p)
    if drive == system_drive().lower() and _is_temp_base(p):
        return False
    return True


def _denied_prefix(rest: str) -> bool:
    for denied in _DENY_PREFIXES:
        if rest == denied or rest.startswith(denied + "\\"):
            return True
    return False


def validate_base_dir(base: str) -> tuple[bool, str]:
    """校验规则声明的基底目录是否可信。"""
    p = normalize(base)
    drive, rest = split_drive(p)
    if _denied_as_root(rest):
        return False, "系统/用户根目录，拒绝作为清理根目录"
    if is_junk_base(p):
        return True, ""
    min_depth = MIN_BASE_DEPTH if drive == system_drive() else MIN_BASE_DEPTH_DATA
    if _depth(p) < min_depth:
        return False, "目录层级过浅，拒绝作为清理根目录"
    if _denied_prefix(rest):
        return False, "命中系统保护目录"
    if is_user_profile_root(p):
        return False, "命中用户资料目录"
    if is_user_data_dir(p) and not _is_allowed_app_cache(p):
        return False, "命中用户资料目录"
    return True, ""


def validate_target(item: str, base: str) -> tuple[bool, str]:
    """校验单个待删目标：必须是 base 的子项，且不触碰任何保护规则。"""
    item_n = normalize(item)
    base_n = normalize(base)

    if item_n == base_n:
        # 盘根下那几个"名字就写着是垃圾"的目录（D:\Temp、D:\Windows.old）：
        # 允许把整个目录搬走，而不是逐个搬里面的文件；其余情况一律拒绝。
        if is_junk_base(item_n):
            return True, ""
        return False, "不允许删除规则根目录本身"
    if not item_n.startswith(base_n + "\\"):
        return False, "目标不在规则声明的目录内"
    if _depth(item_n) <= _depth(base_n):
        return False, "目标层级异常"

    name = os.path.basename(item_n)
    if name.lower() in PROTECTED_NAMES:
        return False, "系统启动/休眠文件"

    _drive, rest = split_drive(item_n)
    if _denied_prefix(rest):
        return False, "命中系统保护目录"

    if is_user_data_dir(item_n) and not _is_allowed_app_cache(item_n):
        return False, "命中用户资料目录"

    if _is_reparse(item_n):
        return False, "符号链接/目录联接，不跟随"

    # 路径上任意一级是链接也拒绝（防止父目录被替换）
    probe = item_n
    while probe and normalize(probe) != base_n and _depth(probe) > _depth(base_n):
        if _is_reparse(probe):
            return False, "路径包含符号链接/联接"
        probe = os.path.dirname(probe)

    return True, ""
