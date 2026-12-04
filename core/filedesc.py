"""给「读到的文件」配一句人话说明：它是什么、删了会怎样。

原则：只按扩展名和所在位置推断，不打开文件、不读内容、不联网；
认不出来就直说认不出来——宁可显得笨，也不编一个听起来很懂的答案。
"""

from __future__ import annotations

import os

_GB = 1024 ** 3

# ext -> (kind, 短名, 是什么, 删了会怎样)
_KINDS: dict[str, tuple[str, str, str, str]] = {}


def _register(kind: str, short: str, exts: tuple[str, ...], what: str, advice: str) -> None:
    for ext in exts:
        _KINDS[ext] = (kind, short, what, advice)


_register(
    "video", "视频",
    (".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".rmvb", ".rm", ".m4v",
     ".ts", ".webm", ".mpg", ".mpeg", ".3gp", ".vob", ".m2ts"),
    "视频文件",
    "自己拍的或下载的片子。删了只能重新下载或重拍，先确认不是唯一副本。",
)
_register(
    "audio", "音频",
    (".mp3", ".flac", ".wav", ".aac", ".m4a", ".ogg", ".wma", ".ape", ".opus"),
    "音频文件",
    "歌曲或录音。歌曲删了还能再下，自己录的音删了就没了。",
)
_register(
    "image", "图片",
    (".jpg", ".jpeg", ".png", ".bmp", ".gif", ".tif", ".tiff", ".webp", ".heic",
     ".raw", ".psd", ".svg", ".tga", ".ico", ".avif", ".jfif", ".emf", ".wmf"),
    "图片文件",
    "照片、截图或设计稿。删了不能恢复，先确认有备份。",
)
_register(
    "installer", "安装包",
    (".exe", ".msi", ".msix", ".appx", ".msu", ".cab"),
    "安装包",
    "装软件或驱动用的。装完基本没用，但重装时还得重新下；确认装好了再删。",
)
_register(
    "disc", "镜像",
    (".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".qcow2", ".vdi", ".ova", ".ovf", ".wim", ".esd"),
    "磁盘/光盘镜像",
    "装系统、开虚拟机或做备份用的。删了这份内容就没了，先确认没在挂载或使用。",
)
_register(
    "archive", "压缩包",
    (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".001"),
    "压缩包",
    "打包的备份或下载的压缩文件。解压过、确认内容还在，再删。",
)
_register(
    "document", "文档",
    (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".md",
     ".rtf", ".csv", ".epub", ".wps", ".et", ".dps", ".html", ".htm", ".mht"),
    "文档",
    "工作文件或资料。删了可能找不回来，先确认有备份或云盘里还有。",
)
_register(
    "backup", "备份/旧版",
    (".bak", ".old", ".backup", ".orig", ".sav", ".save", ".~", ".rej", ".tmp", ".temp"),
    "备份或旧版本文件",
    "软件升级前留下的旧文件。多数没用，但删前最好确认新版本一切正常。",
)
_register(
    "database", "数据库",
    (".db", ".sqlite", ".sqlite3", ".mdf", ".ldf", ".accdb", ".mdb", ".dbf"),
    "数据库文件",
    "某个软件的数据。删了那软件里的记录就没了，几乎不能还原。",
)
_register(
    "log", "日志",
    (".log", ".etl", ".dmp", ".mdmp", ".trace", ".evtx"),
    "日志/转储文件",
    "软件或系统记问题用的。一般可以删，出了问题要排查时才需要。",
)
_register(
    "code", "代码/中间产物",
    (".pyc", ".pyo", ".class", ".o", ".obj", ".pdb", ".lib", ".a", ".so", ".dll", ".jar"),
    "程序或编译产物",
    "某个程序运行时需要的文件。单看名字分不清是哪个软件的，别在系统目录里删它。",
)
_register(
    "font", "字体",
    (".ttf", ".ttc", ".otf", ".woff", ".woff2", ".fon"),
    "字体文件",
    "设计或办公用的字体。删了用到它的文档会变样，但不会损坏文档本身。",
)

_register(
    "code", "代码",
    (".py", ".pyi", ".pyc", ".pyo", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
     ".java", ".class", ".go", ".rs", ".c", ".h", ".hpp", ".hxx", ".cpp", ".cc",
     ".cs", ".vb", ".kt", ".swift", ".rb", ".php", ".pl", ".lua", ".sh", ".bash",
     ".ps1", ".bat", ".cmd", ".tcl", ".asm", ".s", ".m", ".r", ".scala", ".dart",
     ".vue", ".svelte", ".sql"),
    "程序源代码或编译产物",
    "开发者写的东西或它们的中间产物。不是你的资料，但删了项目可能编译不过。",
)
_register(
    "config", "配置",
    (".xml", ".xsd", ".xsl", ".xslt", ".json", ".jsonc", ".yaml", ".yml", ".toml",
     ".ini", ".cfg", ".conf", ".config", ".properties", ".targets", ".props",
     ".csproj", ".sln", ".gradle", ".cmake", ".mk", ".inf", ".reg", ".manifest"),
    "配置文件或数据交换文件",
    "软件靠它记设置、驱动靠它装。删了软件会回到默认设置，有的会直接报错。",
)
_register(
    "module", "程序模块",
    (".dll", ".so", ".dylib", ".pyd", ".sys", ".ocx", ".drv", ".jar", ".wasm"),
    "程序模块（被别的程序调用）",
    "不是你直接打开的文件，是软件的一部分。删了对应软件或驱动会坏。",
)
_register(
    "resource", "资源包",
    (".pak", ".nca", ".vpk", ".bsa", ".wad", ".flat", ".prefab", ".gtp", ".tpac",
     ".assets", ".bundle", ".res", ".ress", ".xnb", ".uasset", ".umap"),
    "软件/游戏的数据资源包",
    "照片、音效、地图这些被程序打包在里面。删了对应软件或游戏会缺资源甚至打不开；要省空间请用游戏平台「验证文件完整性」或整个卸载。",
)
_register(
    "binary", "二进制数据",
    (".bin", ".dat", ".enc", ".blob", ".raw", ".img.part"),
    "二进制数据文件",
    "看不出用途的机器数据，可能很重要也可能没用。删之前先看它跟哪个程序在一起。",
)
_register(
    "cert", "证书",
    (".cat", ".cer", ".crt", ".pem", ".pfx", ".p7b", ".p12"),
    "数字证书/签名文件",
    "用来证明文件或驱动没被改过。删了驱动签名校验会失败（有些文件还会被系统拒装）。",
)
_register(
    "mail", "邮件",
    (".msg", ".eml", ".pst", ".ost", ".mbox"),
    "邮件或其存档",
    "Outlook/Foxmail 的邮件数据。删了邮件就没了，先确认已备份。",
)
_register(
    "font", "字体",
    (".ttf", ".otf", ".ttc", ".fon", ".woff", ".woff2"),
    "字体文件",
    "装了之后文字才能正常显示。删了某些文档/网页的字会变方块。",
)
_register(
    "design", "设计稿",
    (".psd", ".ai", ".sketch", ".fig", ".xd", ".blend", ".max", ".c4d", ".indd"),
    "设计源文件",
    "分层可编辑的原稿，不是导出的成品图。删了基本没法和客户再改。",
)

_register(
    "game", "游戏资源",
    (".bik", ".bk2", ".usm", ".xscene", ".msh", ".msh.meta", ".sack", ".rpack",
     ".dl_", ".vdf", ".strings", ".loc", ".jsonl", ".binarypb", ".xbm",
     ".keystream", ".at", ".rsh", ".forms", ".th", ".hyb", ".len", ".sh_bin",
     ".tab", ".tab_i", ".env_bin", ".mat", ".gtp", ".tpac"),
    "游戏资源或游戏数据",
    "游戏本体的一部分（模型、贴图、过场动画、语言包、数据表）。删了游戏会缺资源、"
    "报错或直接打不开；要省空间请在游戏平台里「验证文件完整性」或整个卸载，别单独删。",
)
_register(
    "subtitle", "字幕",
    (".srt", ".ass", ".ssa", ".vtt", ".sub", ".idx", ".sup"),
    "视频字幕文件",
    "跟着视频的字幕。删了片子还能看，只是没字幕；多数可以再下。",
)

_UNKNOWN = ("unknown", "认不出", "认不出类型", "没有扩展名或类型很少见；看不出用途，建议先双击打开看看，确认没用再删。")

# 目录名 -> 说明。只写那些「名字就能看出来」的。
_FOLDERS: dict[str, str] = {
    "windows": "Windows 系统本身，删这里会把系统删坏。",
    "program files": "装在这台电脑上的软件，删了对应软件就打不开。",
    "program files (x86)": "32 位软件装在这里，删了对应软件就打不开。",
    "programdata": "软件共用的数据（配置、缓存、更新包），删错会让软件重新配置甚至报错。",
    "users": "所有用户的个人文件（桌面、文档、下载、图片），删了就是删你的资料。",
    "appdata": "软件的配置和缓存。清缓存可以，删整个 AppData 会让软件丢设置。",
    "local": "本机专用缓存（浏览器、微信等的缓存都在这下面）。",
    "roaming": "会跟着账号走的配置；删了软件设置会回到默认。",
    "downloads": "下载目录：安装包、片子、资料都可能在这，按需清。",
    "desktop": "桌面文件，删了就是从桌面消失。",
    "documents": "文档目录，工作文件通常在这。",
    "pictures": "图片目录，照片通常在这。",
    "videos": "视频目录。",
    "music": "音乐目录。",
    "node_modules": "前端项目的依赖包，删了要重新 npm install，项目本身不受影响。",
    ".git": "代码仓库的版本历史，删了就没法回退版本。",
    ".cache": "程序缓存，删了一般会自动重建。",
    "temp": "临时目录，里面的东西一般是过程文件，可清。",
    "tmp": "临时目录，可清。",
    "$recycle.bin": "回收站，里面的东西已经删过一次了。",
    "windows.old": "上一版 Windows 的旧系统，用来回退；确认不回退再清。",
    "system volume information": "系统还原点和索引，别动。",
    "recovery": "系统恢复分区里的内容，别动。",
    "esd": "系统升级下载的镜像缓存，升级完基本没用。",
    "steamapps": "Steam 游戏本体，删了要重新下载几十 GB。",
    "steam": "Steam 客户端的数据和游戏库。",
    "games": "游戏目录：游戏本体和存档都可能在下面，删之前确认。",
    "游戏": "游戏目录：游戏本体和存档都可能在下面，删之前确认。",
    "epic games": "Epic 游戏本体。",
    "wechat files": "微信的聊天文件（图片、视频、文档），删了聊天记录里的文件打不开。",
    "xwechat_files": "微信 4.x 的聊天文件，同上。",
    "tencent files": "QQ 的聊天文件和接收的文件。",
    "cache": "缓存目录，删了通常会重建；正在用的程序可能暂时变慢。",
    "caches": "缓存目录，同上。",
    "logs": "日志目录，一般可清。",
    "backup": "备份目录，删之前确认备份还要不要。",
    "backups": "备份目录，删之前确认备份还要不要。",
}

_FOLDER_FALLBACK = "文件夹：先点进去看看里面是什么再决定；不确定就留着。"

# 名字里带这些词的文件夹，给一句更具体的猜测（仍然只当猜测，让用户自己确认）
_FOLDER_NAME_HINTS = (
    (("driver", "drivers", "驱动"), "驱动相关，删了某些硬件可能不正常"),
    (("backup", "备份"), "备份目录，删了就没有第二份了"),
    (("movie", "video", "影视", "电影"), "影视文件，删了要重新下载/重新拍"),
    (("game", "游戏"), "游戏文件，删了要重新下载几十 GB"),
    (("photo", "picture", "照片", "图片"), "照片/图片，删了不可恢复（除非有备份）"),
    (("install", "setup", "安装"), "安装包或安装目录，装完一般就没用了"),
    (("iso", "镜像"), "系统/软件镜像，装完一般就没用了"),
    (("cache", "缓存"), "缓存目录，删了通常会重建"),
    (("temp", "临时"), "临时目录，里面的东西一般可以删"),
)


def extension(path: str) -> str:
    return os.path.splitext(path)[1].lower()


def kind_of(path: str) -> str:
    return _KINDS.get(extension(path), _UNKNOWN)[0]


def short(path: str) -> str:
    """两三个字的类型名，给窄表格用。"""
    info = _KINDS.get(extension(path))
    return info[1] if info else "文件"


# 文件头 -> 类型。只读前 512 字节，兜住「扩展名被改过 / 没有扩展名」的情况。
_SNIFF = (
    (0, b"MZ", "程序文件（EXE/DLL）", "Windows 可执行文件或模块，删了对应软件打不开。"),
    (0, b"PK\x03\x04", "压缩包（zip 格式）", "zip、Office 文档、安装包都可能长这样，先确认内容再删。"),
    (0, b"%PDF", "PDF 文档", "文档，删了要找原件或重新生成。"),
    (0, b"\x89PNG", "PNG 图片", "图片，删了不能恢复。"),
    (0, b"\xff\xd8\xff", "JPEG 图片", "图片，删了不能恢复。"),
    (0, b"GIF8", "GIF 图片", "图片。"),
    (0, b"SQLite format 3", "SQLite 数据库", "软件的数据文件，删了里面的记录就没了。"),
    (0, b"Rar!\x1a\x07", "RAR 压缩包", "压缩包。"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z 压缩包", "压缩包。"),
    (0, b"\x1f\x8b", "gzip 压缩文件", "压缩文件。"),
    (0, b"OggS", "OGG 媒体文件", "音频或视频。"),
    (0, b"ID3", "MP3 音频", "音频文件。"),
    (0, b"\xd0\xcf\x11\xe0", "旧版 Office 文档", "Word/Excel/PPT 的老格式，删了要找原件。"),
    (0, b"BIK", "Bink 过场动画", "游戏的过场视频，删了游戏可能卡在剧情处报错。"),
    (0, b"CRID", "CRI/USM 过场视频", "日系游戏常见的过场视频格式，同上。"),
    (0, b"NCA0", "Switch 游戏内容", "任天堂 Switch 的内容包，删了模拟器/游戏读不到。"),
    (0, b"\\x7fELF", "Linux 程序", "Linux 上的可执行文件，Windows 里跑不了。"),
    (4, b"ftyp", "MP4 视频", "视频文件。"),
)

_TEXT_WHAT = "纯文本文件"
_TEXT_ADVICE = "内容是可读文字（日志、配置、笔记都可能），删之前打开看一眼更稳。"


def sniff(path: str) -> tuple[str, str] | None:
    """按文件头猜类型；读不到或猜不出返回 None。只读前 512 字节。"""
    try:
        with open(path, "rb") as handle:
            head = handle.read(512)
    except OSError:
        return None
    if not head:
        return None
    for offset, magic, what, advice in _SNIFF:
        if head[offset:offset + len(magic)] == magic:
            return what, advice
    if b"\x00" not in head:
        printable = sum(1 for byte in head if byte in (9, 10, 13) or 32 <= byte < 127 or byte >= 0x80)
        if printable >= len(head) * 0.9:
            return _TEXT_WHAT, _TEXT_ADVICE
    return None


def describe_folder(path: str) -> str:
    name = os.path.basename(path.rstrip("\\/")).lower()
    if name in _FOLDERS:
        return "文件夹：" + _FOLDERS[name]
    for tokens, hint in _FOLDER_NAME_HINTS:
        if any(token in name for token in tokens):
            return f"文件夹（名字像「{name}」）：{hint}；点进去确认再删，不确定就留着。"
    return _FOLDER_FALLBACK


def describe(path: str, is_dir: bool = False, size: int = 0) -> str:
    """一句话说明：它是什么、删了会怎样。"""
    if is_dir or os.path.isdir(path):
        return describe_folder(path)
    ext = extension(path)
    info = _KINDS.get(ext)
    if info is not None:
        _kind, _short, what, advice = info
        text = f"{what}：{advice}"
    else:
        hit = sniff(path)
        if hit is not None:
            what, advice = hit
            label = ext or "没有扩展名"
            text = f"{what}：{advice}（按文件内容判断，扩展名{label}）"
        else:
            _kind, _short, what, advice = _UNKNOWN
            text = f"{what}：{advice}"
    if size >= _GB:
        text += " 这个有 %.1f GB。" % (size / _GB)
    return text


def describe_duplicate_group(count: int, size: int) -> str:
    return (
        "同一份内容的 %d 个副本（每个 %s）：留一份就够，其余可以删。"
        % (count, _human(size))
    )


def describe_duplicate_file(path: str) -> str:
    return "副本：" + short(path) + "文件，和同组的其它文件内容完全一样。"


def _human(size: int) -> str:
    for unit, base in (("GB", _GB), ("MB", 1024 ** 2), ("KB", 1024)):
        if size >= base:
            return "%.1f %s" % (size / base, unit)
    return "%d B" % size
