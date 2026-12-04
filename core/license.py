"""授权：机器码绑定 + 本地离线激活码校验 + 7 天试用。

激活码结构（35 位，5 位一组便于抄写/粘贴）：

    机器码12 + 版本1 + 到期日6 + 签名16

- 机器码：core/machine.py 生成的 12 位十六进制，实现"一码一机"；
- 版本：P=买断永久，Y=按年（到期日生效）；
- 到期日：YYMMDD，买断为 000000；
- 签名：HMAC-SHA256(密钥, 前三段) 的前 16 位十六进制，防止手改到期日。

离线校验、不联网；授权文件放 %LOCALAPPDATA%\\PCClean\\license.key。
试用起点另在 HKCU\\Software\\PCClean 留一个锚点，删掉 trial.json 也重置不了试用期。

安全边界（必须诚实说明）：客户端里只有 HMAC 密钥，逆向 exe 理论上能伪造激活码。
对 29-99 元的工具来说，这个强度的性价比是合适的；真要更硬，只能上非对称签名
（客户端只放公钥），那是后话。
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from . import ed25519 as ed_mod
from . import machine as machine_mod
from . import paths

TRIAL_DAYS = 7
EDITION_FREE = "free"
EDITION_TRIAL = "trial"
EDITION_PRO = "pro"

_EDITION_CODES = {"P": "perpetual", "Y": "yearly"}
_EDITION_LABEL = {"perpetual": "永久版", "yearly": "年度版"}

# 密钥做一层简单混淆，避免 strings 一下就搜到明文。
_OBF = bytes([0x5A, 0x31, 0x77, 0x9C, 0x42, 0xE8, 0x13, 0x6D, 0xAA, 0x07, 0xF4, 0x28, 0x91, 0x3B, 0xC5, 0x60])


def _secret() -> bytes:
    return hashlib.sha256(bytes(b ^ 0x5C for b in _OBF) + b"pcclean-v1").digest()


def _sign(text: str) -> str:
    """旧版 HMAC 签名（35 位码），只为兼容已发出去的码保留。"""
    return hmac.new(_secret(), text.encode("utf-8"), hashlib.sha256).hexdigest()[:16].upper()


# ---------------------------------------------------------------- 非对称签名
# 客户端只带公钥；私钥在 tools/license_private.key，只留在卖家机器上。
# 这样逆向 exe 也造不出能用的激活码（旧版 HMAC 做不到这一点）。
PUBLIC_KEY_HEX = "991b41ba7119b0920b8b663809f355dde7e24c6007959ba92361ca7c65bdc026"
_SIG_B32_LEN = 103  # 64 字节签名的 base32（无填充）长度


def _b32encode(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=")


def _b32decode(text: str) -> bytes:
    pad = "=" * ((8 - len(text) % 8) % 8)
    return base64.b32decode(text + pad, casefold=True)


def _public_key() -> bytes:
    return bytes.fromhex(PUBLIC_KEY_HEX)


def _sign_strong(head: str, seed: bytes) -> str:
    public = ed_mod.public_key(seed)
    return _b32encode(ed_mod.sign(head.encode("utf-8"), seed, public))


def _verify_strong(head: str, sig_text: str) -> bool:
    try:
        sig = _b32decode(sig_text)
    except (ValueError, binascii.Error):
        return False
    # base32 末尾有填充位，必须要求"重新编码后完全一致"，否则改末位也能蒙过
    if _b32encode(sig) != sig_text.upper():
        return False
    return ed_mod.verify(sig, head.encode("utf-8"), _public_key())


def normalize_key(key: str) -> str:
    return re.sub(r"[^0-9A-Za-z]", "", key or "").upper()


def _split_head(machine: str, edition_code: str, expiry: date | None) -> str:
    machine = normalize_key(machine)[:12].ljust(12, "0")
    if edition_code == "P" or expiry is None:
        return f"{machine}P000000"
    return f"{machine}Y{expiry.strftime('%y%m%d')}"


def make_key(
    machine: str,
    edition_code: str = "P",
    expiry: date | None = None,
    seed: bytes | None = None,
) -> str:
    """卖家侧（tools/keygen.py）和测试用；客户端不调用这个函数生成码。

    传 seed（私钥）时产出不可伪造的 122 位新码；不传则退回旧的 35 位 HMAC 码。
    """
    head = _split_head(machine, edition_code, expiry)
    if seed is None:
        return head + _sign(head)
    return head + _sign_strong(head, seed)


@dataclass(frozen=True)
class KeyInfo:
    machine: str
    edition: str  # perpetual / yearly
    expiry: date | None

    @property
    def edition_label(self) -> str:
        return _EDITION_LABEL.get(self.edition, self.edition)

    def is_expired(self, today: date | None = None) -> bool:
        if self.expiry is None:
            return False
        return (today or date.today()) > self.expiry

    def days_left(self, today: date | None = None) -> int | None:
        if self.expiry is None:
            return None
        return max(0, (self.expiry - (today or date.today())).days)


def parse_key(key: str) -> KeyInfo | None:
    """只校验签名和格式，不校验机器码与有效期。两种码都认：122 位新码 / 35 位旧码。"""
    k = normalize_key(key)
    if len(k) == 19 + _SIG_B32_LEN:
        head, sig = k[:19], k[19:]
        if not _verify_strong(head, sig):
            return None
    elif len(k) == 35:
        head, sig = k[:19], k[19:]
        if not hmac.compare_digest(sig, _sign(head)):
            return None
    else:
        return None
    machine, code, expiry_text = head[:12], head[12], head[13:19]
    edition = _EDITION_CODES.get(code)
    if edition is None:
        return None
    expiry = None
    if code == "Y":
        try:
            expiry = datetime.strptime(expiry_text, "%y%m%d").date()
        except ValueError:
            return None
    return KeyInfo(machine=machine, edition=edition, expiry=expiry)


# ---------------------------------------------------------------- 本地存储
def _base_dir() -> str:
    # 与隔离区/备份共用同一套可写目录探测：%LOCALAPPDATA% 不可写时
    # （受限账户、被策略锁定的机器、沙箱）自动落到程序目录，激活才不会凭空失败。
    return paths.data_dir()


def _license_path() -> str:
    return os.path.join(_base_dir(), "license.key")


def _trial_path() -> str:
    return os.path.join(_base_dir(), "trial.json")


def _ensure_dir() -> bool:
    try:
        os.makedirs(_base_dir(), exist_ok=True)
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- 试用
# 试用起点在注册表留一份锚点：删掉 trial.json 也重置不了试用期。
# 位置：HKCU\Software\PCClean，值 Anchor = "<首次运行ISO>|<签名>"。
try:  # 非 Windows / 精简环境没有 winreg 时自动降级为"只认文件"
    import winreg as _winreg
except ImportError:  # pragma: no cover
    _winreg = None  # type: ignore[assignment]

_ANCHOR_RUN_KEY = r"Software\PCClean"
_ANCHOR_VALUE = "Anchor"


def _anchor_sign(first: str) -> str:
    return hmac.new(_secret(), f"anchor|{first}".encode(), hashlib.sha256).hexdigest()[:16]


def _read_anchor() -> str | None:
    """读注册表里的试用起点；读不到或签名不对返回 None。"""
    if _winreg is None:
        return None
    try:
        with _winreg.OpenKey(_winreg.HKEY_CURRENT_USER, _ANCHOR_RUN_KEY, 0, _winreg.KEY_READ) as key:
            raw, _kind = _winreg.QueryValueEx(key, _ANCHOR_VALUE)
    except (OSError, ValueError, AttributeError):
        return None
    if not isinstance(raw, str) or "|" not in raw:
        return None
    first, sig = raw.split("|", 1)
    try:
        datetime.fromisoformat(first)
    except ValueError:
        return None
    return first if hmac.compare_digest(sig, _anchor_sign(first)) else None


def _write_anchor(first: str) -> bool:
    if _winreg is None:
        return False
    try:
        with _winreg.CreateKeyEx(_winreg.HKEY_CURRENT_USER, _ANCHOR_RUN_KEY, 0, _winreg.KEY_SET_VALUE) as key:
            _winreg.SetValueEx(key, _ANCHOR_VALUE, 0, _winreg.REG_SZ, f"{first}|{_anchor_sign(first)}")
        return True
    except (OSError, ValueError, AttributeError):
        return False


def _trial_sign(first: str, last: str) -> str:
    return hmac.new(_secret(), f"trial|{first}|{last}".encode(), hashlib.sha256).hexdigest()[:16]


def _read_trial() -> dict | None:
    try:
        with open(_trial_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        if data.get("sig") != _trial_sign(data["first"], data["last"]):
            return None
        return data
    except (OSError, KeyError, ValueError):
        return None


def trial_started() -> bool:
    return _read_trial() is not None or _read_anchor() is not None


def _start_trial(now: datetime) -> dict:
    # 注册表锚点已存在时沿用它的起点：删 trial.json 不会重新给 7 天。
    anchor = _read_anchor()
    first = anchor or now.isoformat(timespec="seconds")
    data = {
        "first": first,
        "last": now.isoformat(timespec="seconds"),
    }
    data["sig"] = _trial_sign(data["first"], data["last"])
    _write_anchor(data["first"])
    if _ensure_dir():
        try:
            with open(_trial_path(), "w", encoding="utf-8") as fh:
                json.dump(data, fh)
        except OSError:
            pass
    return data


def trial_days_left(now: datetime | None = None) -> int | None:
    """返回试用剩余天数；未开始试用返回 None。

    trial.json 与注册表锚点取**更早**的那个起点，删文件 / 改文件都绕不过去。
    """
    now = now or datetime.now()
    data = _read_trial()
    candidates: list[datetime] = []
    last = now
    if data is not None:
        try:
            candidates.append(datetime.fromisoformat(data["first"]))
            last = datetime.fromisoformat(data["last"])
        except ValueError:
            return 0
    anchor = _read_anchor()
    if anchor:
        try:
            candidates.append(datetime.fromisoformat(anchor))
        except ValueError:
            pass
    if not candidates:
        return None
    first = min(candidates)
    # 系统时间被往回拨超过 2 小时 → 视为篡改，试用作废
    if now < last - timedelta(hours=2):
        return 0
    used = (now - first).total_seconds() / 86400
    left = TRIAL_DAYS - int(used)
    return max(0, min(TRIAL_DAYS, left))


def touch_trial() -> None:
    """每次启动刷新 last 时间戳，用于检测时钟回拨。"""
    now = datetime.now()
    data = _read_trial()
    if data is None:
        _start_trial(now)
        return
    data["last"] = now.isoformat(timespec="seconds")
    data["sig"] = _trial_sign(data["first"], data["last"])
    _write_anchor(data["first"])
    try:
        with open(_trial_path(), "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    except OSError:
        pass


# ---------------------------------------------------------------- 状态
@dataclass(frozen=True)
class LicenseState:
    edition: str
    key_info: KeyInfo | None = None
    trial_left: int | None = None
    message: str = ""

    @property
    def is_pro(self) -> bool:
        return self.edition == EDITION_PRO

    @property
    def allows_pro_features(self) -> bool:
        return self.edition in (EDITION_PRO, EDITION_TRIAL)

    @property
    def label(self) -> str:
        if self.edition == EDITION_PRO and self.key_info:
            if self.key_info.expiry is None:
                return f"专业版 · 永久"
            left = self.key_info.days_left() or 0
            return f"专业版 · 剩 {left} 天"
        if self.edition == EDITION_TRIAL:
            return f"试用中 · 剩 {self.trial_left or 0} 天"
        return "免费版"


def load_key() -> KeyInfo | None:
    try:
        with open(_license_path(), encoding="utf-8") as fh:
            raw = fh.read().strip()
    except OSError:
        return None
    info = parse_key(raw)
    if info is None:
        return None
    if info.machine != machine_mod.machine_id():
        return None
    return info


def current_state(now: datetime | None = None) -> LicenseState:
    info = load_key()
    if info is not None and not info.is_expired():
        return LicenseState(EDITION_PRO, key_info=info)
    if info is not None and info.is_expired():
        return LicenseState(EDITION_FREE, key_info=info, message="激活码已到期")
    left = trial_days_left(now)
    if left is not None and left > 0:
        return LicenseState(EDITION_TRIAL, trial_left=left)
    if left == 0:
        return LicenseState(EDITION_FREE, trial_left=0, message="试用已结束")
    return LicenseState(EDITION_FREE, trial_left=None, message="未激活")


def activate(key: str) -> tuple[bool, str]:
    """返回 (是否成功, 给用户看的提示)。"""
    info = parse_key(key)
    if info is None:
        return False, "激活码格式不正确，请检查是否复制完整（应为一串字母数字）。"
    local = machine_mod.machine_id()
    if info.machine != local:
        return False, (
            "此激活码属于另一台电脑，不能用在本机。\n"
            f"本机机器码：{machine_mod.machine_id_grouped()}\n"
            "请联系客服换码（换机通常免费一次）。"
        )
    if info.is_expired():
        return False, f"此激活码已于 {info.expiry} 到期。"
    if not _ensure_dir():
        return False, (
            "无法写入授权文件，请检查磁盘空间或杀毒软件拦截。\n"
            f"尝试写入的位置：{_base_dir()}"
        )
    try:
        with open(_license_path(), "w", encoding="utf-8") as fh:
            fh.write(normalize_key(key))
    except OSError as exc:
        return False, f"保存授权失败：{exc}"
    left = "" if info.expiry is None else f"，剩 {info.days_left()} 天"
    return True, f"激活成功：{info.edition_label}{left}。"


def deactivate() -> bool:
    try:
        os.remove(_license_path())
        return True
    except OSError:
        return False
