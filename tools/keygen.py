"""卖家发码工具 —— 不要和客户端 exe 一起发给客户。

用法：
    py tools\\keygen.py --machine 3F7A9C2B1D4E              # 永久版（默认 Ed25519 强签名）
    py tools\\keygen.py --machine 3F7A9C2B1D4E --days 365   # 年度版
    py tools\\keygen.py --machine local --days 30           # 给本机出测试码
    py tools\\keygen.py --machine 3F7A9C2B1D4E --legacy     # 出旧的 35 位 HMAC 码（兼容用）

机器码由客户在软件「激活」窗口里看到，让他发给你（12 位，形如 3F7A-9C2B-1D4E）。

私钥文件：tools\\license_private.key（32 字节种子的十六进制）。
**必须单独备份**：丢了就再也发不出能激活的新码（旧码仍可验）。
首次运行若文件不存在会自动生成，并把新公钥打印出来——
如果换了私钥，记得把 license.py 里的 PUBLIC_KEY_HEX 改成新公钥后再打包。
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import ed25519 as ed  # noqa: E402
from core import license as lic  # noqa: E402
from core import machine as machine_mod  # noqa: E402

SEED_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "license_private.key")


def load_seed(create: bool = True) -> bytes | None:
    try:
        with open(SEED_PATH, encoding="ascii") as fh:
            text = fh.read().strip()
        seed = bytes.fromhex(text)
        if len(seed) != 32:
            raise ValueError("私钥长度应为 32 字节")
        return seed
    except FileNotFoundError:
        if not create:
            return None
        seed = bytes(range(32)) if os.environ.get("PCCLEAN_KEYGEN_FAKE") else os.urandom(32)
        with open(SEED_PATH, "w", encoding="ascii") as fh:
            fh.write(seed.hex())
        print(f"已生成新私钥：{SEED_PATH}")
        print(f"对应公钥（写进 core/license.py 的 PUBLIC_KEY_HEX）：{ed.public_key(seed).hex()}")
        return seed


def formatted(key: str) -> str:
    return "-".join(key[i : i + 5] for i in range(0, len(key), 5))


def main() -> int:
    parser = argparse.ArgumentParser(description="PCClean 激活码生成（卖家专用）")
    parser.add_argument("--machine", required=True, help="客户机器码（12 位），或 local 表示本机")
    parser.add_argument("--days", type=int, default=0, help="有效天数；0 或省略表示永久")
    parser.add_argument("--count", type=int, default=1, help="生成数量")
    parser.add_argument("--legacy", action="store_true", help="生成旧的 35 位 HMAC 码（可被伪造，仅兼容）")
    args = parser.parse_args()

    if args.machine.lower() == "local":
        machine = machine_mod.machine_id()
    else:
        machine = lic.normalize_key(args.machine)[:12]
        if len(machine) != 12:
            print("机器码应为 12 位（去掉短横线）。")
            return 1

    expiry = None if args.days <= 0 else date.today() + timedelta(days=args.days)
    code = "P" if expiry is None else "Y"

    seed = None
    if not args.legacy:
        seed = load_seed()
        expected = ed.public_key(seed).hex()
        if expected != lic.PUBLIC_KEY_HEX:
            print("!! 私钥与客户端内置公钥不匹配，生成的码客户端验不过。")
            print(f"   私钥对应公钥：{expected}")
            print(f"   客户端公钥：  {lic.PUBLIC_KEY_HEX}")
            return 1

    print(f"机器码：{machine}")
    print(f"类型：{'永久' if expiry is None else f'到 {expiry}'}")
    print(f"签名：{'旧版 HMAC（可伪造）' if args.legacy else 'Ed25519（客户端只有公钥）'}")
    print("-" * 44)
    for _ in range(max(1, args.count)):
        key = lic.make_key(machine, code, expiry, seed=seed)
        assert lic.parse_key(key) is not None, "自检失败：生成的码自己验不过"
        print(formatted(key))
    print("-" * 44)
    print("把这个码发给客户，让他在「激活」窗口粘贴。")
    print("提醒：私钥 tools\\license_private.key 只留在你这台机器，切勿外传或写进安装包。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
