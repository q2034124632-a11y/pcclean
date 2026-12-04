"""发码工具：把「收款 → 生成激活码 → 发给客户 → 记账」收敛成一条命令。

用法（在 pcclean 根目录）：

    py tools\issue_key.py --machine 321539597ED5 --buyer 张三 --order 20261204-001
    py tools\issue_key.py --machine "3215-3959-7ED5" --edition Y --days 365 --buyer 李四
    py tools\issue_key.py --machine local --buyer 自己 --order 开发自测
    py tools\issue_key.py --ledger            # 只看已发出的码

它会：
1. 校验机器码（12 位十六进制，允许用「-」分组）；
2. 用本地私钥签一个激活码，并**立刻用客户端公钥验一遍**，签不出来就不会写账；
3. 同一台机器同一个版本重复发码时默认拦下（`--force` 可强发，用于客户重装/换码）；
4. 把记录追加到 `tools\orders.csv`（UTF-8-SIG，Excel 直接打开不乱码）；
5. 打印一段可以直接粘给客户的话。

私钥在 `tools\license_private.key`，**不要**把它和本脚本一起发给客户。
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import license as lic  # noqa: E402

LEDGER_NAME = "orders.csv"
LEDGER_HEADER = ["发出时间", "订单号", "买家", "机器码", "版本", "到期日", "激活码", "备注"]
EDITION_LABEL = {"P": "永久版", "Y": "年度版"}
SEED_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "license_private.key")


def ledger_path() -> str:
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), LEDGER_NAME)


def normalize_machine(text: str) -> str:
    """把客户发来的机器码整理成 12 位大写十六进制；不合法返回空串。"""
    cleaned = re.sub(r"[\s\-_:，,]+", "", str(text or "")).upper()
    if re.fullmatch(r"[0-9A-F]{12}", cleaned):
        return cleaned
    return ""


def machine_display(machine: str) -> str:
    return "-".join([machine[:4], machine[4:8], machine[8:]])


def load_seed(path: str = SEED_PATH) -> bytes:
    if not os.path.isfile(path):
        raise SystemExit(
            "找不到私钥 %s。\n请把备份的 license_private.key 放回 tools\\ 目录（见 docs\\签名与交付.md）。" % path
        )
    with open(path, "r", encoding="utf-8") as fh:
        hex_text = fh.read().strip().splitlines()[0]
    seed = bytes.fromhex(hex_text)
    if len(seed) != 32:
        raise SystemExit("私钥长度不对：期望 32 字节，实际 %d 字节。" % len(seed))
    return seed


def read_ledger(path: str = "") -> list[dict]:
    path = path or ledger_path()
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def append_ledger(row: dict, path: str = "") -> str:
    path = path or ledger_path()
    fresh = not os.path.isfile(path)
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "a", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=LEDGER_HEADER)
        if fresh:
            writer.writeheader()
        writer.writerow({key: row.get(key, "") for key in LEDGER_HEADER})
    return path


def find_existing(rows: list[dict], machine: str, edition: str) -> list[dict]:
    return [
        row
        for row in rows
        if normalize_machine(row.get("机器码", "")) == machine
        and str(row.get("版本", "")) == EDITION_LABEL.get(edition, edition)
    ]


def issue(
    machine_text: str,
    edition: str = "P",
    days: int = 0,
    buyer: str = "",
    order: str = "",
    note: str = "",
    force: bool = False,
    seed: bytes | None = None,
    ledger: str = "",
) -> dict:
    """发一个码；返回记录行。参数错误抛 ValueError（调用方负责展示）。"""
    machine = normalize_machine(machine_text)
    if not machine:
        raise ValueError("机器码不合法：应为主界面「关于」里那 12 位（可以带 - 分组），例如 3215-3959-7ED5。")
    edition = (edition or "P").upper()
    if edition not in ("P", "Y"):
        raise ValueError("版本只能是 P（永久）或 Y（年度）。")
    if edition == "Y":
        if days <= 0:
            raise ValueError("年度版必须给 --days（例如 365）。")
        expiry = dt.date.today() + dt.timedelta(days=int(days))
    else:
        days = 0
        expiry = None
    existing = find_existing(read_ledger(ledger), machine, edition)
    if existing and not force:
        raise ValueError(
            "这台机器已经发过%s（订单 %s，%s）。真要重发请加 --force。"
            % (EDITION_LABEL[edition], existing[-1].get("订单号") or "无", existing[-1].get("发出时间") or "")
        )
    seed = seed if seed is not None else load_seed()
    key = lic.make_key(machine, edition_code=edition, expiry=expiry, seed=seed)
    info = lic.parse_key(key)  # 自检：签出来的码必须能被客户端公钥验过
    if info is None:
        raise ValueError("生成后自检失败：签出来的码客户端验不过，请检查私钥与 core/license.py 的公钥是否配对。")
    row = {
        "发出时间": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "订单号": order or "",
        "买家": buyer or "",
        "机器码": machine_display(machine),
        "版本": EDITION_LABEL[edition],
        "到期日": expiry.strftime("%Y-%m-%d") if expiry else "永久",
        "激活码": key,
        "备注": note or "",
    }
    append_ledger(row, ledger)
    return row


def delivery_text(row: dict) -> str:
    return "\n".join(
        [
            "您好，激活码已生成，请按下面三步操作：",
            "",
            "1）打开 PCClean → 右上角「激活 →」；",
            "2）把「机器码」发我核对（应该是 %s）；" % row["机器码"],
            "3）把下面这串激活码整段复制进去，点「立即激活」。",
            "",
            "激活码（中间不要加空格、不要漏字符）：",
            row["激活码"],
            "",
            "版本：%s　到期：%s" % (row["版本"], row["到期日"]),
            "",
            "如果提示「格式不正确」，多半是复制时少了字符，麻烦整段重新复制一次；",
            "提示「属于另一台电脑」，说明机器码对不上，把「关于」页里的机器码截图发我即可。",
        ]
    )


def _print_ledger(rows: list[dict]) -> None:
    if not rows:
        print("还没有发过码。")
        return
    print("%-19s %-14s %-10s %-14s %-6s %s" % ("发出时间", "订单号", "买家", "机器码", "版本", "到期日"))
    for row in rows:
        print(
            "%-19s %-14s %-10s %-14s %-6s %s"
            % (
                row.get("发出时间", "")[:19],
                (row.get("订单号") or "")[:14],
                (row.get("买家") or "")[:10],
                row.get("机器码", "")[:14],
                row.get("版本", ""),
                row.get("到期日", ""),
            )
        )
    print("\n共 %d 条，明细在 %s" % (len(rows), ledger_path()))


def main(argv: list[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    parser = argparse.ArgumentParser(description="发激活码并记账（卖家侧工具）")
    parser.add_argument("--machine", default="", help="客户机器码，如 321539597ED5 或 3215-3959-7ED5；写 local 用本机")
    parser.add_argument("--edition", default="P", help="P=永久（默认）、Y=年度")
    parser.add_argument("--days", type=int, default=0, help="年度版的天数，例如 365")
    parser.add_argument("--buyer", default="", help="买家备注（昵称/订单人）")
    parser.add_argument("--order", default="", help="订单号，便于对账")
    parser.add_argument("--note", default="", help="备注")
    parser.add_argument("--force", action="store_true", help="这台机器已发过同版本时仍然再发")
    parser.add_argument("--ledger", action="store_true", help="只打印已发码记录")
    parser.add_argument("--csv", action="store_true", help="只打印记录（CSV 原样）")
    args = parser.parse_args(argv)

    if args.ledger or args.csv:
        rows = read_ledger()
        if args.csv:
            print(",".join(LEDGER_HEADER))
            for row in rows:
                print(",".join(str(row.get(key, "")).replace(",", "，") for key in LEDGER_HEADER))
        else:
            _print_ledger(rows)
        return 0

    if not args.machine:
        parser.error("要给 --machine（客户机器码，或 local 表示本机）")
    machine_text = args.machine
    if machine_text.strip().lower() == "local":
        from core import machine as machine_mod

        machine_text = machine_mod.machine_id()
    try:
        row = issue(
            machine_text,
            edition=args.edition,
            days=args.days,
            buyer=args.buyer,
            order=args.order,
            note=args.note,
            force=args.force,
        )
    except ValueError as exc:
        print("没有发码：%s" % exc)
        return 1
    print("已记账：%s" % ledger_path())
    print("-" * 60)
    print(delivery_text(row))
    print("-" * 60)
    print("机器码：%s　版本：%s　到期：%s" % (row["机器码"], row["版本"], row["到期日"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
