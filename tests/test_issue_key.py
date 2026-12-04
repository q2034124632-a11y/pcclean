"""发码工具：机器码归一、记账、重复发码拦截、签出来的码能被客户端验过。"""
import csv
import datetime as dt
import os
import tempfile
import unittest
from unittest import mock

import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import ed25519, license as lic  # noqa: E402
from tools import issue_key  # noqa: E402

SEED = bytes(range(32))
PUB = ed25519.public_key(SEED).hex()


class IssueKeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.ledger = os.path.join(self.tmp, "orders.csv")
        patcher = mock.patch.object(lic, "PUBLIC_KEY_HEX", PUB)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def issue(self, machine="321539597ED5", **kwargs):
        kwargs.setdefault("seed", SEED)
        return issue_key.issue(machine, ledger=self.ledger, **kwargs)

    def test_normalize_accepts_grouped_and_rejects_junk(self):
        self.assertEqual(issue_key.normalize_machine("3215-3959-7ED5"), "321539597ED5")
        self.assertEqual(issue_key.normalize_machine(" 321539597ed5 "), "321539597ED5")
        self.assertEqual(issue_key.normalize_machine("3215:3959:7ED5"), "321539597ED5")
        self.assertEqual(issue_key.normalize_machine("12345"), "")
        self.assertEqual(issue_key.normalize_machine("ZZZZZZZZZZZZ"), "")
        self.assertEqual(issue_key.normalize_machine(None), "")

    def test_permanent_key_is_recorded_and_verifies(self):
        row = self.issue(buyer="张三", order="A1")
        self.assertEqual(row["版本"], "永久版")
        self.assertEqual(row["到期日"], "永久")
        self.assertEqual(row["机器码"], "3215-3959-7ED5")
        info = lic.parse_key(row["激活码"])
        self.assertIsNotNone(info, "签出来的码必须能通过客户端公钥校验")
        self.assertEqual(info.machine, "321539597ED5")
        with open(self.ledger, "r", encoding="utf-8-sig", newline="") as fh:
            rows = list(csv.DictReader(fh))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["买家"], "张三")

    def test_yearly_sets_expiry_from_days(self):
        row = self.issue(edition="Y", days=365)
        self.assertEqual(row["版本"], "年度版")
        expected = (dt.date.today() + dt.timedelta(days=365)).strftime("%Y-%m-%d")
        self.assertEqual(row["到期日"], expected)

    def test_duplicate_machine_is_refused_unless_forced(self):
        self.issue(order="first")
        with self.assertRaises(ValueError) as ctx:
            self.issue(order="second")
        self.assertIn("已经发过", str(ctx.exception))
        self.issue(order="third", force=True)
        self.assertEqual(len(issue_key.read_ledger(self.ledger)), 2)

    def test_same_machine_other_edition_is_not_duplicate(self):
        self.issue()
        row = self.issue(edition="Y", days=365)
        self.assertEqual(row["版本"], "年度版")

    def test_bad_inputs_raise(self):
        with self.assertRaises(ValueError):
            self.issue(machine="not-a-machine")
        with self.assertRaises(ValueError):
            self.issue(edition="X")
        with self.assertRaises(ValueError):
            self.issue(edition="Y", days=0)

    def test_delivery_text_contains_key_and_machine(self):
        row = self.issue()
        text = issue_key.delivery_text(row)
        self.assertIn(row["激活码"], text)
        self.assertIn("3215-3959-7ED5", text)
        self.assertIn("立即激活", text)

    def test_ledger_header_written_on_fresh_file(self):
        self.issue()
        with open(self.ledger, "r", encoding="utf-8-sig") as fh:
            head = fh.readline().strip()
        self.assertEqual(head, ",".join(issue_key.LEDGER_HEADER))

    def test_report_only_mode_does_not_write(self):
        self.assertEqual(issue_key.main(["--ledger"]), 0)
        self.assertFalse(os.path.exists(self.ledger))

    def test_missing_private_key_is_reported(self):
        with mock.patch.object(issue_key, "SEED_PATH", os.path.join(self.tmp, "nope.key")):
            with self.assertRaises(SystemExit) as ctx:
                issue_key.load_seed(os.path.join(self.tmp, "nope.key"))
        self.assertIn("找不到私钥", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
