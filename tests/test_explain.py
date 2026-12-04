"""解释层测试：每条规则都得讲清楚"是什么/为什么/会怎样/怎么救"。"""
from __future__ import annotations

import unittest

from core import explain
from core.rules import DEFAULT_RULES, RISK_LOW


class ExplainTests(unittest.TestCase):
    def test_every_rule_has_four_fields(self) -> None:
        for rule in DEFAULT_RULES:
            text = explain.explain(rule)
            for key in ("what", "why", "after", "restore"):
                self.assertTrue(text[key].strip(), f"{rule.id} 的 {key} 是空的")

    def test_recycle_bin_warns_about_permanent_delete(self) -> None:
        rule = next(r for r in DEFAULT_RULES if r.id == "recycle_bin")
        text = explain.explain(rule)
        self.assertIn("永久", text["after"])
        self.assertIn("无法还原", text["restore"])

    def test_windows_old_mentions_rollback_loss(self) -> None:
        rule = next(r for r in DEFAULT_RULES if r.id == "windows_old")
        text = explain.explain(rule)
        self.assertIn("回退", text["after"])
        self.assertIn("不可还原", text["restore"])

    def test_low_risk_says_it_wont_hurt(self) -> None:
        rule = next(r for r in DEFAULT_RULES if r.risk == RISK_LOW)
        self.assertIn("不会影响", explain.explain(rule)["why"])

    def test_restore_always_explains_quarantine(self) -> None:
        safe_rule = next(r for r in DEFAULT_RULES if r.id == "user_temp")
        self.assertIn("隔离区", explain.explain(safe_rule)["restore"])

    def test_text_contains_four_labels(self) -> None:
        text = explain.explain_text(DEFAULT_RULES[0])
        for label in ("这是什么", "为什么能清", "清完会怎样", "清错了怎么办"):
            self.assertIn(label, text)

    def test_overrides_only_reference_real_rules(self) -> None:
        # 规则改名后覆盖文案会悄悄失效，这里提前拦住
        ids = {rule.id for rule in DEFAULT_RULES}
        self.assertLessEqual(set(explain._OVERRIDES), ids)

    def test_all_explained_covers_every_rule(self) -> None:
        self.assertEqual(set(explain.all_explained()), {rule.id for rule in DEFAULT_RULES})


if __name__ == "__main__":
    unittest.main()
