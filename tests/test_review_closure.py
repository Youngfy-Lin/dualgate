"""Regression cases for natural-language P1 handling in the legacy review protocol."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dualgate.governance import classify_and_normalize_verdict  # noqa: E402


class ReviewClosureTests(unittest.TestCase):
    def evaluate(self, summary, *, ids=("P1-7",), note="", response="", changed=True, stage="plan"):
        previous = [{"id": iid, "stage": stage, "round": 1, "priority": iid[:2]} for iid in ids]
        reply = {"summary": summary, "verdict": "PASS", "blockers": [], "findings": [],
                 "reviewed_files": [{"path": "example.md", "status": "checked", "note": note}]}
        return classify_and_normalize_verdict(
            reply, stage=stage, round_num=2, prior_open_issues=previous,
            version_changed=changed, response_md=response,
        )

    def test_specific_closure_followed_by_aggregate(self):
        for text in (
            "核对计划第 3 节，P1-7 已闭环。同步测试已覆盖两种顺序。AC1–AC4 在方案层面无未解决的 P0/P1。",
            "P1-7 已解决。无未解决的 P0/P1。",
            "P1-7 已闭环，无未解决的 P0/P1。",
            "P1-7 resolved. No unresolved P0/P1 issues.",
            "P1-7 は解決済み。未解決の P0/P1 なし。",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.evaluate(text)["verdict"], "PASS")

    def test_aggregate_or_author_alone_cannot_close_an_issue(self):
        for text in ("无未解决的 P0/P1。", "P1-7。无未解决的 P0/P1。", "P1-7 mentioned.",
                     "No unresolved P0/P1 issues.", "未解決の P0/P1 なし。"):
            with self.subTest(text=text):
                self.assertEqual(self.evaluate(text, response="P1-7 已解决")["carried_open_ids"], ["P1-7"])

    def test_contradictions_and_uncertainty_stay_open(self):
        for text in (
            "P1-7 尚未解决。", "P1-7 已确认尚未闭环。", "P1-7 并非已解决。",
            "P1-7 已闭环。缺少足够的关闭证据。", "P1-7 已解决，但仍未闭环。",
            "P1-7 已解决。无未解决的 P0/P1。仍未验证。", "P1-7 已解决。不能确认无未解决的 P0/P1。",
            "P1-7 verified. Not yet resolved.", "P1-7 is not closed.", "P1-7 解決済み。未検証。",
            "P1-7 已闭环。P1-78 尚未解决。", "P1-7 已解决。仍有未解决的 P0/P1。",
            "P1-7 已闭环吗？", "P1-7 是否已闭环？", "P1-7 不是已解决。",
            "P1-7 已闭环，证据不充分。", "P1-7 已闭环，仍有问题。",
        ):
            with self.subTest(text=text):
                self.assertEqual(self.evaluate(text)["carried_open_ids"], ["P1-7"])

    def test_mixed_outcomes_stay_with_their_named_issue(self):
        for text in ("P1-7 已解决，但 P1-8 未解决。", "P1-8 尚未解决，P1-7 已闭环。",
                     "P1-7 resolved, but P1-8 remains unresolved.", "P1-7 解決済み、P1-8 未解決。"):
            with self.subTest(text=text):
                result = self.evaluate(text, ids=("P1-7", "P1-8"))
                self.assertEqual(result["carried_open_ids"], ["P1-8"])
                self.assertEqual(result["verdict"], "REVISE")

    def test_bare_sibling_mention_does_not_inherit_confirmation(self):
        result = self.evaluate("P1-7 已解决，P1-8 见下文。", ids=("P1-7", "P1-8"))
        self.assertEqual(result["carried_open_ids"], ["P1-8"])
        result = self.evaluate("Verified resolved: P1-7, P1-8.", ids=("P1-7", "P1-8"))
        self.assertEqual(result["verdict"], "PASS")

    def test_version_response_file_and_priority_safeguards(self):
        self.assertEqual(self.evaluate("", note="P1-7 已闭环", stage="final")["verdict"], "PASS")
        self.assertEqual(self.evaluate("P1-7 已闭环", changed=False)["verdict"], "REVISE")
        self.assertEqual(self.evaluate("P1-7 已闭环", response="P1-7 待验证")["verdict"], "REVISE")
        self.assertEqual(self.evaluate("P1-7 已闭环", note="P1-7 未解决")["verdict"], "REVISE")
        self.assertEqual(self.evaluate("P0-7 已闭环。无未解决的 P0/P1。", ids=("P0-7",))["verdict"], "REVISE")
