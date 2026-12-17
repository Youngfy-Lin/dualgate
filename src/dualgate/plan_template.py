"""Nine-section Markdown drafts for the supported plan languages."""
from __future__ import annotations

import re

from .i18n import PLAN_SECTION_PATTERNS

# Each row follows the order in PLAN_SECTION_PATTERNS. Keep the marker key
# language-independent so the CLI and MCP can report the same unfilled sections.
_SECTIONS = {
    "en": (
        ("Goal", "Who needs this change and what should they be able to do?"),
        ("Scope", "List the files and behavior you intend to change."),
        ("Non-Goals", "What must stay unchanged?"),
        ("Current Status", "Describe the behavior you reproduced and the evidence you have."),
        ("Technical Plan", "List the steps in order and name their dependencies."),
        ("Main Risks", "Which failure cases matter and how will you prevent them?"),
        ("Acceptance Criteria", "List observable outcomes that match the separate acceptance criteria."),
        ("Verification Methods", "For each outcome, give a check and its expected result."),
        ("Rollback Plan", "When should you revert the change and how will you verify recovery?"),
    ),
    "zh": (
        ("目标", "谁需要这项改动？完成后他们能做什么？"),
        ("范围", "列出要修改的文件和行为。"),
        ("非目标", "哪些行为必须保持不变？"),
        ("已确认现状", "描述已复现的行为和已有证据。"),
        ("技术方案", "按顺序列出实施步骤和依赖关系。"),
        ("主要风险", "可能出现哪些故障？如何预防？"),
        ("验收标准", "列出可观察的结果，与单独提交的验收标准逐项对应。"),
        ("验证方法", "为每项结果写明检查方法和预期结果。"),
        ("回退方案", "何时需要回退？如何回退并确认恢复？"),
    ),
    "ja": (
        ("目的", "誰がこの変更を必要とし、何ができるようになりますか？"),
        ("対象範囲", "変更するファイルと動作を列挙してください。"),
        ("非対象", "どの動作を変更せずに維持しますか？"),
        ("現状", "再現した動作と確認できた根拠を記述してください。"),
        ("技術計画", "実施手順と依存関係を順番に記述してください。"),
        ("主なリスク", "どのような障害が考えられますか？どう予防しますか？"),
        ("受入基準", "別途提出する受入基準に対応する、観測可能な結果を列挙してください。"),
        ("検証方法", "各結果の確認方法と期待する結果を記述してください。"),
        ("ロールバック計画", "いつ、どのように変更を戻し、復旧を確認しますか？"),
    ),
}
PLAN_LANGUAGES = tuple(_SECTIONS)
_MARKER = re.compile(r"\[\[dualgate:([a-z_]+)(?:\s*\|[^\]\r\n]*)?\]\]")


def scaffold_plan(language: str = "en") -> str:
    sections = zip(PLAN_SECTION_PATTERNS, _SECTIONS[language], strict=True)
    return "\n\n".join(
        f"## {number}. {heading}\n\n[[dualgate:{key} | {prompt}]]"
        for number, ((key, _), (heading, prompt)) in enumerate(sections, start=1)
    ) + "\n"


def require_filled_template(plan_md: str) -> None:
    markers = set(_MARKER.findall(plan_md))
    pending = [name for name, _ in PLAN_SECTION_PATTERNS if name in markers]
    if pending:
        raise ValueError("Replace the DualGate template markers in these sections: " + ", ".join(pending))
