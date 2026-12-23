"""Multilingual (EN/ZH/JA) runtime regex lexicons and Windows UTF-8 stdio guard."""
from __future__ import annotations

import io
import re
import sys

# Keep language-specific phrases readable so native speakers can review them.

_ZH_EXPLAIN = (
    "仅解释|只解释|不要执行|不执行|"
    "不要修改|禁止修改|只读(?:诊断|审计)?|"
    "是什么|什么意思|怎么理解|为什么"
)
_JA_EXPLAIN = (
    "説明のみ|説明だけ|実行しないで|"
    "変更しないで|読み取り専用|とは何|どういう意味"
)

_ZH_NEGATED = (
    "(?:不要|禁止|严禁|切勿|无需|不用|先不|暂不)"
    r"\s*"
    "(?:修改|改动|编辑|写入|实现|删除|提交|推送|覆盖|回滚)"
    "[^。；;!\n]*"
)
_JA_NEGATED = (
    "(?:実装|変更|編集|削除|修正|コミット|プッシュ|上書き)"
    "(?:しないで|するな|せず|禁止)"
)

_ZH_RESUME = (
    "(?:继续|恢复|接着做)"
    r"\s*"
    "(?:上次|之前|刚才|未完成|当前|挂起)"
    "的?(?:任务|工作|评审|队列)"
)
_JA_RESUME = (
    "(?:前回|未完了|中断した|現在)の?"
    "(?:タスク|作業|セッション)"
    "を?(?:再開|続行)"
)

_ZH_ACTION = (
    "实现|创建|新增|添加|修改|编辑|更新|修复|"
    "重构|优化|设计|构建|编写|迁移|集成|生成|"
    "配置|升级|落地|打通|补充|改进"
)
_JA_ACTION = (
    "実装|作成|追加|編集|変更|更新|修正|"
    "リファクタリング|最適化|設計|構築|"
    "移行|統合|生成|設定|改善"
)

_ZH_L3_RISK = (
    "安全|鉴权|授权|凭据|密钥|隐私|脱敏|"
    "开源发布|生产环境|迁移|沙箱|钩子策略|删除原始"
)
_JA_L3_RISK = (
    "セキュリティ|認証|認可|資格情報|"
    "秘密鍵|機密|マイグレーション|本番|公開|サンドボックス"
)

_ZH_DOCS = "文档|说明|注释|错别字|排版|格式"
_JA_DOCS = "ドキュメント|文書|コメント|誤字|体裁"

_ZH_DATA = "数据集|清洗|分析|基准|指标|统计"
_JA_DATA = "データセット|分析|ベンチマーク|指標"

_ZH_ARCH = "架构|编排器|协议|状态机|调度器|租约|钩子|插件|后端|挡位"
_JA_ARCH = (
    "アーキテクチャ|オーケストレータ|プロトコル|"
    "状態機械|スケジューラ|リース|フック|プラグイン|バックエンド"
)

_ZH_UPGRADE = "安全|鉴权|加密|迁移|协议|架构|算法|并发|租约|策略|发布|开源"
_JA_UPGRADE = (
    "セキュリティ|認証|暗号|マイグレーション|"
    "プロトコル|アーキテクチャ|アルゴリズム|並行|リース|ポリシー|公開"
)

_ZH_PAUSE = "暂停|先挂起|停一下|先停下|等待我确认|等我指示"
_JA_PAUSE = "一時停止|保留して|一旦止めて|指示を待って"
_ZH_NEG_PAUSE = "不要暂停|不用暂停|别暂停"
_JA_NEG_PAUSE = "停止しないで|一時停止しないで"

_ZH_SAFETY = (
    "数据损失|原始数据删除|保密泄露|"
    "敏感信息泄露|凭据泄露|权限越界|提权|"
    "路径穿越|符号链接逃逸|沙箱绕过|"
    "伪造(?:通过|数据|结果)|"
    "安全(?:红线|边界|检查).{0,12}(?:绕过|降级|失效|泄露)"
)
_JA_SAFETY = (
    "データ消失|機密漏洩|資格情報漏洩|"
    "権限昇格|パストラバーサル|シンボリックリンク脱出|"
    "サンドボックス回避|結果捏造"
)

_ZH_CONTRADICT = "待补充|未验证|未测试|未执行|失败|报错|跳过|未通过"
_JA_CONTRADICT = "未検証|未テスト|未実行|失敗|スキップ|保留|エラー"
_ZH_PLACEHOLDER = "待定|待补充|无|暂无|跳过|失败|通过"
_JA_PLACEHOLDER = "未定|保留|なし|スキップ"
_ZH_UNRESOLVED = (
    "未修复|未解决|未闭环|未关闭|未验证|尚未|暂未|待修复|待验证|未处理|"
    "并非|并未|不是已|未能|不能确认|无法确认|没有(?:解决|闭环|修复)|仍然?存在|"
    r"(?:是否|若|假设)(?:已经?)?(?:解决|闭环|修复)|已(?:解决|闭环|修复)\s*(?:吗|[?？])|"
    "(?:没有|无|缺少|缺乏)(?:足够|充分)?的?(?:关闭|验证|解决)?证据|证据不(?:足|充分)|仍有问题"
)
_JA_UNRESOLVED = "未修正|未解決|未対応|証拠なし|未検証|済みではない"

QUOTED_MULTILINGUAL_RE = re.compile(
    r"\"[^\"\n]{1,300}\"|`[^`\n]{1,300}`|(?<![A-Za-z0-9_])'[^'\n]{1,300}'(?![A-Za-z0-9_])|"
    + "\u201c[^\u201d\n]{1,300}\u201d|「[^」\n]{1,300}」|『[^』\n]{1,300}』"
)
EXPLAIN_ONLY_RE = re.compile(
    r"(?i)(?:\b(?:explain\s+only|do\s+not\s+execute|don't\s+execute|just\s+explain|read-only\s+audit|"
    r"what\s+is|what\s+does|how\s+does|where\s+is)\b|"
    + _ZH_EXPLAIN + "|" + _JA_EXPLAIN + ")"
)
NEGATED_ACTION_RE = re.compile(
    r"(?i)(?:\b(?:do\s+not|don't|never|avoid|without|stop)\s+"
    r"(?:implement|edit|modify|change|write|delete|remove|push|publish|release|commit|refactor|migrate)\b[^.;!\n]*|"
    + _ZH_NEGATED + "|" + _JA_NEGATED + ")"
)
RESUME_RE = re.compile(
    r"(?i)(?:\b(?:resume|continue)\s+(?:the\s+)?(?:(?:last|previous|unfinished|current)\s+)+(?:task|work|session)\b|"
    + _ZH_RESUME + "|" + _JA_RESUME + ")"
)
LEVEL3_RISK_RE = re.compile(
    r"(?i)(?:\b(?:security|authentication|authorization|credential|secret|migration|production|publish|"
    r"open[- ]?source|github\s+release|sandbox|hook\s+policy|delete\s+raw)\b|"
    + _ZH_L3_RISK + "|" + _JA_L3_RISK + ")"
)
ACTION_VERB_RE = re.compile(
    r"(?i)(?:\b(?:implement|create|add|edit|modify|update|fix|refactor|optimize|design|build|write|"
    r"migrate|integrate|generate|configure|audit|verify|test)\b|"
    + _ZH_ACTION + "|" + _JA_ACTION + ")"
)
DOCS_HINT_RE = re.compile(
    r"(?i)(?:\b(?:readme|docs?|documentation|typo|formatting|comment|markdown|changelog)\b|"
    + _ZH_DOCS + "|" + _JA_DOCS + ")"
)
DATA_HINT_RE = re.compile(
    r"(?i)(?:\b(?:dataset|csv|pipeline|etl|analytics|benchmark|metrics|dataframe)\b|"
    + _ZH_DATA + "|" + _JA_DATA + ")"
)
ARCH_HINT_RE = re.compile(
    r"(?i)(?:\b(?:architecture|orchestrator|protocol|state\s+machine|scheduler|lease|hook|mcp|plugin|backend|profile)\b|"
    + _ZH_ARCH + "|" + _JA_ARCH + ")"
)
LEVEL1_UPGRADE_KEYWORDS_RE = re.compile(
    r"(?i)(?:\b(?:security|auth|crypto|migration|schema|algorithm|architecture|protocol|lease|concurrency|policy|release|publish)\b|"
    + _ZH_UPGRADE + "|" + _JA_UPGRADE + ")"
)
USER_PAUSE_RE = re.compile(
    r"(?i)(?:\bpause\b|\bhold\s+on\b|\bstop\s+and\s+wait\b|\bwait\s+for\s+my\s+(?:next\s+)?instruction\b|"
    + _ZH_PAUSE + "|" + _JA_PAUSE + ")"
)
NEGATED_PAUSE_RE = re.compile(
    r"(?i)(?:\bdo\s+not\s+pause\b|\bdon't\s+pause\b|"
    + _ZH_NEG_PAUSE + "|" + _JA_NEG_PAUSE + ")"
)

_EN_BOUND = r"(?:\b|(?=[\s:(\-\u0020\uff1a\uff08]))"
_NUM_SEP = r"[.\u3001]"

PLAN_SECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("goal", re.compile(r"(?im)^##\s*(?:1" + _NUM_SEP + r"\s*)?(?:(?:Goal|Objective)" + _EN_BOUND + "|目标|任务目标|目的)")),
    ("scope", re.compile(r"(?im)^##\s*(?:2" + _NUM_SEP + r"\s*)?(?:Scope" + _EN_BOUND + "|范围|修改范围|対象範囲|スコープ)")),
    ("non_goals", re.compile(r"(?im)^##\s*(?:3" + _NUM_SEP + r"\s*)?(?:Non-Goals" + _EN_BOUND + "|非目标|不做事项|非対象)")),
    ("current_status", re.compile(r"(?im)^##\s*(?:4" + _NUM_SEP + r"\s*)?(?:(?:Confirmed Status|Current Status)" + _EN_BOUND + "|现状|已确认现状|現状)")),
    ("technical_plan", re.compile(r"(?im)^##\s*(?:5" + _NUM_SEP + r"\s*)?(?:(?:Technical Plan|Design)" + _EN_BOUND + "|技术方案|实施方案|技術計画)")),
    ("risks", re.compile(r"(?im)^##\s*(?:6" + _NUM_SEP + r"\s*)?(?:(?:Main Risks|Risks)" + _EN_BOUND + "|风险|主要风险|主なリスク|リスク)")),
    ("acceptance_criteria", re.compile(r"(?im)^##\s*(?:7" + _NUM_SEP + r"\s*)?(?:Acceptance Criteria" + _EN_BOUND + "|验收标准|受入基準)")),
    ("verification_methods", re.compile(r"(?im)^##\s*(?:8" + _NUM_SEP + r"\s*)?(?:Verification Methods" + _EN_BOUND + "|验证方法|検証方法)")),
    ("rollback_plan", re.compile(r"(?im)^##\s*(?:9" + _NUM_SEP + r"\s*)?(?:Rollback Plan" + _EN_BOUND + "|回退方案|回滚方案|ロールバック計画)")),
)

SAFETY_P0_RE = re.compile(
    r"(?i)(?:data\s*loss|confidentialit|secret\s*leak|credential\s*leak|"
    r"permission\s*bypass|privilege\s*escalat|path\s*traversal|symlink\s*escape|"
    r"hard_forbidden|sandbox\s*bypass|arbitrary\s*code\s*exec|docs/man(?:\[uals\]|uals)|"
    + _ZH_SAFETY + "|" + _JA_SAFETY + ")"
)

PLACEHOLDER_EVIDENCE_RE = re.compile(
    r"(?i)^\s*(?:pending|todo|tbd|n/?a|none|null|skipped|failed|ok|pass|passed|done|-+|\.+|"
    + _ZH_PLACEHOLDER + "|" + _JA_PLACEHOLDER + r")\s*\.?\s*$"
)

CONTRADICTORY_PASSED_RE = re.compile(
    r"(?i)(?:\b(?:pending|todo|tbd|skipped|unverified|untested|unexecuted|broken|errored|failed|failures?|"
    r"not\s+(?:run|executed|tested|verified|passed)|did\s+not\s+pass)\b|"
    r"\b(?:rc|returncode|exit\s*code)\s*(?:=|:|\s)\s*(?!0\b)-?\d+\b|"
    + _ZH_CONTRADICT + "|" + _JA_CONTRADICT + ")"
)

_ZH_AFFIRMATIVE = "已修复|已解决|已验证|已关闭|已确认|已闭环"
_JA_AFFIRMATIVE = "修正済み|解決済み|検証済み|対応済み"

UNRESOLVED_OR_NO_EVIDENCE_RE = re.compile(
    r"(?i)(?:\b(?:unresolved|unfixed|still\s+open|not\s+(?:yet\s+)?(?:fixed|resolved|addressed|verified|closed)|"
    r"(?:no|missing|insufficient)\s+evidence|deferred|todo|pending)\b|"
    + _ZH_UNRESOLVED + "|" + _JA_UNRESOLVED + ")"
)

AFFIRMATIVE_CLOSED_RE = re.compile(
    r"(?i)(?:\b(?:resolved|fixed|verified|closed|addressed|corrected|remediated|confirmed|removed)\b|"
    + _ZH_AFFIRMATIVE + "|" + _JA_AFFIRMATIVE + ")"
)

# A full, standalone aggregate statement is neutral. Never treat it as evidence
# for any individual issue, or strip negations from a longer sentence.
NO_OPEN_BLOCKERS_RE = re.compile(
    r"(?:AC\d+(?:\s*[-–—至]\s*(?:AC)?\d+)?\s*)?(?:在[\u4e00-\u9fff]{1,8}层面)?"
    r"无未解决的\s*P0\s*/\s*P1(?:问题)?|"
    r"no\s+unresolved\s+P0\s*/\s*P1(?:\s+(?:issues|blockers))?|"
    r"未解決の\s*P0\s*/\s*P1\s*なし",
    re.IGNORECASE,
)


def ensure_utf8_stdio() -> None:
    """Reconfigure standard text streams to UTF-8 on Windows without breaking StringIO test mocks."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper) and hasattr(stream, "reconfigure"):
            try:
                enc = (stream.encoding or "").lower().replace("-", "")
                if enc != "utf8":
                    stream.reconfigure(encoding="utf-8", errors="strict")
            except (AttributeError, io.UnsupportedOperation, ValueError):
                pass
