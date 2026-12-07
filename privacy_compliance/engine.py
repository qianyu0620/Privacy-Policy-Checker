# -*- coding: utf-8 -*-
"""规则加载与判定引擎：把隐私政策文本 + 规则库 → 97 项检测结果。"""
import json
import os
import re
from typing import Dict, List, Optional, Tuple

from .model import (Rule, Check, Finding, CAT_POLICY, CAT_APP, CAT_OTHER,
                    CONFORM, NONCONFORM, PENDING, NA, PRIO_ISSUE, PRIO_SUGGEST,
                    SRC_POLICY, SRC_APP, SRC_BOTH,
                    STANDARD_STRICT, STANDARD_LENIENT, STANDARD_DEFAULT, STANDARDS)
from .policy import Policy, _norm

# 判定模式
MODE_POLICY = "policy"    # 仅凭政策文本即可定论
MODE_HYBRID = "hybrid"    # 政策缺失即判不符合；政策齐全仍需人工实测确认
MODE_MANUAL = "manual"    # 只能人工实测（纯功能项）

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
RULES_DIR = os.path.join(DATA_DIR, "rules")


def load_items(platform: str) -> List[Dict]:
    """读取该平台的 97 项基础文本（编号/标题/要求/标准/分类等）。"""
    fn = os.path.join(DATA_DIR, "items_%s.json" % platform)
    with open(fn, "r", encoding="utf-8") as f:
        return json.load(f)["items"]


def load_overlay(platform: str) -> Dict[str, Dict]:
    """读取该平台的判定逻辑覆盖层（按编号索引）。"""
    fn = os.path.join(RULES_DIR, "overlay_%s.json" % platform)
    if not os.path.exists(fn):
        return {}
    with open(fn, "r", encoding="utf-8") as f:
        return json.load(f)


_RULES_CACHE: Dict[str, List[Rule]] = {}


def clear_rules_cache():
    """规则文件变了（热更新/测试改写 overlay）后调用。"""
    _RULES_CACHE.clear()


def load_rules(platform: str) -> List[Rule]:
    """加载 97 项规则。**结果按平台缓存**。

    每项要构造 Rule + 若干 Check 对象，实测单次约 9ms；并发时每个请求都重做一遍，
    既是纯浪费也增加 GC 压力。返回的列表必须当作**只读**用（eval_rule 不改 rule，
    只改它产出的 Finding），需要改动请 deepcopy。
    """
    cached = _RULES_CACHE.get(platform)
    if cached is not None:
        return cached
    items = load_items(platform)
    overlay = load_overlay(platform)
    rules = []
    for it in items:
        ov = overlay.get(it["no"], {})
        checks = []
        for c in ov.get("checks", []):
            checks.append(Check(type=c.get("type", "kw_any"),
                                keywords=c.get("keywords", []),
                                regex=c.get("regex", ""),
                                weight=c.get("weight", 1.0),
                                hint=c.get("hint", "")))
        r = Rule(
            no=it["no"], title=it["title"], section=it["section"], group=it["group"],
            requirement=it["requirement"], classification=it["classification"],
            standard=it["standard"], priority=it["priority"],
            category=ov.get("category", _default_category(it)),
            source=ov.get("source", SRC_POLICY),
            checks=checks,
            topic=ov.get("topic", []),
            pass_note=ov.get("pass_note", ""),
            fail_note=ov.get("fail_note", ""),
            advice=ov.get("advice", ""),
            advice_pass=ov.get("advice_pass", "无"),
        )
        # 记录模式（不进 dataclass，挂在动态属性上以保持序列化干净）
        r.mode = ov.get("mode", MODE_POLICY)
        r.required = ov.get("required", True)
        # 还要抓包/看端口才能定论 → 待办归「抓包验证」
        r.capture = bool(ov.get("capture", False))
        # 宽松档的替代判据。没配就沿用严格档的判据（多数项两档结论相同）。
        r.lenient = _parse_lenient(ov.get("lenient"))
        rules.append(r)
    _RULES_CACHE[platform] = rules
    return rules


def _parse_lenient(block) -> Optional[Dict]:
    """把 overlay 里的 lenient 段解析成 {checks, pass_note, fail_note, advice}。

    宽松档的判据不是「这一项一律放过」，而是**另一组更弱的条件**，
    照样按当期政策文本重新求值。这样换一份政策时结论会跟着变，
    不会像写死结论那样把别家的真问题漏掉。
    """
    if not isinstance(block, dict):
        return None
    raw = block.get("checks")
    if not isinstance(raw, list) or not raw:
        return None
    checks = []
    for c in raw:
        checks.append(Check(type=c.get("type", "kw_any"),
                            keywords=c.get("keywords", []),
                            regex=c.get("regex", ""),
                            weight=c.get("weight", 1.0),
                            hint=c.get("hint", "")))
    return {
        "checks": checks,
        "pass_note": block.get("pass_note", ""),
        "fail_note": block.get("fail_note", ""),
        "advice": block.get("advice", ""),
    }


def _default_category(it: Dict) -> str:
    sec = it.get("section", "")
    if sec.startswith("5.1"):
        return CAT_POLICY
    if sec.startswith("5.6") or sec.startswith("5.8"):
        return CAT_OTHER
    return CAT_APP


# ---------------------------------------------------------------------------
# 单条检测单元求值
# ---------------------------------------------------------------------------

def eval_check(chk: Check, policy: Policy) -> Tuple[bool, List[str]]:
    """返回 (是否满足, 证据句列表)。"""
    t = chk.type
    if t == "kw_all":
        ev, ok = [], True
        for kw in chk.keywords:
            hit = policy.count(kw) > 0
            if not hit:
                ok = False
                break
            ev.extend(policy.find([kw], 100)[:1])
        return ok, ev

    if t == "kw_none":
        hit = any(policy.count(kw) > 0 for kw in chk.keywords)
        return (not hit), ([] if not hit else policy.find(chk.keywords, 100)[:2])

    if t == "section":
        ok = policy.has_section_about(chk.keywords)
        if ok:
            for h in policy.headings:
                if any(k in h for k in chk.keywords):
                    return True, [h]
        return ok, []

    if t == "regex":
        m = re.search(chk.regex, policy.full_text)
        if m:
            s = max(0, m.start() - 40)
            return True, [policy.full_text[s:m.end() + 40]]
        return False, []

    # 默认 kw_any
    hits = policy.find(chk.keywords, 100)
    return bool(hits), hits[:2]


def eval_rule(rule: Rule, policy: Policy, standard: str = STANDARD_DEFAULT) -> Finding:
    """对一项检测项求值。

    standard 决定用哪一组判据：
      strict  —— 规则库 checks（要求表述完整、准确、前后一致）
      lenient —— 规则库 lenient.checks（只要求"提到过且不自相矛盾"）
                 没配 lenient 段的项，两档共用严格判据，结论一致。
    """
    mode = getattr(rule, "mode", MODE_POLICY)
    lenient_block = getattr(rule, "lenient", None) if standard == STANDARD_LENIENT else None

    if lenient_block:
        active_checks = lenient_block["checks"]
    else:
        active_checks = rule.checks
    active_fail_note = (lenient_block or {}).get("fail_note") or rule.fail_note
    active_advice = (lenient_block or {}).get("advice") or rule.advice
    active_pass_note = (lenient_block or {}).get("pass_note") or rule.pass_note
    used_lenient = bool(lenient_block)

    results = []
    evidence: List[str] = []
    for chk in active_checks:
        ok, ev = eval_check(chk, policy)
        results.append((chk, ok))
        evidence.extend(ev)

    total = len(active_checks)
    weight_total = sum(c.weight for c in active_checks) or 1.0
    weight_pass = sum(c.weight for c, ok in results if ok)
    ratio = weight_pass / weight_total

    # 未命中项的一句说明
    missing = [c for c, ok in results if not ok]

    if total == 0:
        # 没有配置判定逻辑 → 只能人工
        return Finding(no=rule.no, conclusion=PENDING,
                       process="待人工核实：" + (rule.fail_note or "本项目需结合功能实测判定"),
                       advice=rule.advice or "无", evidence=[], auto=True,
                       note="no-check")

    if mode == MODE_MANUAL:
        # 默认人工项：工具不下结论。政策文本的分析结果只作参考附在后面，
        # 结论与测试过程由本人实际操作 / 复核 / 抓包后补充。
        # 参考句不照搬 pass_note / fail_note 里的「经核查……符合规范」结论性措辞，
        # 只陈述政策文本里看到了什么，避免未实测就写成已核查。
        if total == 0:
            ref = ""
        elif ratio < 1.0:
            ref = "政策文本参考：" + _compose_fail(rule, missing, policy)
        else:
            seen = "、".join("“%s”" % e[:24] for e in _dedup(evidence)[:2] if e)
            ref = "政策文本参考：隐私政策已提及该项内容" + ("（如%s）" % seen if seen else "")
        ref = ref.rstrip("。") + "。"
        return Finding(no=rule.no, conclusion=PENDING,
                       process=("待人工操作补充：本项目需本人实际操作、实测复核"
                                + ("并抓包" if getattr(rule, "capture", False) else "")
                                + "后填写结论与截图。" + ref),
                       advice=rule.advice or "无", evidence=evidence[:3], auto=True,
                       note="manual")

    if ratio < 1.0:
        # 判据未满足 → 不符合
        return Finding(no=rule.no, conclusion=NONCONFORM,
                       process=active_fail_note or _compose_fail(rule, missing, policy),
                       advice=active_advice or _default_advice(rule),
                       evidence=_dedup(evidence)[:4], auto=True,
                       note=STANDARD_LENIENT if used_lenient else "")

    # 判据全过
    if mode == MODE_HYBRID:
        return Finding(no=rule.no, conclusion=PENDING,
                       process=active_pass_note or "隐私政策已载明相关规则，需结合实际功能测试确认",
                       advice="无", evidence=_dedup(evidence)[:4], auto=True,
                       note="policy-ok-need-test")

    return Finding(no=rule.no, conclusion=CONFORM,
                   process=active_pass_note or "经核查，隐私政策已载明相关要求",
                   advice=rule.advice_pass or "无",
                   evidence=_dedup(evidence)[:4], auto=True,
                   note=STANDARD_LENIENT if used_lenient else "")


def _compose_fail(rule: Rule, missing: List[Check], policy: Policy) -> str:
    hints = [c.hint for c in missing if c.hint]
    if hints:
        return "经核查，隐私政策" + "；".join(hints) + "。"
    return "经核查，隐私政策未完整载明本项目所要求的告知内容。"


def _dedup(xs: List[str]) -> List[str]:
    out, seen = [], set()
    for x in xs:
        k = x[:30]
        if x and k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _default_advice(rule: Rule) -> str:
    if rule.priority == PRIO_SUGGEST:
        return "建议在隐私政策中补充载明本项目要求的相关内容。"
    return "应在隐私政策中补充载明本项目要求的相关内容。"


# ---------------------------------------------------------------------------
# 批量
# ---------------------------------------------------------------------------

def analyze(policy: Policy, platform: str,
            standard: str = STANDARD_DEFAULT) -> List[Finding]:
    """跑全量 97 项。standard 决定用严格档还是宽松档判据。"""
    standard = normalize_standard(standard)
    rules = load_rules(platform)
    return [eval_rule(r, policy, standard) for r in rules]


def normalize_standard(standard) -> str:
    """把前端/命令行传来的各种写法归一到 strict / lenient。"""
    s = str(standard or "").strip().lower()
    if s in (STANDARD_LENIENT, "loose", "宽松", "宽", "lenient"):
        return STANDARD_LENIENT
    return STANDARD_STRICT


def lenient_rule_nos(platform: str) -> List[str]:
    """哪些项在宽松档有独立判据（用于前端提示"这一项两档结论可能不同"）。"""
    return [r.no for r in load_rules(platform) if getattr(r, "lenient", None)]


# 互斥分支项：一项判符合，另一项即不适用（检测对象只能落在其中一个分支）。
# 检测口径 2026-11-19 定稿：5.3.1.4（属39种常见服务类型）与
# 5.3.1.5（不属常见类型）是对立的。
PAIR_EXCLUSIONS = [("5.3.1.4", "5.3.1.5")]


def apply_pair_rules(findings: List[Finding]) -> List[Finding]:
    """对立项收口：一项符合 → 另一项不适用。

    放在 AI 研判和用户覆盖之后执行（最终裁决），保证不管中间谁改过结论，
    落到报告里的对立关系都是自洽的。两项都符合时以 5.3.1.4（常见类型分支）为准。
    """
    by_no = {f.no: f for f in findings}
    for a, b in PAIR_EXCLUSIONS:
        fa, fb = by_no.get(a), by_no.get(b)
        if not fa or not fb:
            continue
        if fa.conclusion == CONFORM:
            winner, loser = fa, fb
        elif fb.conclusion == CONFORM:
            winner, loser = fb, fa
        else:
            continue
        if loser.conclusion == NA:
            continue
        loser.conclusion = NA
        loser.process = ("本项目与 %s 对立适用：检测对象类型已按该分支判定符合，"
                         "本项目不适用。" % winner.no)
        loser.advice = "无"
        loser.evidence = []
        loser.auto = True
        loser.note = ((loser.note + "+pair-exclusion").strip("+"))
    return findings


def stats(findings: List[Finding], rules: List[Rule]) -> Dict:
    by_no = {r.no: r for r in rules}
    out = {"total": len(findings), "conform": 0, "nonconform": 0, "pending": 0, "na": 0,
           "issue": 0, "suggest": 0, "by_category": {}}
    for f in findings:
        r = by_no.get(f.no)
        cat = r.category if r else CAT_OTHER
        d = out["by_category"].setdefault(
            cat, {"total": 0, "nonconform": 0, "issue": 0, "suggest": 0,
                  "conform": 0, "pending": 0, "na": 0})
        d["total"] += 1
        if f.conclusion == CONFORM:
            out["conform"] += 1
            d["conform"] += 1
        elif f.conclusion == NA:
            out["na"] += 1
            d["na"] += 1
        elif f.conclusion == NONCONFORM:
            out["nonconform"] += 1
            d["nonconform"] += 1
            if r and r.priority == PRIO_ISSUE:
                out["issue"] += 1
                d["issue"] += 1
            else:
                out["suggest"] += 1
                d["suggest"] += 1
        else:
            out["pending"] += 1
            d["pending"] += 1
    return out
