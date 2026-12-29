# -*- coding: utf-8 -*-
"""结论之外的两项「必须给到人」的东西：

1. 整改建议兜底 —— 不符合项的「整改建议」不能是空的（用户 2026-12-07 定稿）。
   规则库自带的 advice 优先；没有就按该项「未命中的判据」逐条转成正向整改动作；
   再没有就对照「检测要求」生成。绝不落到「无」。

2. 截图指引 —— 判符合的项要告诉操作者「截隐私政策的哪一段」，
   而不是让他自己在上万字里找。按证据原文回定位到所在小标题，
   给出「小标题 + 原文摘录」。
"""
import json
import os
import re
from typing import Dict, List, Optional

from .model import CONFORM, NONCONFORM, Finding, Rule
from .policy import Policy

_LEARNED = None


# ---------------------------------------------------------------------------
# 整改建议
# ---------------------------------------------------------------------------

def _learned() -> Dict:
    """历史报告里「同一编号判不符合」时写过的整改建议（已脱敏），只学句式。"""
    global _LEARNED
    if _LEARNED is None:
        p = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "data", "learned", "advice_phrases.json")
        try:
            with open(p, "r", encoding="utf-8") as fh:
                _LEARNED = json.load(fh)
        except Exception:
            _LEARNED = {}
    return _LEARNED


_KEEP_NEG = (
    "无法", "未能", "不便", "不再", "不当",
    "未成年", "未来", "未知", "无关", "无障碍", "无需", "无论", "无故", "无条件",
)
_DROP = {"未": "", "没有": "", "缺少": "补充", "缺失": "补充", "无": "补充"}
_KEEP = {"未明确": "明确", "未说明": "说明", "未载明": "载明", "未提供": "提供",
         "未告知": "告知", "未公开": "公开", "未建立": "建立", "未设置": "设置",
         "未采取": "采取", "未划分": "划分", "未覆盖": "覆盖", "未承诺": "承诺",
         "未列出": "列出", "未列明": "列明"}


def _positive(clause: str) -> str:
    """把「未载明必要个人信息范围」转成「载明必要个人信息范围」。
    能转就转；转不动的句子原样保留，宁可多几个字也不能改了意思。"""
    c = (clause or "").strip(" 。；;，,")
    c = re.sub(r"^经核查[，,]?", "", c)
    c = re.sub(r"^(经核查[，,]?)?(本隐私政策|隐私政策|政策)", "", c).strip(" ，,")
    if c.startswith("无法"):
        return "确保可" + c[2:].strip(" ，,")
    if any(c.startswith(k) for k in _KEEP_NEG):
        return c
    # 「未使用违禁表述」「未涉及人脸识别」这类「没有做坏事」的判据：符合的状态就是「未做」，
    # 去掉否定词意思就反了，原样保留。
    if re.match(r"^(未|没有|无)(使用|存在|出现|含有|包含|涉及)", c):
        return "未" + re.sub(r"^(未|没有|无)", "", c)
    if c.startswith("不") and re.search(r"^(不应|不得|禁止)", "不" + c[1:]):
        return c
    for neg, pos in sorted(_KEEP.items(), key=lambda kv: -len(kv[0])):
        if c.startswith(neg):
            return pos + c[len(neg):].strip(" ，,")
    for neg, pos in _DROP.items():
        if c.startswith(neg):
            return pos + c[len(neg):].strip(" ，,")
    return c


def advice_from_failure(rule: Rule, process: str, missing_hints: Optional[List[str]] = None) -> str:
    """按「这项没过在哪」生成整改建议。"""
    parts: List[str] = []
    for h in (missing_hints or []):
        if h:
            parts.append(_positive(h))
    if not parts:
        for clause in re.split(r"[。；;]", process or ""):
            clause = clause.strip()
            if not clause.startswith("经核查"):
                continue
            for sub in re.split(r"[；;]", clause):
                sub = sub.strip()
                if sub:
                    pos = _positive(sub)
                    # 「未使用违禁表述」是达标状态，不是要整改的事，不写进建议
                    if pos.startswith("未"):
                        continue
                    parts.append(pos)
    parts = [x for x in dict.fromkeys(parts) if x]
    if parts:
        tail = "；".join(parts)
        lead = "建议" if rule.priority != "问题项" else "应"
        return ("%s在隐私政策中补充完善：%s。" % (lead, tail.rstrip("。")))[:400]
    req = (rule.requirement or "").strip()
    if req:
        return ("建议对照检测要求整改：%s。" % req.rstrip("。"))[:400]
    return "建议在隐私政策中补充载明本项目要求的相关内容，并确保实际功能与政策表述一致。"


def ensure_advice(findings: List[Finding], rules: List[Rule]) -> int:
    """给每一个「不符合」的结论补上非空整改建议。返回补了几条。
    用户手工填过（非「无」）的不动。"""
    by_no = {r.no: r for r in rules}
    learned = _learned()
    n = 0
    for f in findings:
        if f.conclusion != NONCONFORM:
            continue
        if (f.advice or "").strip() not in ("", "无"):
            continue
        r = by_no.get(f.no)
        if r is None:
            continue
        advice = ""
        for phr in (learned.get(f.no) or {}).get("不符合", [])[:1]:
            if phr and phr.strip() not in ("无", "—"):
                advice = phr.strip()
                break
        if not advice:
            advice = advice_from_failure(r, f.process or "")
        f.advice = advice
        f.note = (f.note + "+advice-auto").strip("+")
        n += 1
    return n


# ---------------------------------------------------------------------------
# 截图指引
# ---------------------------------------------------------------------------

_HEAD = re.compile(r"^\s*(?:[一二三四五六七八九十百]+[、.．]"
                   r"|（[一二三四五六七八九十]+）"
                   r"|\([一二三四五六七八九十]+\)"
                   r"|第[一二三四五六七八九十百]+[章节条]"
                   r"|\d{1,2}(?:\.\d+){0,3}[、.．]?\s*\S"
                   r"|[（(]\d{1,2}[)）])")
_MAX_HEAD = 40


def _best_occurrence(haystack: str, needle: str, full_target: str, limit: int = 32) -> int:
    """从多次出现中选出与 full_target 前缀匹配最长的那一次，避免命中目录行。"""
    if not needle:
        return -1
    best_pos = -1
    best_score = -1
    pos = 0
    seen = 0
    max_cmp = min(len(full_target), 240)
    while seen < limit:
        idx = haystack.find(needle, pos)
        if idx < 0:
            break
        seen += 1
        score = len(needle)
        while score < max_cmp and idx + score < len(haystack) and haystack[idx + score] == full_target[score]:
            score += 1
        if score > best_score:
            best_score = score
            best_pos = idx
        pos = idx + 1
    return best_pos


def _locate(policy: Policy, snippet: str):
    """在全文里找到证据原文的位置，并回溯它属于哪个小标题。"""
    text = policy.full_text or ""
    raw_snip = (snippet or "").strip()
    pos = -1
    s = re.sub(r"\s+", "", raw_snip)
    # 若证据含换行（标题 + 正文），优先用正文行定位，避开顶部目录同名标题
    if "\n" in raw_snip:
        body_lines = [ln.strip() for ln in raw_snip.splitlines() if len(ln.strip()) >= 8]
        if len(body_lines) >= 2:
            body_probe = body_lines[1]
            for n in (20, 14, 10):
                if len(body_probe) >= n:
                    b_pos = _best_occurrence(text, body_probe[:n], body_probe)
                    if b_pos >= 0:
                        pos = b_pos
                        break
    if pos < 0:
        for n in (14, 10, 7):
            if len(s) >= n:
                probe = raw_snip[:n]
                if len(probe) >= 4:
                    cand = _best_occurrence(text, probe, raw_snip)
                    if cand >= 0:
                        pos = cand
                        break
    if pos < 0 and s:
        # 原文里有换行/空格：建立去空白字符到 full_text 原始下标的精确映射
        idx_map = [i for i, ch in enumerate(text) if not ch.isspace()]
        compact = "".join(text[i] for i in idx_map)
        for n in (14, 10, 7):
            if len(s) >= n:
                c_pos = _best_occurrence(compact, s[:n], s)
                if c_pos >= 0:
                    pos = idx_map[c_pos]
                    break
    if pos < 0:
        return None, ""
    # 证据前最近的一个小标题。政策常见「一个段落几千字、小标题藏在段中」的写法，
    # 所以不能按段落找，要在证据前面的文字里倒着找「句末标点 + 中文序号标题」。
    lo = max(0, pos - 1500)
    before = text[lo:pos + 40]
    heading, hstart = "", -1
    for m in re.finditer(r"(?:^|[。；;！？\n])\s*(" + _HEAD.pattern.lstrip("^\\s*") + r")([^。；;\n]{1,26})", before):
        cand = (m.group(1) + m.group(2)).strip()
        if 3 <= len(cand) <= 34:
            heading, hstart = cand, lo + m.start(1)
    start = hstart if 0 <= hstart and pos - hstart <= 400 else pos
    end = min(len(text), pos + 150)
    excerpt = re.sub(r"\s+", " ", text[start:end]).strip()
    return heading, excerpt


def screenshot_hint(policy: Policy, f: Finding, rule: Rule) -> str:
    """判符合（或政策文本已齐）的项：告诉操作者截哪一段原文。"""
    if f.conclusion not in (CONFORM, "待核实"):
        return ""
    for ev in (f.evidence or []):
        if len(ev) < 6:
            continue
        heading, excerpt = _locate(policy, ev)
        if excerpt:
            where = ("隐私政策「%s」部分" % heading) if heading else "隐私政策正文"
            return ("截图位置：%s，原文「%s」（连同该段小标题一起截图）。"
                    % (where, excerpt[:90]))
    terms = list(getattr(rule, "topic", []) or [])[:3]
    for t in terms:
        hits = policy.find([t], 110)
        if hits:
            heading, excerpt = _locate(policy, hits[0])
            if excerpt:
                where = ("「%s」部分" % heading) if heading else "正文"
                return ("截图位置：隐私政策%s，原文「%s」。"
                        % (where, excerpt[:90]))
    if terms:
        return ("未自动定位到原文：请在隐私政策中检索「%s」，"
                "截图载明该项内容的段落（含小标题）。" % "」「".join(terms))
    return "未自动定位到原文：请按检测要求在隐私政策中找到对应段落并截图。"
