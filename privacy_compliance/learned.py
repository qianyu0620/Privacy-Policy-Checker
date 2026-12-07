# -*- coding: utf-8 -*-
"""用历史报告学习「测试过程」的写法库，作为新报告的起草模板。

学什么、不学什么
----------------
只学**句式**：
  同一检测项 + 同一结论，历史上报告里那句「测试过程」长什么样。
不学任何具体事实（机构名、菜单文案、数字结论）——所有文本先过 `redact.scrub`，
且落盘前 `redact.assert_clean` 守门。

产物（scripts/learn_from_reports.py 生成）
------------------------------------------
data/learned/process_phrases.json:
    { "5.1.4.2": { "符合": ["经核查，路径为<路径>，符合要求", ...],
                   "不符合": [...], "待核实": [...] }, ... }
每条都是**脱敏后的句式**，<路径> 等占位符由使用者填实际值。
"""
import json
import os
import re
from typing import Dict, List

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.path.dirname(HERE), "data", "learned")
PATH = os.path.join(DATA, "process_phrases.json")
# 截图 OCR 学来的现场证据（scripts/learn_from_images.py 生成）：
# 每项历史上截图里出现过的入口路径与界面文案，用来给「测试过程」补路径。
OCR_PATH = os.path.join(DATA, "ocr_evidence.json")

# 数字/路径类片段统一占位，避免把具体步数当作通用写法
_NUM = re.compile(r"\d+")
_PATH_SPLIT = re.compile(r"[>＞»]")

_CACHE = None
_OCR_CACHE = None


def load() -> Dict[str, Dict[str, List[str]]]:
    global _CACHE
    if _CACHE is None:
        try:
            with open(PATH, encoding="utf-8") as f:
                _CACHE = json.load(f)
        except Exception:
            _CACHE = {}
    return _CACHE


def _ocr() -> Dict:
    global _OCR_CACHE
    if _OCR_CACHE is None:
        try:
            with open(OCR_PATH, encoding="utf-8") as f:
                _OCR_CACHE = json.load(f)
        except Exception:
            _OCR_CACHE = {}
    return _OCR_CACHE


def entry_paths(no: str, limit: int = 5) -> List[str]:
    """某检测项在历史截图里出现过的**入口路径**（已按出现频次排序、已脱敏）。"""
    d = _ocr().get("byItem") or {}
    rows = (d.get(no) or {}).get("paths") or []
    return [p for p, _ in rows[:limit]]


def ui_phrases(no: str, limit: int = 8) -> List[str]:
    """某检测项截图里出现过的界面文案片段（判断该走哪个页面时用）。"""
    d = _ocr().get("byItem") or {}
    rows = (d.get(no) or {}).get("phrases") or []
    return [p for p, _ in rows[:limit]]


def phrases_for(no: str, conclusion: str) -> List[str]:
    """取某项某结论下的历史写法（已脱敏）。"""
    d = load().get(no) or {}
    return list(d.get(conclusion) or [])


def skeleton(no: str, conclusion: str = "") -> str:
    """给一个可直接往里填的骨架句；没有历史写法时返回空串。"""
    cands = phrases_for(no, conclusion) if conclusion else \
        (phrases_for(no, "符合") + phrases_for(no, "不符合"))
    return cands[0] if cands else ""


def draft_process(no: str, conclusion: str) -> str:
    """起草一段「测试过程」：句式骨架 + 历史入口路径 + 待本人核实提示。

    刻意不写任何未经实测的事实（不编造「已实测通过」「已抓包验证」），
    只在有历史路径时给出「历史常见入口」，末尾固定标注待填。
    """
    base = skeleton(no, conclusion)
    paths = entry_paths(no, 3)
    parts = []
    if base:
        parts.append(base)
    if paths:
        lead = "历史常见入口：" if not base else "；历史常见入口："
        parts.append(lead + " / ".join(paths) + "。")
    if not parts:
        return ""
    parts.append("【待本人实测后补充截图与结论】")
    return "".join(parts)


def normalize(text: str) -> str:
    """把一段测试过程压成句式：抹掉具体数字与路径名，保留骨架。"""
    t = (text or "").strip()
    if not t:
        return ""
    t = re.sub(r"\s+", "", t)
    # 「A>B>C」这类路径整体占位
    if _PATH_SPLIT.search(t):
        t = _PATH_SPLIT.split(t)[0].strip() + "…（路径略）"
    t = _NUM.sub("N", t)
    return t
