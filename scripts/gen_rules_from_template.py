#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从报告模板里抽取检测项清单，生成规则库骨架（data/rules/overlay_*.json）。

模板里每一项都是「Heading 5 标题 + 紧随其后的 5 行 2 列表格」：
    要求 / 分类 / 标准规范 / 测试过程 / 整改建议

标题形如：「5.1.1.1服务号隐私政策无收集使用个人信息规则（符合）（问题项）」
      编号=5.1.1.1  标题=服务号隐私政策无收集使用个人信息规则
      模板默认结论=符合  优先级=问题项

本脚本只抽 编号/标题/要求/分类/标准规范/优先级，生成 checks 为空的骨架，
再由 `--merge` 从已有 overlay 里继承同名编号的判定逻辑（公众号 97 项可复用
到小程序/APP 的交集部分）。

用法:
    python3 scripts/gen_rules_from_template.py <模板docx> <输出json> [--merge 已有json]
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

from docx import Document
from docx.oxml.ns import qn
from docx.table import Table
from docx.text.paragraph import Paragraph

NOTES = ("符合", "不符合", "待人工核实", "不适用")

# 标题末尾的「（符合）（问题项）」尾注，可能只有一个也可能两个
_TAIL = re.compile(r"(（[^（）]*(?:符合|核实|适用)[^（）]*）)\s*$")
_PRIO = re.compile(r"（(问题项|建议项)）\s*$")
_NO = re.compile(r"^(\d+(?:\.\d+)+)")


def _iter_blocks(doc):
    """按文档顺序产出 ('p', Paragraph) / ('t', Table)。"""
    for el in doc.element.body.iterchildren():
        if el.tag == qn("w:p"):
            yield "p", Paragraph(el, doc)
        elif el.tag == qn("w:tbl"):
            yield "t", Table(el, doc)


def _cell_map(table):
    out = {}
    for row in table.rows:
        cells = [c.text.strip() for c in row.cells]
        if len(cells) >= 2:
            out[cells[0]] = cells[1]
    return out


def parse_template(path: str):
    doc = Document(path)
    items = []
    pending = None          # 刚读到的标题
    for kind, block in _iter_blocks(doc):
        if kind == "p":
            text = block.text.strip()
            if not text:
                continue
            m = _NO.match(text)
            if not m:
                continue
            no = m.group(1)
            rest = text[len(no):].strip()
            prio = ""
            pm = _PRIO.search(rest)
            if pm:
                prio = pm.group(1)
                rest = rest[:pm.start()].strip()
            tm = _TAIL.search(rest)
            if tm:
                rest = rest[:tm.start()].strip()
            pending = {"no": no, "title": rest, "priority": prio}
        elif kind == "t" and pending is not None:
            cm = _cell_map(block)
            if "要求" in cm:
                pending["requirement"] = cm.get("要求", "")
                pending["section"] = cm.get("分类", "")
                pending["standard"] = cm.get("标准规范", "")
                items.append(pending)
            pending = None
    return items


def _norm_title(t: str) -> str:
    """归一化检测项标题：抹平平台词、引号、空白与常见标点差异。"""
    s = re.sub(
        r"(微信服务号|微信公众号|支付宝生活号|微信小程序|鸿蒙元服务|服务号|生活号|公众号|小程序|元服务|App|APP)",
        "PRODUCT",
        t or "",
    )
    return re.sub(r"[\s“”\"'‘’（）()、，。；：/／]", "", s)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("template")
    ap.add_argument("out")
    ap.add_argument("--merge", default="", help="继承判定逻辑的已有 overlay")
    ap.add_argument("--platform", default="")
    args = ap.parse_args(argv)

    items = parse_template(args.template)
    if not items:
        print("模板里没解析到检测项，检查模板结构", file=sys.stderr)
        return 1

    old = {}
    if args.merge and os.path.exists(args.merge):
        with open(args.merge, encoding="utf-8") as f:
            old = json.load(f)

    old_by_title = {}
    for v in old.values():
        if isinstance(v, dict) and v.get("title"):
            nt = _norm_title(v["title"])
            if nt and nt not in old_by_title:
                old_by_title[nt] = v

    out = {}
    inherited = 0
    for it in items:
        no = it["no"]
        rec = {
            "title": it["title"],
            "category": _guess_category(it["section"], it["title"]),
            "source": "政策文本",
            "mode": "policy",
            "topic": [it["section"]] if it["section"] else [],
            "requirement": it["requirement"],
            "standardSpec": it["standard"],
            "priority": it["priority"] or "问题项",
            "checks": [],
            "pass_note": "",
            "fail_note": "",
            "advice": "",
            "advice_pass": "无",
        }
        src = None
        it_nt = _norm_title(it["title"])
        cand = old.get(no)
        if isinstance(cand, dict) and (not cand.get("title") or _norm_title(cand["title"]) == it_nt):
            src = cand
        elif it_nt in old_by_title:
            src = old_by_title[it_nt]
        if src is not None:
            for k in ("category", "source", "mode", "topic", "checks",
                      "pass_note", "fail_note", "advice", "advice_pass",
                      "priority"):
                if k in src and src[k] not in ("", None, []):
                    rec[k] = src[k]
            inherited += 1
        out[no] = rec

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)

    by_sec = {}
    for it in items:
        by_sec.setdefault(it["no"].split(".")[1], 0)
        by_sec[it["no"].split(".")[1]] += 1
    print("解析 %d 项 → %s" % (len(items), args.out))
    print("  章节分布:", dict(sorted(by_sec.items(), key=lambda x: int(x[0]))))
    print("  从既有库继承判定逻辑: %d 项（其余 %d 项待补）"
          % (inherited, len(items) - inherited))
    with_check = sum(1 for v in out.values() if v.get("checks"))
    print("  已有 checks 的项: %d / %d" % (with_check, len(out)))
    return 0


def _guess_category(section: str, title: str) -> str:
    """分类口径：判断缺陷落在隐私政策文本、应用功能设计、还是其他要求。

    与已交付报告一致的经验规则（后续人工校准）：
      - 标题里出现「隐私政策/政策/告知/说明/公示」且是政策撰写问题 → 隐私政策文本
      - 出现「未提供/未实现/未设置/未响应/未关闭」等实现动作 → 应用功能设计
      - 运营合规、备案、制度类 → 其他要求
    默认为应用功能设计（真实报告中占比最高）。
    """
    t = title
    if any(k in t for k in ("运营合规", "备案", "制度", "双清单", "内控", "培训")):
        return "其他要求"
    if any(k in t for k in ("未提供", "未实现", "未设置", "未响应", "未关闭",
                            "未支持", "未开通", "无法", "未征得", "未取得",
                            "频繁", "强制", "拒绝", "打包", "界面")):
        return "应用功能设计"
    if any(k in t for k in ("隐私政策", "政策未", "未公开", "未告知", "未说明",
                            "未公示", "未明示", "未列明", "未逐一", "未载明")):
        return "隐私政策文本"
    return "应用功能设计"


if __name__ == "__main__":
    sys.exit(main())
