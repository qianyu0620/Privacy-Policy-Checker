# -*- coding: utf-8 -*-
"""规则库文本体检：把早期脱敏留下的「〈菜单名〉」占位符从规则文本里清掉。

来龙去脉：学习管线最早一版的脱敏规则是「引号里的内容一律当菜单名抹掉」，
结果大量通用表述（“弹窗”“SDK 方使用”“个性化推荐”）也被换成了占位符，
落到 pass_note / advice / requirement 里成了病句。

处理原则（只动带占位符的字段，其它一字不改）：
- pass_note：原来是一份真实报告的描述句（“隐私政策第二部分（一）……”），
  换成通用句式「经核查，隐私政策已<该项各判据的正面表述>。」——证据原文另行展示。
- fail_note：清空，交回引擎按未命中的判据现场拼（本就是通用句式）。
- advice / hint / requirement / standardSpec：按上下文换成中性表述。
- learned/*（学习到的过程句、现场证据）保持不动：那里的占位符是刻意的，
  只保留「从哪儿进、几级路径」的结构。

用法：python scripts/tidy_rules.py [--check]
"""
import glob
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PH = "〈菜单名〉"

# 上下文替换（先长后短，命中即止）
_ADVICE_FIX = [
    (r"与各\s*SDK\s*" + PH + r"情形", "与各 SDK 条款的实际使用情形"),
    (PH + r"等违禁表述", "夸大、误导等违禁表述"),
    (r"补充声明" + PH, "补充声明不涉及个人信息出境"),
    (r"新增" + PH + r"专节", "新增相关新功能（如个性化推荐、生成式人工智能）专节"),
    (r"无需" + PH + r"后仅提示", "授权即可访问，拒绝后仅提示"),
    (r"无需" + PH, "授权"),
    (r"增设" + PH, "增设个性化推荐 / 定向推送的关闭选项"),
    (r"显著标识" + PH, "显著标识个性化推送内容"),
    (PH + r"及关闭", "个性化推送的关闭选项及关闭"),
    (r"可用的" + PH, "可用的关闭选项"),
    (r"提供" + PH, "提供个性化推荐 / 定向推送的关闭选项"),
    (r"通过设置" + PH + r"等方式", "通过设置弹窗、勾选等方式"),
    (r"通过" + PH + r"等方式", "通过弹窗、勾选等方式"),
    (r"存在" + PH + r"等字样", "存在不合理免责等字样"),
    (PH + r"的形式包括但不限", "以显著方式（弹窗、加粗等）告知的形式包括但不限"),
    (r"通过" + PH + r"等方式欺骗误导", "通过夸大宣传等方式欺骗误导"),
    (r"让用户" + PH, "让用户易于阅读"),
    (r"(举措|能力)" + PH + r"第(\d+)条", r"\1部分第\2条"),
    (r"将" + PH + r"默认视为同意", "将默认勾选默认视为同意"),
    (r"将第[一二三四五六七八九十]+部分开头的概括表述调整为[^。]*。",
     "将对外提供规则的概括表述调整为按各 SDK 条款的实际使用情形逐项说明共享目的、信息类型与接收方，"
     "确保共享规则告知前后一致。"),
    (r"微信端" + PH + r"取消", "微信端“设置”取消"),
    (r"不得设置" + PH + r"作为浏览", "不得设置“不同意就不让用”作为浏览"),
]


def _fix(text):
    if PH not in text:
        return text, False
    # 引号包着占位符的（“〈菜单名〉”）先把引号去掉，统一成裸占位符再套规则
    text = re.sub(r"[\u201c\u300c\u300e]?\s*" + PH + r"\s*[\u201d\u300d\u300f]?", PH, text)
    out = text
    for pat, rep in _ADVICE_FIX:
        out = re.sub(pat, rep, out)
    if PH in out:
        out = out.replace(PH, "相关")
    return out, True


def _positive(hint):
    from privacy_compliance.enrich import _positive
    h = re.sub(r"^(经核查[，,]?)?(本隐私政策|隐私政策|政策)", "", (hint or "").strip())
    return _positive(h)


_NEG_START = re.compile(r"^(未|没有|无|缺少|缺失|不|无法|未能)")


def _pass_clause(c):
    """一条判据通过时，用一句不含「否定缺陷」的话说出来。"""
    hint = (c.get("hint") or "").strip()
    if not hint:
        return ""
    if c.get("type") == "kw_none":
        # 「不得出现 X」的判据：通过 = 未出现
        return hint if _NEG_START.match(hint) else (
            "未" + hint if re.match(r"^(出现|存在|使用|含有|包含)", hint) else "未发现" + hint)
    h = re.sub(r"^(经核查[，,]?)?(本隐私政策|隐私政策|政策)", "", hint).strip()
    h = re.sub(r"^(经核查[，,]?)?(本隐私政策|隐私政策|政策)", "", h).strip()
    if _NEG_START.match(h):
        return _positive(h)
    return "载明“%s”相关内容" % hint


def _polish(clause):
    c = clause.replace("未存在", "不存在").replace("任何投诉渠道", "投诉渠道")
    c = re.sub(r"^(未发现)(隐私政策|本隐私政策)", r"\1", c)
    return c


def tidy_rule(no, v):
    """把一项的 pass_note / fail_note 换成通用句式。

    原值是从某一份真实报告里抄来的描述句（“隐私政策第二部分（一）载明……”、
    “TalkingData 等 SDK……”），套到别的政策上就是假证据；pass_note 里甚至夹着
    「载有出境安排但未说明类型」这种缺陷句。规则库只保留「这项要求什么」，
    通过/未通过的理由一律按判据现场生成。
    """
    changed = False
    if not isinstance(v, dict):
        return False
    checks = [c for c in v.get("checks") or [] if isinstance(c, dict)]
    if v.get("pass_note"):
        clauses = [_polish(x) for x in (_pass_clause(c) for c in checks) if x]
        clauses = list(dict.fromkeys(clauses))
        # 「未发现…」「不存在…」是达标状态的否定句，前面不加「已」
        said = [("已" + c) if not _NEG_START.match(c) else c for c in clauses]
        v["pass_note"] = ("经核查，隐私政策" + "；".join(said) + "。") if clauses else ""
        changed = True
    if v.get("fail_note"):
        v["fail_note"] = ""
        changed = True
    for k in ("advice", "advice_pass", "topic", "requirement", "standardSpec", "standard"):
        x = v.get(k)
        if isinstance(x, str):
            v[k], c = _fix(x)
            changed = changed or c
        elif isinstance(x, list):
            new = []
            for t in x:
                t2, c = _fix(t) if isinstance(t, str) else (t, False)
                changed = changed or c
                new.append(t2)
            v[k] = new
    for c in checks:
        if isinstance(c.get("hint"), str):
            c["hint"], ch = _fix(c["hint"])
            changed = changed or ch
    return changed


def main(argv=None):
    check = "--check" in (argv or sys.argv[1:])
    n_files = n_items = 0
    for p in sorted(glob.glob(os.path.join(ROOT, "data", "rules", "*.json")) +
                    glob.glob(os.path.join(ROOT, "data", "items_*.json"))):
        name = os.path.basename(p)
        if name.startswith("manual_items"):
            continue
        with open(p, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        changed = False
        cnt = 0
        def fix_nested(x):
            nonlocal cnt, changed
            c = False
            if isinstance(x, dict):
                for k in ("requirement", "standard", "standardSpec", "hint", "title", "advice"):
                    if isinstance(x.get(k), str):
                        x[k], c2 = _fix(x[k])
                        c = c or c2
                for v in x.values():
                    c = fix_nested(v) or c
            elif isinstance(x, list):
                for v in x:
                    c = fix_nested(v) or c
            return c

        if isinstance(d, dict):
            for no, v in d.items():
                if not isinstance(v, dict):
                    continue
                if name.startswith("overlay_"):
                    c = tidy_rule(no, v)
                else:
                    # items / patch：只有 requirement / standardSpec / hint 这类文本字段
                    c = fix_nested(v)
                if c:
                    cnt += 1
                    changed = True
        if not name.startswith("overlay_") and not changed:
            # items_*.json 的形状是 {"items": [...]}，逐值循环进不到列表里，整文档再扫一遍
            if fix_nested(d):
                changed = True
        if changed:
            n_files += 1
            n_items += cnt
            if not check:
                with open(p, "w", encoding="utf-8") as fh:
                    json.dump(d, fh, ensure_ascii=False, indent=1)
        print("%-26s %s" % (name, ("修 %d 项" % cnt) if changed else "无需处理"))
    total = 0
    for p in glob.glob(os.path.join(ROOT, "data", "rules", "*.json")) + \
            glob.glob(os.path.join(ROOT, "data", "items_*.json")):
        total += open(p, encoding="utf-8").read().count(PH)
    print("规则库剩余占位符：%d%s" % (total, "（--check 未写盘）" if check else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
