# -*- coding: utf-8 -*-
"""第三方 SDK 清单：解析、给 AI 的摘要、与隐私政策的比对。

操作者把「第三方 SDK 清单 / 说明」贴进来（或给一个网址由本机抓取），
工具做两件事：

1. 把清单摘要作为上下文交给模型，让涉及第三方共享、SDK、委托处理的检测项
   在研判时有据可依，而不是只看政策里有没有「第三方」三个字。
2. 规则层逐个核对：清单里的每个 SDK，隐私政策里有没有提到它。
   没提到的要指名道姓列出来 —— 这正是报告里最常见的「政策与实际不一致」。
"""
import re
from typing import Dict, List

# 涉及第三方 / SDK 的检测项（标题或检测要求里带这些词）
SDK_RULE_MARKERS = ("SDK", "第三方", "共享", "委托", "嵌入", "合作方", "合作机构",
                    "外部链接", "跳转", "接入")
# 「政策必须列出第三方 SDK 清单」的核心项（标题带 SDK 且带 清单/目录/列明/披露 之意）
SDK_LIST_MARKERS = ("SDK", "第三方")


def _clean(s: str) -> str:
    return re.sub(r"[\|\r]+", " ", s or "").strip()


def parse(text: str) -> List[Dict]:
    """把粘贴的清单拆成 [{name, desc}]。

    支持的写法：每行一个（「1. 极光推送：消息推送」）、用分号分隔、
    Markdown 表格行（| 极光推送 | 消息推送 | http://… |）。
    名称取第一个分隔符之前的部分；只有名称没有说明也可以。
    """
    out: List[Dict] = []
    seen = set()
    raw = text or ""
    # 表格行先归一：竖线换成「：」后面留一个空格，让名称/说明可切
    chunks = re.split(r"[\n；;]+", raw)
    for line in chunks:
        line = _clean(line).strip(" \t-•·*")
        if not line:
            continue
        if re.fullmatch(r"[-: ]+", line):
            continue
        if re.match(r"^(序号|名称|SDK名称|SDK|第三方SDK|公司|用途|包名|说明)[\s:：]", line) and len(line) < 30:
            continue  # 表头
        line = re.sub(r"^[(（]?\d{1,3}[)）.、]\s*", "", line)
        #  | 变空格后，名称到第一个空白前；有冒号则到冒号前
        m = re.match(r"^([^：:，,\s]{1,40})[：:]\s*(.*)$", line)
        if m:
            name, desc = m.group(1), m.group(2)
        else:
            # 没有冒号：整行就是名称（「腾讯 Bugly」），别把第二个词当说明切走
            name, desc = line, ""
        name = name.strip("-—_")
        if len(name) < 2:
            continue
        if re.match(r"^(https?://|www\.)", name, re.I):
            continue  # 纯链接行
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({"name": name, "desc": desc[:160]})
    return out[:120]


def _aliases(name: str) -> List[str]:
    """一个 SDK 在政策里的写法可能和清单不一样：带不带「SDK」、中英文、带不带公司名。"""
    n = (name or "").strip()
    out = [n]
    base = re.sub(r"(?i)([-_ ]?sdk|[-_ ]?SDK|SDK)$", "", n).strip("-_ ")
    if len(base) >= 2:
        out.append(base)
    for sep in (".", "-", "_", " "):
        if sep in base:
            tail = base.split(sep)[-1]
            if len(tail) >= 3:
                out.append(tail)
            head = base.split(sep)[0]
            if len(head) >= 3:
                out.append(head)
    # 驼峰：JPush → J Push 不常见，但「JPush 推送」里 JPush 本身可命中，不拆
    return list(dict.fromkeys(x for x in out if len(x) >= 2))


def brief(sdks: List[Dict]) -> str:
    if not sdks:
        return ""
    lines = ["检测对象提供的第三方 SDK 清单（共 %d 个）：" % len(sdks)]
    for i, s in enumerate(sdks, 1):
        lines.append("%d. %s%s" % (i, s["name"], ("：%s" % s["desc"]) if s["desc"] else ""))
    return "\n".join(lines)


def compare(policy, sdks: List[Dict]) -> Dict:
    """逐个 SDK 核对隐私政策有没有提到它。"""
    items = []
    for s in sdks:
        hit = None
        for a in _aliases(s["name"]):
            if policy.count(a) > 0:
                hit = a
                break
        items.append({"name": s["name"], "desc": s.get("desc", ""),
                      "mentioned": bool(hit), "matched": hit})
    missing = [i["name"] for i in items if not i["mentioned"]]
    return {"total": len(items), "mentioned": len(items) - len(missing),
            "missing": missing, "items": items}


def is_sdk_rule(rule) -> bool:
    text = (rule.title or "") + " " + (rule.requirement or "")
    return any(m in text for m in SDK_RULE_MARKERS)


def is_sdk_list_rule(rule) -> bool:
    """「应在隐私政策列出第三方 SDK 清单」这一类核心项。"""
    t = rule.title or ""
    return "SDK" in t or ("第三方" in t and any(k in t for k in ("清单", "目录", "列明", "共享", "提供")))


def apply_sdk(findings, rules, policy, sdks: List[Dict]) -> Dict:
    """把清单比对结果写进相关检测项。返回比对结果供前端展示。

    - 涉及第三方的项：在「测试过程」后追加一句比对结果，整改建议追加补录要求；
    - 核心的「SDK 清单」项：清单里有而政策里一个都没提的 SDK 存在时，
      符合的结论降为「待核实」并提示复核 —— 工具不直接判不符合，
      因为政策可能用「合作伙伴」统称，是否构成问题由人（或 AI）定。
    """
    cmp = compare(policy, sdks)
    if not sdks:
        return cmp
    names = "、".join(cmp["missing"][:6]) + ("等" if len(cmp["missing"]) > 6 else "")
    note = ("【SDK 清单比对】操作者提供 %d 个第三方 SDK，隐私政策提及 %d 个，"
            "未提及 %d 个" % (cmp["total"], cmp["mentioned"], len(cmp["missing"])))
    if cmp["missing"]:
        note += "（%s）。" % names
    else:
        note += "。"
    extra_advice = ("建议在隐私政策的第三方共享 / SDK 目录中逐项列明各 SDK 的名称、"
                   "所属公司、收集的个人信息、使用目的及其隐私政策链接。")
    touched = []
    by_rule = {f.no: r for r, f in zip(rules, findings)}
    for f in findings:
        r = by_rule.get(f.no)
        if r is None or not is_sdk_rule(r):
            continue
        f.process = (f.process or "").rstrip() + (" " if f.process else "") + note
        if cmp["missing"] and f.conclusion != "不符合":
            f.advice = (f.advice or "").rstrip("。")
            f.advice = ((f.advice + "；") if f.advice and f.advice != "无" else "") + extra_advice
        if cmp["missing"] and cmp["mentioned"] == 0 and is_sdk_list_rule(r) \
                and f.conclusion == "符合":
            f.conclusion = "待核实"
            f.process = (f.process.rstrip("。") + "。清单中的 SDK 在隐私政策中均未出现，"
                         "请复核政策是否以统称方式披露，或实际是否接入了清单所列 SDK。")
            f.note = (f.note + "+sdk").strip("+")
        touched.append(f.no)
    cmp["touchedNos"] = touched
    return cmp
