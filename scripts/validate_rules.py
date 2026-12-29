# -*- coding: utf-8 -*-
"""规则库自检脚本。

用途：
  1. 校验 data/rules/overlay_<platform>.json 是否为合法 JSON、编号是否覆盖全部 97 项；
  2. 用 privacy_compliance.engine 的判定逻辑跑一遍指定政策文件，打印逐项结论；
  3. 末尾输出 符合 / 不符合 / 待核实 统计；
  4. 传入 --expect 编号,编号 时，核对「不符合」集合是否与预期一致（回归用）。

用法：
  python3 scripts/validate_rules.py [--platform weixin|zhifubao] [--standard strict|lenient]
                                    [--expect 5.1.1.1,5.1.1.2] <政策文件路径>
"""
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from privacy_compliance import engine                    # noqa: E402
from privacy_compliance.model import CONFORM, NONCONFORM, PENDING   # noqa: E402
from privacy_compliance.policy import load_policy        # noqa: E402

DEFAULT_PLATFORM = "weixin"

VALID_CATEGORY = {"隐私政策文本", "应用功能设计", "其他要求"}
VALID_SOURCE = {"政策文本", "功能实测", "两者结合"}
VALID_MODE = {"policy", "hybrid", "manual"}
VALID_CHECK_TYPE = {"kw_any", "kw_all", "kw_none", "section", "regex"}

def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _validate_checks(no, label, checks, problems):
    for i, c in enumerate(checks):
        t = c.get("type")
        if t not in VALID_CHECK_TYPE:
            problems.append("%s %s[%d] type 非法：%r" % (no, label, i, t))
        kws = c.get("keywords", [])
        if t in ("kw_any", "kw_all", "kw_none", "section"):
            if not isinstance(kws, list) or not kws:
                problems.append("%s %s[%d] 缺少 keywords" % (no, label, i))
            for kw in kws:
                if not isinstance(kw, str) or not kw.strip():
                    problems.append("%s %s[%d] 存在空关键词" % (no, label, i))
                elif kw != kw.strip():
                    problems.append("%s %s[%d] 关键词含首尾空格：%r" % (no, label, i, kw))
        if t == "regex":
            rx = c.get("regex")
            if not rx:
                problems.append("%s %s[%d] regex 为空" % (no, label, i))
            else:
                try:
                    re.compile(rx)
                except re.error as exc:
                    problems.append("%s %s[%d] regex 无效：%s" % (no, label, i, exc))
        if not c.get("hint"):
            problems.append("%s %s[%d] 缺少 hint" % (no, label, i))


def check_overlay(overlay, expect_nos):
    """结构校验，返回问题列表（空表示通过）。"""
    problems = []
    nos = set(overlay)
    missing = sorted(expect_nos - nos)
    extra = sorted(nos - expect_nos)
    if missing:
        problems.append("缺少编号 %d 项：%s" % (len(missing), "、".join(missing)))
    if extra:
        problems.append("多出编号 %d 项：%s" % (len(extra), "、".join(extra)))
    for no in sorted(nos & expect_nos):
        e = overlay[no]
        for key in ("category", "source", "mode", "topic", "checks"):
            if key not in e:
                problems.append("%s 缺少字段 %s" % (no, key))
        if e.get("category") not in VALID_CATEGORY:
            problems.append("%s category 非法：%r" % (no, e.get("category")))
        if e.get("source") not in VALID_SOURCE:
            problems.append("%s source 非法：%r" % (no, e.get("source")))
        if e.get("mode") not in VALID_MODE:
            problems.append("%s mode 非法：%r" % (no, e.get("mode")))
        if not isinstance(e.get("topic"), list) or not e["topic"]:
            problems.append("%s topic 应为非空数组" % no)
        if not isinstance(e.get("checks"), list):
            problems.append("%s checks 应为数组" % no)
            continue
        if e.get("mode") != "manual" and not e["checks"]:
            problems.append("%s 非 manual 模式但 checks 为空" % no)
        _validate_checks(no, "checks", e["checks"], problems)
        lenient = e.get("lenient")
        if lenient is not None:
            if not isinstance(lenient, dict) or not isinstance(lenient.get("checks"), list):
                problems.append("%s lenient.checks 应为数组" % no)
            else:
                _validate_checks(no, "lenient.checks", lenient["checks"], problems)
    return problems


def clip(text, n):
    text = (text or "").replace("\n", " ").strip()
    return text if len(text) <= n else text[:n]


def parse_args(argv):
    """极简参数解析：--platform/--standard/--expect，剩下的是政策路径。"""
    opts = {"platform": DEFAULT_PLATFORM, "standard": "strict", "expect": None, "policy": ""}
    rest = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--platform", "--standard", "--expect") and i + 1 < len(argv):
            key = a[2:]
            val = argv[i + 1]
            i += 2
        elif a.startswith("--") and "=" in a:
            key, val = a[2:].split("=", 1)
            i += 1
        else:
            rest.append(a)
            i += 1
            continue
        if key in opts:
            opts[key] = val
    if rest:
        opts["policy"] = rest[0]
    return opts


def main():
    opts = parse_args(sys.argv[1:])
    platform = opts["platform"]
    standard = opts["standard"]
    overlay_path = os.path.join(ROOT, "data", "rules", "overlay_%s.json" % engine._items_key(platform))

    print("=" * 78)
    print("规则库自检：%s" % overlay_path)
    print("=" * 78)

    # ---------- 1. 文件与结构 ----------
    if not os.path.exists(overlay_path):
        print("[FAIL] 找不到 %s" % overlay_path)
        return 1
    overlay = load_json(overlay_path)
    print("overlay 条目数：%d" % len(overlay))

    items = engine.load_items(platform)
    expect_nos = [it["no"] for it in items]
    print("检测清单（items）共 %d 项" % len(expect_nos))

    problems = check_overlay(overlay, set(expect_nos))
    if problems:
        print("\n[FAIL] 结构校验未通过：")
        for p in problems:
            print("  - %s" % p)
        return 1
    print("[OK] JSON 合法，编号恰好覆盖 %d 项，字段/类型/mode/category 全部合规\n"
          % len(expect_nos))

    # ---------- 2. 跑判定 ----------
    policy_path = opts["policy"]
    if not policy_path:
        print("[SKIP] 未提供政策文件，只做了结构校验。")
        print("       用法：python3 scripts/validate_rules.py <政策.docx>")
        return 0
    if not os.path.exists(policy_path):
        print("[FAIL] 找不到政策文件：%s" % policy_path)
        return 1
    policy = load_policy(policy_path)
    print("政策文件：%s" % policy_path)
    print("政策规模：%s" % policy.summary())
    print("判定口径：%s\n" % standard)

    rules = engine.load_rules(platform)
    findings = engine.analyze(policy, platform, standard)

    print("-" * 78)
    print("逐项结果（编号|结论|process 前 40 字|advice 前 30 字）")
    print("-" * 78)
    for f in findings:
        print("%-9s | %-4s | %-40s | %s"
              % (f.no, f.conclusion, clip(f.process, 40), clip(f.advice, 30)))

    # ---------- 3. 统计 ----------
    st = engine.stats(findings, rules)
    print("\n" + "-" * 78)
    print("统计")
    print("-" * 78)
    print("覆盖总数：%d" % st["total"])
    print("符合：%d" % st["conform"])
    print("不符合：%d" % st["nonconform"])
    print("待核实：%d" % st["pending"])
    print("（问题项 %d / 建议项 %d）" % (st["issue"], st["suggest"]))

    by_cat = st.get("by_category") or {}
    if by_cat:
        print("\n按类别：")
        for cat, v in by_cat.items():
            if isinstance(v, dict):
                n = (v.get("total") or (v.get("conform", 0) + v.get("nonconform", 0)
                                        + v.get("pending", 0)))
                print("  %s：共 %d，符合 %d，不符合 %d，待核实 %d"
                      % (cat, n, v.get("conform", 0),
                         v.get("nonconform", 0), v.get("pending", 0)))
            else:
                print("  %s：%s" % (cat, v))

    nonconform = [f.no for f in findings if f.conclusion == NONCONFORM]
    pending = [f.no for f in findings if f.conclusion == PENDING]
    print("\n不符合明细：%s" % ("、".join(nonconform) if nonconform else "无"))
    if pending:
        print("待核实明细：%s" % "、".join(pending))

    # ---------- 4. 与预期集合比对 ----------
    if opts["expect"]:
        expect = [x.strip() for x in opts["expect"].split(",") if x.strip()]
        miss = [n for n in expect if n not in nonconform]
        extra = [n for n in nonconform if n not in expect]
        mode_by_no = {r.no: getattr(r, "mode", "policy") for r in rules}
        policy_pending = [n for n in pending if mode_by_no.get(n) == "policy"]
        print("\n与预期不符合集合（%d 项）比对：" % len(expect))
        print("  漏判：%s" % ("、".join(miss) if miss else "无"))
        print("  多判：%s" % ("、".join(extra) if extra else "无"))
        print("  纯政策待核实：%s" % ("、".join(policy_pending) if policy_pending else "无"))
        if miss or extra or policy_pending:
            print("\n[FAIL] 与预期不一致。")
            return 1
        print("\n[PASS] 「不符合」集合与预期逐一相同，且无纯政策待核实项。")
        return 0

    print("\n[DONE] 如做回归校验，请加 --expect 编号,编号 显式给出预期不符合项。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
