#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 data/rules/manual_items.json 里的「默认人工」项写进各平台 overlay。

号类（weixin / gzghao / zhifubao）编号相同，直接按编号写；
小程序 / 鸿蒙元服务 / APP 编号不同，按 manual_items.json 的 app 映射（内容一致）写。

每个命中项：mode = "manual"（工具不下结论，一律待核实）；
capture 清单里的项再加 capture = true（待办归「抓包验证」）。

用法：python scripts/mark_manual.py            # 写入
      python scripts/mark_manual.py --check    # 只核对，不写
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = os.path.join(ROOT, "data", "rules")
SNS = ("weixin", "gzghao", "zhifubao")
APP = ("miniapp", "harmony", "app", "ios")


def _load(name):
    with open(os.path.join(RULES, name), encoding="utf-8") as f:
        return json.load(f)


def _save(name, obj):
    with open(os.path.join(RULES, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
        f.write("\n")


def targets(spec):
    """返回 {平台: {编号: 是否抓包}}。"""
    out = {}
    for p in SNS:
        cap = set(spec["capture"]["sns"])
        out[p] = {n: (n in cap) for n in spec["sns"]}
    cap = set(spec["capture"]["app"])
    for p in APP:
        out[p] = {}
        for _src, dsts in spec["app"].items():
            for n in dsts:
                out[p][n] = n in cap
    return out


def main(argv):
    check_only = "--check" in argv
    spec = _load("manual_items.json")
    bad = 0
    for platform, want in targets(spec).items():
        name = "overlay_%s.json" % platform
        ov = _load(name)
        missing = [n for n in want if n not in ov and n != "_note"]
        if missing:
            print("[%s] 规则库里没有这些编号：%s" % (platform, missing))
            bad += len(missing)
        changed = 0
        for no, capture in want.items():
            if no not in ov:
                continue
            e = ov[no]
            new = dict(e)
            new["mode"] = "manual"
            if capture:
                new["capture"] = True
            elif "capture" in new:
                del new["capture"]
            if new != e:
                ov[no] = new
                changed += 1
        total = sum(1 for e in ov.values()
                    if isinstance(e, dict) and e.get("mode") == "manual")
        print("[%s] 默认人工 %d 项（本次改写 %d 项），其中抓包 %d 项" % (
            platform, len(want) - len(missing), changed,
            sum(1 for e in ov.values() if isinstance(e, dict) and e.get("capture"))))
        if changed and not check_only:
            _save(name, ov)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
