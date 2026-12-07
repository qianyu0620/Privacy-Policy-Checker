# -*- coding: utf-8 -*-
"""从历史交付报告里学习：测试过程写法、现场路径形态、判定口径。

用法
----
    python scripts/learn_from_reports.py --src "<报告根目录>" [--dry]

产出（全部脱敏后落盘）
----------------------
data/learned/process_phrases.json   每项每结论的历史「测试过程」句式
data/learned/paths.json             现场路径形态统计（层级数、是否有跨端）
data/learned/stats.json             覆盖度统计（哪些项历史上一律用截图表达）

铁律
----
任何落盘文本先过 `redact.scrub`，再 `redact.assert_clean`；失败即中止，宁可不产出。
"""
import argparse
import collections
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from docx import Document  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.table import Table  # noqa: E402

from privacy_compliance import redact, learned  # noqa: E402

P = qn("w:p")
T = qn("w:tbl")

CONCL = re.compile(r"（(符合|不符合|部分符合|待核实|不适用)）")
PATHRE = re.compile(r"([\u4e00-\u9fa5A-Za-z0-9（）()·\-]{2,20})(?:\s*[>＞»→/]\s*([\u4e00-\u9fa5A-Za-z0-9（）()·\-]{2,20}))+")


def iter_items(path):
    """遍历一份报告里的 (编号, 标题行, {行名: 文本}, 图片数)。"""
    doc = Document(path)
    paras = {p._p: p for p in doc.paragraphs}
    pending = None
    for child in doc.element.body.iterchildren():
        if child.tag == P:
            p = paras.get(child)
            if p is None:
                continue
            txt = p.text.strip()
            m = re.match(r"^(\d\.\d+\.\d+(?:\.\d+)?)\s*(.*)$", txt)
            if p.style.name == "Heading 5" and m:
                pending = (m.group(1), txt)
        elif child.tag == T and pending:
            t = Table(child, doc)
            rows = {}
            for r in t.rows:
                cells = [c.text.strip() for c in r.cells]
                if len(cells) >= 2 and cells[0]:
                    rows[cells[0]] = cells[1]
            n_img = len(child.findall(".//" + qn("a:blip")))
            yield pending[0], pending[1], rows, n_img
            pending = None


def collect(src):
    files = []
    for dp, _dn, fns in os.walk(src):
        if os.sep + "模板" in dp:
            continue
        for fn in fns:
            if fn.lower().endswith(".docx") and not fn.startswith("~$"):
                files.append(os.path.join(dp, fn))
    files.sort()

    phrases = collections.defaultdict(lambda: collections.defaultdict(collections.Counter))
    path_stats = collections.Counter()
    empty = collections.Counter()
    total = collections.Counter()
    processed = 0

    for f in files:
        try:
            items = list(iter_items(f))
        except Exception as exc:  # 坏文件不影响整体
            sys.stderr.write("skip %s：%s\n" % (os.path.basename(f), exc))
            continue
        if not items:
            continue
        processed += 1
        for no, heading, rows, n_img in items:
            total[no] += 1
            proc = (rows.get("测试过程") or "").strip()
            m = CONCL.search(heading)
            concl = m.group(1) if m else ""
            if not proc:
                empty[no] += 1
                continue
            if concl not in ("符合", "不符合", "待核实", "不适用"):
                continue
            norm = learned.normalize(proc)
            if not norm or len(norm) < 6:
                continue
            phrases[no][concl][norm] += 1
            for pm in PATHRE.finditer(proc):
                segs = re.split(r"\s*[>＞»→/]\s*", pm.group(0))
                path_stats[len(segs)] += 1

    out = {}
    for no, by_concl in phrases.items():
        out[no] = {}
        for concl, counter in by_concl.items():
            # 取前 4 条最高频句式，长度做上限，防止把整段长文搬进库
            picked = [t[:120] for t, _n in counter.most_common(4)]
            out[no][concl] = picked
    return out, dict(path_stats), dict(empty), dict(total), processed, len(files)


def main(argv=None):
    ap = argparse.ArgumentParser(description="从历史报告学习测试过程写法（脱敏）")
    ap.add_argument("--src", required=True, help="报告根目录（递归）")
    ap.add_argument("--dry", action="store_true", help="只统计不写盘")
    args = ap.parse_args(argv)

    out, path_stats, empty, total, processed, scanned = collect(args.src)
    print("扫描 docx %d 份，有效报告 %d 份" % (scanned, processed))
    print("学到编号 %d 个，路径层级分布 %s" % (len(out), path_stats))

    os.makedirs(os.path.join(ROOT, "data", "learned"), exist_ok=True)

    # 增量合并：不同平台目录分别学习时，把本次结果并入已有库（按句式去重、保序）
    import collections as _c
    merged = json.load(open(learned.PATH, encoding="utf-8")) if os.path.exists(learned.PATH) else {}
    for no, by_concl in out.items():
        slot = merged.setdefault(no, {})
        for concl, texts in by_concl.items():
            have = _c.Counter(slot.get(concl, []))
            for t in texts:
                have[t] += 1
            slot[concl] = [t for t, _n in have.most_common(4)]

    # 落盘前统一脱敏 + 守门
    masked = redact.scrub_deep(merged)
    payload = json.dumps(masked, ensure_ascii=False, indent=1, sort_keys=True)
    redact.assert_clean(payload, "process_phrases.json")
    if not args.dry:
        with open(learned.PATH, "w", encoding="utf-8") as f:
            f.write(payload)
        with open(os.path.join(ROOT, "data", "learned", "paths.json"), "w", encoding="utf-8") as f:
            json.dump({"layerHistogram": path_stats}, f, ensure_ascii=False, indent=1)
        sp = os.path.join(ROOT, "data", "learned", "stats.json")
        prev = json.load(open(sp, encoding="utf-8")) if os.path.exists(sp) else {}
        stats = {no: {"reports": total[no], "emptyProcess": empty.get(no, 0)}
                 for no in sorted(total, key=lambda s: [int(x) for x in s.split(".")])}
        for no, rec in prev.items():
            if no in stats:
                stats[no]["reports"] += rec.get("reports", 0)
                stats[no]["emptyProcess"] += rec.get("emptyProcess", 0)
            else:
                stats[no] = rec
        with open(sp, "w", encoding="utf-8") as f:
            json.dump(stats, f, ensure_ascii=False, indent=1)
        print("已写入", learned.PATH)
    else:
        print("dry-run，未写盘；样例：")
        print(json.dumps(masked, ensure_ascii=False)[:600])
    return 0


if __name__ == "__main__":
    sys.exit(main())
