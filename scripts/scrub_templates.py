#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模板脱敏：抹掉 Office 文件里的公司/个人痕迹。

覆盖三层（正文早已脱敏，这三层最容易被忽略）：

1. docProps/core.xml —— dc:title / dc:creator / lastModifiedBy / lastPrinted / subject / keywords
2. docProps/app.xml   —— Company / Manager
3. docProps/custom.xml —— 密级 / 文档编号 / 模板编号 / ICV / KSO* 保存记录（含 WPS 账号 id）
4. word/styles.xml    —— 样式显示名里的「（某公司）」「某公司-」前缀

铁律：**只改显示名与属性值，绝不动 `styleId`** —— 正文的 `w:pStyle`
引用的是 styleId，改了它整篇文档的样式会全部丢失。

用法:
    python3 scripts/scrub_templates.py <目录或文件> [--apply] [--keep-dates]
    # 不加 --apply 是 dry-run，只报告将改什么

目录会递归处理 .docx / .xlsx，跳过以 ~$ 开头的临时文件和已备份目录。
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import re
import shutil
import sys
import zipfile

# ---------------------------------------------------------------- 需要抹掉的名字
# 模板里带的机构名（原模板提供方）属于可识别信息，词表放在本机私有词典
# data/redact_private.json 的 template_org_tokens（见 redact_private.example.json）。
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from privacy_compliance.redact import private_terms  # noqa: E402

# 顺序有意义：长的先替换，避免全称被简称截断后留下残片。
ORG_TOKENS = sorted(private_terms("template_org_tokens"), key=len, reverse=True)

# 自定义属性里整条删除的（name 属性精确匹配）
CUSTOM_DROP = [
    "密级", "文档编号", "模板编号", "ICV",
    "KSOTemplateDocerSaveRecord", "KSOProductBuildVer", "KSOProductVersion",
]

NEW_TITLE = "个人信息合规检测报告"
NEW_CREATOR = "privacy-policy-checker"
NEW_COMPANY = ""

CORE_FIELDS_DROP = [
    "dc:subject", "cp:keywords", "dc:description",
    "cp:lastPrinted", "dc:language", "cp:version", "cp:revision",
]


# ---------------------------------------------------------------- 正文层
def scrub_core(xml: str) -> str:
    xml = re.sub(r"<dc:title>[^<]*</dc:title>",
                 "<dc:title>%s</dc:title>" % NEW_TITLE, xml)
    xml = re.sub(r"<dc:creator>[^<]*</dc:creator>",
                 "<dc:creator>%s</dc:creator>" % NEW_CREATOR, xml)
    xml = re.sub(r"<cp:lastModifiedBy>[^<]*</cp:lastModifiedBy>",
                 "<cp:lastModifiedBy>%s</cp:lastModifiedBy>" % NEW_CREATOR, xml)
    for tag in CORE_FIELDS_DROP:
        xml = re.sub(r"<%s[^>]*>[^<]*</%s>" % (tag, tag), "", xml)
        xml = re.sub(r"<%s\s*/>" % tag, "", xml)
    return xml


def scrub_app(xml: str) -> str:
    xml = re.sub(r"<Company>[^<]*</Company>",
                 "<Company>%s</Company>" % NEW_COMPANY, xml)
    xml = re.sub(r"<Manager>[^<]*</Manager>", "", xml)
    return xml


def scrub_custom(xml: str) -> str:
    for name in CUSTOM_DROP:
        xml = re.sub(
            r'<property[^>]*\bname="%s"[^>]*>.*?</property>' % re.escape(name),
            "", xml, flags=re.S)
    return xml


def scrub_styles(xml: str):
    """只改 <w:name w:val> 的显示名，返回 (新xml, 改动数)。"""
    count = 0

    def repl(m):
        nonlocal count
        raw = m.group(1)
        new = raw
        for tok in ORG_TOKENS:
            new = new.replace(tok, "")
        # 修饰语被抹空后收拾残局:  "（）" -> ""  "样式 --" -> "样式 "
        new = new.replace("（）", "").replace("()", "")
        new = re.sub(r"^样式\s*--\s*", "样式 ", new)
        new = re.sub(r"--\s*$", "", new)
        new = re.sub(r"\s*--\s*", "--", new)
        new = re.sub(r"(\bChar\b)(\s+Char\b)+", r"\1", new)
        new = re.sub(r"^\s*-\s*", "", new)
        new = re.sub(r"\s{2,}", " ", new).strip()
        if new != raw:
            count += 1
        return '<w:name w:val="%s"/>' % new

    out = re.sub(r'<w:name w:val="([^"]*)"\s*/>', repl, xml)
    return out, count


def scrub_dates(xml: str) -> str:
    """把创建/修改时间统一到今天（保持 ISO8601）。"""
    now = _dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%SZ")
    for tag in ("dcterms:created", "dcterms:modified"):
        xml = re.sub(r"<%s[^>]*>[^<]*</%s>" % (tag, tag),
                     '<%s xsi:type="dcterms:W3CDTF">%s</%s>' % (tag, now, tag), xml)
    return xml


# ---------------------------------------------------------------- 文件处理
PARTS = {
    "docProps/core.xml": scrub_core,
    "docProps/app.xml": scrub_app,
    "docProps/custom.xml": scrub_custom,
    "word/styles.xml": scrub_styles,
    "xl/styles.xml": lambda x: (x, 0),          # 占位：xlsx 没有样式名文本
}


def plan(path: str, keep_dates: bool = False):
    """返回 {部件名: (新内容, 改动计数)}，只报告会变的。"""
    out = {}
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            fn = PARTS.get(name)
            if fn is None and not name.startswith("docProps/"):
                continue
            if not name.endswith(".xml"):
                continue
            raw = z.read(name).decode("utf-8", "ignore")
            new = raw
            cnt = 0
            if name in ("docProps/core.xml",):
                new = scrub_core(new)
                if not keep_dates:
                    new = scrub_dates(new)
                cnt = 1 if new != raw else 0
            elif name in ("docProps/app.xml", "docProps/custom.xml"):
                new = scrub_app(raw) if name.endswith("app.xml") else scrub_custom(raw)
                cnt = 1 if new != raw else 0
            elif name in ("word/styles.xml",):
                new, cnt = scrub_styles(raw)
            if new != raw:
                out[name] = (new, cnt)
    return out


def apply(path: str, keep_dates: bool = False) -> dict:
    changes = plan(path, keep_dates)
    if not changes:
        return {}
    tmp = path + ".tmp-scrub"
    with zipfile.ZipFile(path) as zin, \
            zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename in changes:
                data = changes[item.filename][0].encode("utf-8")
            # [Content_Types].xml 必须保持在第一位：保留原顺序写回
            zout.writestr(item, data)
    os.replace(tmp, path)
    return {k: v[1] for k, v in changes.items()}


def verify(path: str):
    """返回 (残留列表, 能否被正常打开的描述)。"""
    bad = []
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith(".xml"):
                continue
            txt = z.read(name).decode("utf-8", "ignore")
            for tok in ORG_TOKENS:
                if tok in txt:
                    bad.append((name, tok))
    desc = "—"
    try:
        if path.endswith(".docx"):
            from docx import Document
            d = Document(path)
            miss = sum(1 for p in d.paragraphs if p.style is None)
            desc = "docx OK 段落%d 表格%d 样式缺失%d" % (
                len(d.paragraphs), len(d.tables), miss)
        elif path.endswith(".xlsx"):
            import openpyxl
            wb = openpyxl.load_workbook(path)
            desc = "xlsx OK 表%d" % len(wb.sheetnames)
    except Exception as exc:                       # noqa: BLE001
        desc = "❌ 打开失败: %s" % exc
    return bad, desc


def iter_targets(root: str):
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(("_", ".", "~$"))]
        for fn in sorted(filenames):
            if fn.startswith("~$") or not fn.endswith((".docx", ".xlsx")):
                continue
            yield os.path.join(dirpath, fn)


def _brief(changes) -> str:
    """把 plan/apply 的结果压成一行摘要，绝不打印 XML 本体。"""
    parts = []
    for name, val in changes.items():
        cnt = val[1] if isinstance(val, tuple) else val
        parts.append("%s%s" % (name, "(样式名 x%d)" % cnt if cnt else ""))
    return ", ".join(parts)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Office 模板脱敏")
    ap.add_argument("target", help="文件或目录")
    ap.add_argument("--apply", action="store_true", help="真正写入（默认 dry-run）")
    ap.add_argument("--keep-dates", action="store_true",
                    help="保留原始创建/修改时间")
    ap.add_argument("--no-backup", action="store_true", help="不备份原文件")
    args = ap.parse_args(argv)

    files = list(iter_targets(args.target))
    if not files:
        print("没找到 .docx/.xlsx 文件:", args.target)
        return 1

    backup = None
    if args.apply and not args.no_backup:
        stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        base = args.target if os.path.isdir(args.target) else os.path.dirname(args.target)
        backup = os.path.join(base, "_脱敏前备份_" + stamp)
        os.makedirs(backup, exist_ok=True)

    n_clean = n_dirty = 0
    for f in files:
        rel = os.path.relpath(f, args.target if os.path.isdir(args.target) else ".")
        if args.apply:
            if backup:
                dst = os.path.join(backup, os.path.basename(f))
                i = 1
                while os.path.exists(dst):
                    stem, ext = os.path.splitext(os.path.basename(f))
                    dst = os.path.join(backup, "%s_%d%s" % (stem, i, ext))
                    i += 1
                shutil.copy2(f, dst)
            res = apply(f, args.keep_dates)
            if res:
                n_dirty += 1
                print("[改] %-58s %s" % (rel[:56], _brief(res)))
            else:
                n_clean += 1
                print("[净] %-58s 无需修改" % rel[:56])
        else:
            ch = plan(f, args.keep_dates)
            if ch:
                n_dirty += 1
                print("[待改] %-56s %s" % (rel[:54], _brief(ch)))
            else:
                n_clean += 1
                print("[干净] %-56s 无需修改" % rel[:54])

    print("\n汇总: %d 个文件，%d 需处理，%d 已干净" % (len(files), n_dirty, n_clean))
    if backup:
        print("备份:", backup)
    return 0


if __name__ == "__main__":
    sys.exit(main())
