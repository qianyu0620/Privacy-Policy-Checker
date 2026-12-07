#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""发布前准备：把 GitHub 账号填进 package.json / community-entry.json / awesome-entry.yml。

用法：
    python3 scripts/prepare_publish.py --owner <你的GitHub账号> [--repo Privacy-Policy-Checker]

不传 --owner 时会尝试从 `git remote get-url origin` 里解析账号。
"""
import argparse
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "package.json")
ENTRY = os.path.join(ROOT, "community-entry.json")
AWESOME = os.path.join(ROOT, "awesome-entry.yml")

# awesome-dsh-plugin 的收录条目模板。
# 描述必须属实（评审会拿源码核对），且含 ": " 时必须加引号。
AWESOME_CATEGORY = "security"
AWESOME_EN = (
    "Import a public-account or lifestyle-account privacy policy and get a 97-item "
    "compliance assessment with per-item conclusions, a worklist of items that still "
    "need manual testing, and a Word report plus Excel summary in a fixed template."
)
AWESOME_ZH = (
    "导入公众号或生活号隐私政策，输出 97 项检测项的逐项结论、仍需人工实测的待办清单，"
    "以及格式固定的 Word 报告与 Excel 汇总表。"
)


def owner_from_remote():
    try:
        url = subprocess.check_output(
            ["git", "remote", "get-url", "origin"], cwd=ROOT, stderr=subprocess.DEVNULL
        ).decode().strip()
    except Exception:
        return None
    m = re.search(r"github\.com[:/]+([^/]+)/", url)
    return m.group(1) if m else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--owner", help="GitHub 账号（不传则从 git remote origin 推断）")
    ap.add_argument("--repo", default="Privacy-Policy-Checker",
                    help="GitHub 仓库名（默认 Privacy-Policy-Checker）")
    args = ap.parse_args()

    pkg = json.load(open(PKG, encoding="utf-8"))
    repo = args.repo or pkg.get("name")
    owner = args.owner or owner_from_remote()
    if not owner or owner == "OWNER":
        print("[!] 没能确定 GitHub 账号，请显式传 --owner <账号>", file=sys.stderr)
        return 2

    slug = f"{owner}/{repo}"
    pkg["homepage"] = f"https://github.com/{slug}#readme"
    pkg["repository"] = {"type": "git", "url": f"git+https://github.com/{slug}.git"}
    json.dump(pkg, open(PKG, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    open(PKG, "a", encoding="utf-8").write("\n")

    if os.path.exists(ENTRY):
        entry = json.load(open(ENTRY, encoding="utf-8"))
        entry["author"] = owner
        entry["repo"] = f"https://github.com/{slug}"
        json.dump(entry, open(ENTRY, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
        open(ENTRY, "a", encoding="utf-8").write("\n")

    # awesome-dsh-plugin 条目：拷到该仓库的 data/plugins/<owner>__<repo>.yml
    yml = (
        f"url: https://github.com/{slug}\n"
        f"name: {slug}\n"
        f"category: {AWESOME_CATEGORY}\n"
        "description:\n"
        f"  en: '{AWESOME_EN}'\n"
        f"  zh: '{AWESOME_ZH}'\n"
        f"icon: https://raw.githubusercontent.com/{slug}/main/assets/icon-180.png\n"
    )
    with open(AWESOME, "w", encoding="utf-8") as fh:
        fh.write(yml)

    print(f"[OK] 已写入仓库地址：https://github.com/{slug}")
    print("     package.json  homepage / repository.url")
    print("     community-entry.json  author / repo")
    print("     awesome-entry.yml  新建（拷到 awesome-dsh-plugin 的 data/plugins/<owner>__<repo>.yml）")
    print()
    print("下一步：")
    print(f"  git remote add origin https://github.com/{slug}.git")
    print("  git push -u origin main")
    return 0


if __name__ == "__main__":
    sys.exit(main())
