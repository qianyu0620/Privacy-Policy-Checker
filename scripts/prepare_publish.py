#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""发布前准备：把 GitHub 账号填进 package.json / community-entry.json / awesome-entry.yml。

用法：
    python3 scripts/prepare_publish.py --owner <你的GitHub账号> [--repo Privacy-Policy-Checker]

不传 --owner 时会尝试从 `git remote get-url origin` 里解析账号。

写完会用 stamp_identity.py 校验四处身份字符串是否仍然一致 ——
本脚本要改写 package.json，而 dsh.client 的行名必须等于包名，
名字被改坏会让整个客户端面板静默消失（见 skill/SKILL.md「项目位置」）。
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
# 措辞要覆盖全部平台口径，别退回只说公众号的旧版。
AWESOME_CATEGORY = "security"
AWESOME_EN = (
    "Import a privacy policy for a WeChat service or official account, an Alipay "
    "lifestyle account, a mini program, a HarmonyOS service or a mobile app, and get "
    "a per-item compliance assessment (97 items for accounts, 182-184 for the others) "
    "plus a worklist of the items only manual operation or traffic capture can settle, "
    "then export a Word report and an Excel summary in a fixed template."
)
AWESOME_ZH = (
    "导入微信服务号/公众号、支付宝生活号、小程序、鸿蒙元服务或 APP 的隐私政策，"
    "逐项给出「符合/不符合/待核实」（号类 97 项，小程序·鸿蒙 182 项，APP 184 项），"
    "把只能靠人工操作或抓包定案的项列成待办，并导出格式固定的 Word 检测报告与 Excel 汇总表。"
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

    # 身份自检：本脚本改写过 package.json，顺带确认四处身份仍然同名。
    stamp = os.path.join(ROOT, "scripts", "stamp_identity.py")
    if os.path.exists(stamp):
        rc = subprocess.call([sys.executable, stamp, ROOT, "--check"])
        if rc != 0:
            print(
                "[!] 插件身份不一致 —— dsh.client 的行名必须等于包名，"
                "否则整个客户端面板会静默消失。\n"
                f"    修复：python3 scripts/stamp_identity.py . <正确的名字>",
                file=sys.stderr,
            )
            return rc
        print()

    print("下一步：")
    print(f"  git remote add origin https://github.com/{slug}.git")
    print("  git push -u origin main")
    return 0


if __name__ == "__main__":
    sys.exit(main())
