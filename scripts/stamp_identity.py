#!/usr/bin/env python3
"""把一份副本的「插件身份」统一成指定名字，并校验四处是否同名。

DSH 的 client-modules 用「Loader 行名」去找包清单（nearestPackage 只接受
name === 行名 的 package.json），行 id 又等于包名（graphRow）。所以下面四处
必须同名，否则客户端半会**静默不合成**：侧栏没有入口、main 槽没有页面，
而 Host 半（health / tools）照常工作，日志里没有任何报错。

    package.json  ->  "name"
    cordis.patch.yml -> 行 "- id:" / "name:"
    client.js     ->  window.__ModuleLoader__.load({ id: "..." })
    index.js      ->  const PLUGIN_NAME = "..."

用法（同步完两份副本之后跑）：

    python3 scripts/stamp_identity.py <目录> <名字>          改写身份 + 校验
    python3 scripts/stamp_identity.py <目录> --check [名字]   只校验，不写文件

    # dist -> 运行时（运行时必须是 dsh-privacy-compliance，profile 的 bundles
    # 和 link: 依赖都用后者）
    python3 dsh-privacy-compliance/scripts/stamp_identity.py dsh-privacy-compliance dsh-privacy-compliance

    # 反向同步时给发布包盖回发布名
    python3 dist/dsh-privacy-compliance/scripts/stamp_identity.py dist/dsh-privacy-compliance privacy-policy-checker

    # 发布前自查（不给名字只要求四处同名）
    python3 dist/dsh-privacy-compliance/scripts/stamp_identity.py dist/dsh-privacy-compliance --check

只改身份字符串，不动其余内容；改完会重新校验，校验不过以非零码退出。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

PKG_RE = re.compile(r'^(\s*"name"\s*:\s*")([^"]+)(")', re.M)
ROW_ID_RE = re.compile(r"^(\s*- id:\s*)(\S+)(\s*)$", re.M)
ROW_NAME_RE = re.compile(r"^(\s*name:\s*)(\S+)(\s*)$", re.M)
CLIENT_ID_RE = re.compile(r'(__ModuleLoader__\.load\(\{\s*id:\s*")([^"]+)(")')
PLUGIN_NAME_RE = re.compile(r'(const PLUGIN_NAME = ")([^"]+)(")')


def _sub_once(path: Path, pattern: re.Pattern[str], name: str, what: str) -> None:
    text = path.read_text(encoding="utf-8")
    new_text, count = pattern.subn(lambda m: m.group(1) + name + m.group(3), text, count=1)
    if count != 1:
        raise SystemExit(f"stamp_identity: {path} 里找不到 {what}（改了文件结构？请人工核对）")
    if new_text != text:
        path.write_text(new_text, encoding="utf-8")
        print(f"  改写 {path.name:18} {what}")


def _read(path: Path, pattern: re.Pattern[str], what: str) -> str:
    m = pattern.search(path.read_text(encoding="utf-8"))
    if m is None:
        raise SystemExit(f"stamp_identity: {path} 里找不到 {what}（改了文件结构？请人工核对）")
    return m.group(2)


def _identities(root: Path) -> dict[str, str]:
    return {
        "package.json name": _read(root / "package.json", PKG_RE, '"name"'),
        "patch 行 id": _read(root / "cordis.patch.yml", ROW_ID_RE, "行 id"),
        "patch 行 name": _read(root / "cordis.patch.yml", ROW_NAME_RE, "行 name"),
        "client.js 模块 id": _read(root / "client.js", CLIENT_ID_RE, "模块 id"),
        "index.js PLUGIN_NAME": _read(root / "index.js", PLUGIN_NAME_RE, "PLUGIN_NAME"),
    }


def main(argv: list[str]) -> int:
    # stamp_identity.py <目录> <名字>            改写 + 校验
    # stamp_identity.py <目录> --check [名字]     只校验，不写文件
    if len(argv) == 3 and argv[2] != "--check":
        check_only, name = False, argv[2]
    elif len(argv) in (3, 4) and argv[2] == "--check":
        check_only, name = True, (argv[3] if len(argv) == 4 else None)
    else:
        print(__doc__)
        return 2
    root = Path(argv[1]).resolve()
    if not (root / "package.json").is_file():
        raise SystemExit(f"stamp_identity: {root} 下没有 package.json")

    if check_only:
        print(f"stamp_identity: 检查 {root}" + (f"（要求 {name}）" if name else ""))
    else:
        if not re.fullmatch(r"[A-Za-z0-9._@-]+", name):
            print(f"stamp_identity: 非法插件身份名：{name}", file=sys.stderr)
            return 2
        print(f"stamp_identity: {root} -> {name}")
        _sub_once(root / "package.json", PKG_RE, name, '"name"')
        _sub_once(root / "cordis.patch.yml", ROW_ID_RE, name, "行 id")
        _sub_once(root / "cordis.patch.yml", ROW_NAME_RE, name, "行 name")
        _sub_once(root / "client.js", CLIENT_ID_RE, name, "模块 id")
        _sub_once(root / "index.js", PLUGIN_NAME_RE, name, "PLUGIN_NAME")

    found = _identities(root)
    # 不给名字时只要求「四处同名」；给了名字就要求都等于它。
    expected = name if name is not None else next(iter(found.values()))
    bad = {k: v for k, v in found.items() if v != expected}
    for k, v in found.items():
        print(f"  {k:22} = {v}{'' if v == expected else '   <-- 不一致'}")
    if bad:
        print(f"stamp_identity: 身份不一致：{bad}", file=sys.stderr)
        return 1
    print("stamp_identity: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
