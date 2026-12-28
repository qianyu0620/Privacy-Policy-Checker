#!/usr/bin/env python3
"""将唯一主仓库同步到 DSH 运行时插件目录（零漂移软链垫片）。

为什么保留 runtime 垫片
----------------------
DSH desktop profile 的 `package.json` 以 `link:` 方式指向运行时目录
`dsh-privacy-compliance`，且要求以下四处字符串完全等于 Loader 行名
（`dsh-privacy-compliance`），而公开发布仓库使用发布名
（`privacy-policy-checker`）：

    package.json     -> "name"
    cordis.patch.yml -> 行 "- id:" / "name:"
    client.js        -> window.__ModuleLoader__.load({ id: "..." })
    index.js         -> const PLUGIN_NAME = "..."

做法：
  1. 其余所有代码、规则、模板、前端静态资源、脚本与文档全部用**相对软链**
     指向本仓库，改一次立即生效，不再存在双副本漂移；
  2. 上述 4 个身份绑定文件以真实文件复制（`index.js` 必须是真实文件，确保
     `import.meta.url` 解析到运行时目录），并由 `stamp_identity.py` 统一盖章校验。

用法：
    python3 scripts/sync_runtime.py
    python3 scripts/sync_runtime.py --runtime ../dsh-privacy-compliance --name dsh-privacy-compliance
    python3 scripts/sync_runtime.py --check
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
STAMP_SCRIPT = REPO_ROOT / "scripts" / "stamp_identity.py"

IDENTITY_FILES = (
    "package.json",
    "cordis.patch.yml",
    "client.js",
    "index.js",
)

SHARED_ENTRIES = (
    "privacy_compliance",
    "beta_package_analysis",
    "webui",
    "data",
    "templates",
    "scripts",
    "skill",
    "locale",
    "assets",
    "examples",
    "tests",
    "launcher.py",
    "start.sh",
    "start.bat",
    "启动工作台.command",
    "requirements.txt",
    "icon.svg",
    "README.md",
    "PRIVACY.md",
    "PUBLISH.md",
    "LICENSE",
    "screenshots.json",
    ".gitignore",
    ".npmignore",
    "community-entry.json",
    "awesome-entry.yml",
)


def _run_stamp(target_dir: Path, name: str, check_only: bool = False) -> None:
    cmd = [sys.executable, str(STAMP_SCRIPT), str(target_dir)]
    if check_only:
        cmd.extend(["--check", name])
    else:
        cmd.append(name)
    rc = subprocess.call(cmd)
    if rc != 0:
        raise SystemExit(rc)


def _remove_entry(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def _is_expected_symlink(link: Path, target: Path, runtime_dir: Path) -> bool:
    if not link.is_symlink():
        return False
    expected = os.path.relpath(target, runtime_dir)
    return os.readlink(link) == expected


def sync(runtime_dir: Path, runtime_name: str, repo_name: str, check_only: bool = False) -> int:
    if runtime_dir.resolve() == REPO_ROOT.resolve():
        raise SystemExit("sync_runtime: 运行时目录不能与主仓库相同")

    print(f"sync_runtime: 校验主仓库身份 ({repo_name})")
    _run_stamp(REPO_ROOT, repo_name, check_only=True)

    if check_only:
        if not runtime_dir.is_dir():
            print(f"sync_runtime: 运行时目录不存在：{runtime_dir}", file=sys.stderr)
            return 1
        bad = []
        for name in SHARED_ENTRIES:
            src = REPO_ROOT / name
            dst = runtime_dir / name
            if not src.exists():
                continue
            if not _is_expected_symlink(dst, src, runtime_dir):
                bad.append(f"非预期软链：{name}")
        for name in IDENTITY_FILES:
            dst = runtime_dir / name
            if not dst.is_file() or dst.is_symlink():
                bad.append(f"身份文件缺失或不是真实文件：{name}")
        if bad:
            for item in bad:
                print(f"  [FAIL] {item}", file=sys.stderr)
            return 1
        _run_stamp(runtime_dir, runtime_name, check_only=True)
        print("sync_runtime: CHECK OK")
        return 0

    runtime_dir.mkdir(parents=True, exist_ok=True)
    print(f"sync_runtime: {REPO_ROOT} -> {runtime_dir} (identity={runtime_name})")

    # 1) 共享目录与文件改为相对软链
    for name in SHARED_ENTRIES:
        src = REPO_ROOT / name
        dst = runtime_dir / name
        if not src.exists():
            if dst.is_symlink() or dst.exists():
                _remove_entry(dst)
            continue
        rel = os.path.relpath(src, runtime_dir)
        if dst.is_symlink() and os.readlink(dst) == rel:
            continue
        if dst.exists() or dst.is_symlink():
            _remove_entry(dst)
        os.symlink(rel, dst)
        print(f"  软链 {name} -> {rel}")

    # 2) 4 个身份绑定文件以真实文件复制，再统一盖章
    for name in IDENTITY_FILES:
        src = REPO_ROOT / name
        dst = runtime_dir / name
        if dst.is_symlink():
            dst.unlink()
        shutil.copy2(src, dst)
        print(f"  复制 {name}")

    # 3) 盖章并校验运行时身份
    _run_stamp(runtime_dir, runtime_name, check_only=False)
    print("sync_runtime: OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="将主仓库同步为 DSH 运行时软链垫片")
    ap.add_argument("--runtime", default="", help="运行时插件目录（默认 ../dsh-privacy-compliance）")
    ap.add_argument("--name", default="dsh-privacy-compliance", help="运行时 DSH 插件身份名")
    ap.add_argument("--repo-name", default="privacy-policy-checker", help="主仓库发布名")
    ap.add_argument("--check", action="store_true", help="只检查不修改")
    args = ap.parse_args(argv)

    runtime_dir = Path(args.runtime).resolve() if args.runtime else (REPO_ROOT.parent / "dsh-privacy-compliance").resolve()
    return sync(runtime_dir, args.name, args.repo_name, check_only=args.check)


if __name__ == "__main__":
    raise SystemExit(main())
