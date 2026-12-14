#!/usr/bin/env python3
"""发布前自检：真正要发布的那一份（通常是 dist/）能不能进 npm pack。

三步任一不过就以非零码退出：

  [1] 插件身份一致（package.json / cordis.patch.yml / client.js / index.js 同名）
      —— 不同名会让 DSH 的客户端面板静默消失，Host 半却照常工作。
  [2] npm pack 文件清单里不得出现本机私有数据
      （data/redact_private.json、data/learned/、out/、.pc-work/）。
      —— 光扫工作树不够：files 数组里的目录通配会把 .gitignore 的文件照样打包。
  [3] 把 tarball 真的解出来，对**发布物**本身跑敏感串扫描。
      —— 工作树通过了不代表 tarball 干净（本机豁免、out/ 跳过都会造成假绿）。

用法：
    python3 scripts/check_release.py [--dir <包目录>]    # 默认脚本所在仓库

需要先装 npm；本脚本不修改包内容，只在临时目录打包解包。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# 任何一份出现在 tarball 里都算事故：这些是客户材料或本机痕迹。
FORBIDDEN = (
    "data/redact_private.json",
    "data/learned/",
    "out/",
    ".pc-work/",
)


def _step(msg):
    print("\n" + msg, flush=True)


def main(argv):
    if "--dir" in argv:
        root = os.path.abspath(argv[argv.index("--dir") + 1])
    else:
        root = ROOT
    py = sys.executable
    failures = []

    _step("[1/3] 插件身份一致性")
    stamp = os.path.join(root, "scripts", "stamp_identity.py")
    if not os.path.exists(stamp):
        print(f"  找不到 {stamp}", file=sys.stderr)
        return 2
    rc = subprocess.call([py, stamp, root, "--check"])
    if rc:
        failures.append("插件身份不一致")

    _step("[2/3] tarball 文件清单")
    npm = shutil.which("npm")
    if npm is None:
        print("  本机没有 npm，跳过后续打包校验", file=sys.stderr)
        failures.append("无法用 npm 校验发布物")
    else:
        tmp = tempfile.mkdtemp(prefix="pc-release-")
        try:
            out = subprocess.check_output(
                [npm, "pack", "--dry-run", "--json"], cwd=root,
                stderr=subprocess.DEVNULL,
            )
            pkgs = json.loads(out)
            pkgs = pkgs if isinstance(pkgs, list) else [pkgs]
            names = [f["path"] for p in pkgs for f in p.get("files", [])]
            bad = sorted({n for n in names if any(n.startswith(x) for x in FORBIDDEN)})
            print(f"  {len(names)} 个文件")
            if bad:
                print("  [FAIL] 私有数据被打进包：", bad, file=sys.stderr)
                failures.append("tarball 含私有数据")
            else:
                print("  名单里没有任何私有数据")

            _step("[3/3] 解包后扫描发布物")
            if not bad:
                subprocess.check_output(
                    [npm, "pack", "--pack-destination", tmp],
                    cwd=root, stderr=subprocess.DEVNULL,
                )
                tgz = os.path.join(tmp, os.listdir(tmp)[0])
                dest = os.path.join(tmp, "unpacked")
                with tarfile.open(tgz) as tf:
                    try:
                        tf.extractall(dest, filter="data")
                    except TypeError:  # Python <3.11.4 / 3.12 才有 filter 参数
                        tf.extractall(dest)
                pkg_root = os.path.join(dest, "package")
                rc = subprocess.call([py, os.path.join(root, "scripts", "scan_sensitive.py"), pkg_root])
                if rc:
                    failures.append("发布物里有敏感串")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    _step("结论")
    if failures:
        for f in failures:
            print(f"  [FAIL] {f}", file=sys.stderr)
        print("  这份不能直接发布。先修上面这几条。", file=sys.stderr)
        return 1
    print(f"  通过：{root} 可以打包发布（身份自洽 + tarball 无私有数据 + 无敏感串）。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
