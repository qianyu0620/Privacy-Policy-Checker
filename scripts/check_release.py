#!/usr/bin/env python3
"""发布前自检：真正要发布的那一份（通常是 dist/）能不能进 npm pack。

五步，前四步任一不过就以非零码退出：

  [1] 插件身份一致（package.json / cordis.patch.yml / client.js / index.js 同名）
      —— 不同名会让 DSH 的客户端面板静默消失，Host 半却照常工作。
  [2] npm pack 文件清单里不得出现本机私有数据
      （data/redact_private.json、data/learned/、out/、.pc-work/）。
      —— 光扫工作树不够：files 数组里的目录通配会把 .gitignore 的文件照样打包。
  [3] 把 tarball 真的解出来，对**发布物**本身跑敏感串扫描。
      —— 工作树通过了不代表 tarball 干净（本机豁免、out/ 跳过都会造成假绿）。
  [4] 对 **HEAD 的跟踪文件**再跑一遍敏感串扫描。
      —— 只看包会漏：tests/、skill/ 这类目录不在 files 白名单里，永远不进包，
         却会被提交、被公开。客户路径就是这样漏出去的（v2.0.1-beta 的
         tests/test_rule_accuracy.py 硬编码了两份真实报告路径）。
  [5] 扫**全部 git 历史**里的 blob，只告警不阻断。
      —— 老提交早就公开了，改写历史是另一件事；这里只负责让你知道还剩什么。

用法：
    python3 scripts/check_release.py [--dir <包目录>]    # 默认脚本所在仓库

需要先装 npm；[4]/[5] 需要该目录是 git 仓库（不是则跳过并说明）。
本脚本不修改包内容，只在临时目录打包解包。
"""
from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# 复用敏感串扫描器的模式表与豁免规则，避免两处各写一份而慢慢走偏。
sys.path.insert(0, HERE)
import scan_sensitive as ss  # noqa: E402

# 任何一份出现在 tarball 里都算事故：这些是客户材料或本机痕迹。
FORBIDDEN = (
    "data/redact_private.json",
    "data/learned/",
    "webui/model.json",
    "out/",
    ".pc-work/",
)

# 发布包必须包含的关键模块与资源，防止 package.json 的 files 白名单漏配。
REQUIRED_ENTRIES = (
    "index.js",
    "client.js",
    "cordis.patch.yml",
    "privacy_compliance/",
    "beta_package_analysis/",
    "webui/server.py",
    "webui/static/index.html",
    "webui/static/app.js",
    "webui/static/chrome.js",
    "webui/static/style.css",
    "scripts/privacy_cli.py",
    "data/artifact/sdk_fingerprints.json",
    "data/items_app.json",
    "data/items_gzghao.json",
    "data/items_harmony.json",
    "data/items_ios.json",
    "data/items_miniapp.json",
    "data/items_weixin.json",
    "data/items_zhifubao.json",
    "data/rules/overlay_app.json",
    "data/rules/overlay_gzghao.json",
    "data/rules/overlay_harmony.json",
    "data/rules/overlay_ios.json",
    "data/rules/overlay_miniapp.json",
    "data/rules/overlay_weixin.json",
    "data/rules/overlay_zhifubao.json",
    "PRIVACY.md",
    "templates/",
)


def _step(msg):
    print("\n" + msg, flush=True)


def _git(root, *args, **kw):
    return subprocess.check_output(["git", "-C", root] + list(args), **kw)


def _is_git(root):
    try:
        out = _git(root, "rev-parse", "--is-inside-work-tree",
                   stderr=subprocess.DEVNULL)
        return out.decode().strip() == "true"
    except Exception:
        return False


def _scan_head_tree(root, py):
    """把 HEAD 的跟踪文件解到临时目录，再跑一遍敏感串扫描。

    tarball 干净不代表仓库干净：tests/、skill/ 这类目录不在 files 白名单里，
    永远不会进包，却会被提交、被公开——发布门以前只看包，所以漏了。
    """
    tmp = tempfile.mkdtemp(prefix="pc-head-")
    try:
        tar = os.path.join(tmp, "head.tar")
        with open(tar, "wb") as fh:
            subprocess.check_call(
                ["git", "-C", root, "archive", "--format=tar", "HEAD"], stdout=fh)
        dest = os.path.join(tmp, "tree")
        os.makedirs(dest)
        with tarfile.open(tar) as tf:
            try:
                tf.extractall(dest, filter="data")
            except TypeError:  # Python <3.11.4 / 3.12 才有 filter 参数
                tf.extractall(dest)
        return subprocess.call(
            [py, os.path.join(root, "scripts", "scan_sensitive.py"), dest])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _scan_history(root):
    """扫所有 ref 可达的 blob，返回 [(path, pattern, [commit...])]。只读。

    每个 blob 只读一次（按 oid 去重），Office 文件照样解到内存里看 XML。
    """
    oid2paths = {}
    for line in _git(root, "rev-list", "--all", "--objects").decode().splitlines():
        parts = line.split(" ", 1)
        if len(parts) == 2 and parts[1]:
            oid2paths.setdefault(parts[0], set()).add(parts[1])
    if not oid2paths:
        return []
    chk = subprocess.run(
        ["git", "-C", root, "cat-file", "--batch-check"],
        input="\n".join(oid2paths).encode(), capture_output=True, check=True,
    ).stdout.decode()
    blobs = []
    for line in chk.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "blob":
            blobs.append(parts[0])
    if not blobs:
        return []
    buf = subprocess.run(
        ["git", "-C", root, "cat-file", "--batch"],
        input="\n".join(blobs).encode(), capture_output=True, check=True,
    ).stdout

    found = {}
    pos = 0
    for oid in blobs:
        nl = buf.index(b"\n", pos)
        size = int(buf[pos:nl].decode().split()[2])
        pos = nl + 1
        data = buf[pos:pos + size]
        pos += size + 1
        for path in sorted(oid2paths[oid]):
            if any(path == d or path.startswith(d + "/") for d in ss.SKIP_DIRS):
                continue
            if path in ss.EXEMPT_FILES:
                continue
            texts = []
            if data[:2] == b"PK":
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as zf:
                        for member in zf.namelist():
                            if member.endswith(".xml") or member.endswith(".rels"):
                                texts.append(ss.decode_text_bytes(zf.read(member)))
                except Exception:
                    pass
            elif (os.path.splitext(path)[1].lower() in ss.TEXT_EXT
                  or os.path.basename(path) in ss.TEXT_NAMES):
                texts.append(ss.decode_text_bytes(data))
            for text in texts:
                for pat in ss.PATTERNS:
                    if pat in text:
                        found.setdefault((path, pat), set()).add(oid)
                for rx, name in ss.SECRET_REGEXES:
                    if rx.search(text):
                        found.setdefault((path, name), set()).add(oid)

    out = []
    for (path, pat), oids in sorted(found.items()):
        commits = set()
        for oid in sorted(oids):
            try:
                log = _git(root, "log", "--all", "--oneline", "-n", "3",
                           "--find-object=" + oid).decode()
            except Exception:  # 老版本 git 没有 --find-object
                log = ""
            commits.update(ln.split(" ", 1)[0] for ln in log.splitlines() if ln)
        out.append((path, pat, sorted(commits)[:5]))
    return out


def main(argv):
    root = ROOT
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--dir":
            if i + 1 >= len(argv) or not argv[i + 1]:
                print("用法错误：--dir 后必须提供目录路径", file=sys.stderr)
                return 2
            root = os.path.abspath(argv[i + 1])
            i += 2
            continue
        if arg.startswith("--dir="):
            val = arg[len("--dir="):]
            if not val:
                print("用法错误：--dir= 后必须提供目录路径", file=sys.stderr)
                return 2
            root = os.path.abspath(val)
            i += 1
            continue
        i += 1
    py = sys.executable
    failures = []
    warnings = []

    _step("[1/5] 插件身份一致性")
    stamp = os.path.join(root, "scripts", "stamp_identity.py")
    if not os.path.exists(stamp):
        print(f"  找不到 {stamp}", file=sys.stderr)
        return 2
    rc = subprocess.call([py, stamp, root, "--check"])
    if rc:
        failures.append("插件身份不一致")

    _step("[2/5] tarball 文件清单")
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
            bad = sorted({
                n for n in names
                if any(n.startswith(x) for x in FORBIDDEN)
                or "__pycache__/" in n
                or "__tests__/" in n
                or n.startswith("scripts/test_")
                or n.endswith((".pyc", ".pyo", ".DS_Store"))
            })
            missing = [
                req for req in REQUIRED_ENTRIES
                if not any(n == req or n.startswith(req) for n in names)
            ]
            print(f"  {len(names)} 个文件")
            if bad:
                print("  [FAIL] 私有数据被打进包：", bad, file=sys.stderr)
                failures.append("tarball 含私有数据")
            else:
                print("  名单里没有任何私有数据")
            if missing:
                print("  [FAIL] 必备文件/目录缺失：", missing, file=sys.stderr)
                failures.append("tarball 缺失必备模块或资源")
            else:
                print("  必备模块与静态资源齐全")

            _step("[3/5] 解包后扫描发布物")
            if not bad and not missing:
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
                rc = subprocess.call([
                    py, os.path.join(root, "scripts", "scan_sensitive.py"),
                    "--include-bytecode", pkg_root,
                ])
                if rc:
                    failures.append("发布物里有敏感串")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    _step("[4/5] HEAD 树与工作树（会被提交的内容）")
    rc_wt = subprocess.call([py, os.path.join(root, "scripts", "scan_sensitive.py"), root])
    if rc_wt:
        failures.append("工作树里有敏感串")
    if not _is_git(root):
        print("  [SKIP] 不是 git 仓库，无法校验 HEAD 树")
        warnings.append("未校验 HEAD 树（非 git 仓库）")
    else:
        rc = _scan_head_tree(root, py)
        if rc:
            failures.append("HEAD 树里有敏感串")
        else:
            print("  HEAD 的跟踪文件里没有敏感串")

    _step("[5/5] git 历史（只告警，不阻断）")
    if not _is_git(root):
        print("  [SKIP] 不是 git 仓库")
    else:
        hist = _scan_history(root)
        if not hist:
            print("  历史里没有敏感串")
        else:
            print("  [WARN] 历史提交里有 %d 处敏感串（老提交早已公开，"
                  "改写历史是另一件事）：" % len(hist))
            for path, pat, commits in hist:
                print("    %-38s %-14s %s"
                      % (path, pat, " ".join(commits) or "?"))
            warnings.append("历史提交里有敏感串（%d 处）" % len(hist))

    _step("结论")
    for w in warnings:
        print("  [WARN] %s" % w)
    if failures:
        for f in failures:
            print(f"  [FAIL] {f}", file=sys.stderr)
        print("  这份不能直接发布。先修上面这几条。", file=sys.stderr)
        return 1
    print(f"  通过：{root} 可以打包发布（身份自洽 + tarball 无私有数据 "
          f"+ 发布物与 HEAD 树均无敏感串）。")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
