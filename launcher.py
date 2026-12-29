# -*- coding: utf-8 -*-
"""一键启动器：自动找 Python、装缺的依赖、拉起本地 Web 工作台。

为什么需要它
------------
直接给用户 `python webui/server.py` 是能跑的，但三个坑会把人挡在门外：
1. 报 `ModuleNotFoundError: docx` —— 缺 python-docx，生成 Word 时才炸，前面白跑一遍；
2. Windows 上 `python` 可能是 Microsoft Store 的占位程序，或者 PATH 里根本没有；
3. 浏览器没自动打开，用户以为没起来。

所以启动器先自检依赖、缺了就 pip 装（装不上给明确指引而不是给 traceback），
再选一个空闲端口起服务、自动开浏览器。

用法
----
    python launcher.py            # 正常启动
    python launcher.py --port 9000
    python launcher.py --no-browser
    python launcher.py --check     # 只做环境自检，不起服务
"""
import argparse
import os
import platform
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

REQUIRED = [
    ("docx", "python-docx", "生成 Word 报告"),
    ("openpyxl", "openpyxl", "生成 Excel 汇总表"),
    ("lxml", "lxml", "解析/写入 Word 的 XML"),
]

PY_MIN = (3, 8)


def say(msg=""):
    print(msg, flush=True)


def check_python():
    if sys.version_info < PY_MIN:
        say("需要 Python %d.%d 或更高版本，当前是 %s" % (PY_MIN[0], PY_MIN[1],
                                                    platform.python_version()))
        say("去 https://www.python.org/downloads/ 下载安装，安装时勾选 Add Python to PATH。")
        return False
    return True


def missing_packages():
    import importlib
    out = []
    for mod, pkg, why in REQUIRED:
        try:
            importlib.import_module(mod)
        except Exception:
            out.append((pkg, why))
    return out


def pip_install(pkgs):
    say("正在安装缺少的依赖：%s" % ", ".join(pkgs))
    cmd = [sys.executable, "-m", "pip", "install", "--disable-pip-version-check"] + pkgs
    try:
        code = subprocess.call(cmd)
    except Exception as exc:
        say("调用 pip 失败：%s" % exc)
        return False
    if code != 0:
        say("")
        say("自动安装失败。请手动执行：")
        say("    %s -m pip install %s" % (sys.executable, " ".join(pkgs)))
        say("国内网络慢的话加镜像：")
        say("    %s -m pip install -i https://pypi.tuna.tsinghua.edu.cn/simple %s"
            % (sys.executable, " ".join(pkgs)))
        return False
    return True


def run_check():
    say("Python  %s  (%s)" % (platform.python_version(), sys.executable))
    say("系统    %s %s" % (platform.system(), platform.release()))
    say("目录    %s" % HERE)
    miss = missing_packages()
    if miss:
        say("缺少  %s" % ", ".join(pkg for pkg, _ in miss))
        return False
    say("依赖    齐全（python-docx / openpyxl / lxml）")
    platforms = ("weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios")
    try:
        sys.path.insert(0, HERE)
        from privacy_compliance import engine
        from privacy_compliance.docx_writer import template_paths
        for plat in platforms:
            rules = engine.load_rules(plat)
            say("规则库  %s：%d 项（%d 项带判定逻辑）"
                % (plat, len(rules), sum(1 for r in rules if r.checks)))
    except Exception as exc:
        say("规则库  加载失败：%s" % exc)
        return False
    seen_tpl = []
    for plat in platforms:
        for p in template_paths(plat):
            if p not in seen_tpl:
                seen_tpl.append(p)
    all_ok = True
    for p in seen_tpl:
        exists = os.path.exists(p)
        if not exists:
            all_ok = False
        say("模板    %s  %s" % ("OK  " if exists else "缺失", os.path.basename(p)))
    return all_ok


def main(argv=None):
    ap = argparse.ArgumentParser(prog="launcher", description="隐私合规检测工作台启动器")
    ap.add_argument("--port", type=int, default=8765, help="监听端口，默认 8765，被占用会自动往后找")
    ap.add_argument("--out", default="", help="导出目录，默认 ~/.privacy-compliance/out")
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    ap.add_argument("--check", action="store_true", help="只做环境自检")
    ap.add_argument("--set-key", metavar="KEY", default="",
                    help="已废弃：为避免密钥落入仓库目录，请在浏览器工作台「AI 语义研判」中填写 API Key")
    args = ap.parse_args(argv)

    say("")
    say("  隐私合规检测工作台 · 本地版")
    say("  " + "─" * 52)

    if not check_python():
        return 2

    miss = missing_packages()
    if miss:
        say("缺少依赖：%s（用于%s）" % (", ".join(p for p, _ in miss),
                                   "、".join(w for _, w in miss)))
        if not pip_install([p for p, _ in miss]):
            return 3
        miss = missing_packages()
        if miss:
            say("仍然缺少：%s" % ", ".join(p for p, _ in miss))
            return 3
        say("依赖安装完成。")
        say("")

    if args.check:
        ok = run_check()
        say("")
        say("自检结果：%s" % ("通过" if ok else "有问题"))
        return 0 if ok else 1

    if args.set_key:
        say("提示：为避免密钥落入仓库目录，已不再写入 webui/model.json；请在浏览器工作台「AI 语义研判」中填写 API Key（仅保存在当前浏览器 localStorage）。")
        say("")

    # 起服务：直接把参数转给 webui/server.py，保持单一实现
    cmd = [sys.executable, os.path.join(HERE, "webui", "server.py"),
           "--port", str(args.port)]
    if args.out:
        cmd += ["--out", args.out]
    if args.no_browser:
        cmd += ["--no-browser"]
    proc = None
    try:
        proc = subprocess.Popen(cmd)
        return proc.wait()
    except KeyboardInterrupt:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return 0


if __name__ == "__main__":
    sys.exit(main())
