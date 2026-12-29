#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""敏感信息扫描：确认公开包里没有客户名、本机路径、公司标识。

用法：
    python3 scripts/scan_sensitive.py            # 扫当前仓库
    python3 scripts/scan_sensitive.py <目录>     # 扫指定目录

覆盖：
  * 所有文本文件（含 .js/.py/.md/.json/.yml/.txt）
  * .docx / .xlsx 内部每一个 XML 与 .rels 成员（会被解包读取）

退出码 0 = 没有命中；1 = 有命中。
"""
import os
import re
import sys
import zipfile

# 客户名 / 公司标识 / 本机痕迹 / 旧代号
PATTERNS = [
    "\u5e7f\u53d1",
    "\u0039\u0035\u0035\u0030\u0038",
    "\u56fd\u5bff",
    "\u0063\u0067\u0062\u0063\u0068\u0069\u006e\u0061",
    "\u5fae\u8425\u4e1a\u5385",
    "\u5fc5\u770b",
    "\u4fe1\u7528\u5361\u4e2d\u5fc3",
    "\u0033\u0036\u0030\u6570\u5b57\u79d1\u6280",
    "\u5546\u4e1a\u673a\u5bc6",
    "\u004e\u0053\u0046\u002d\u0054\u0052\u002d\u0047\u004d\u002d\u0030\u0032",
    "\u5434\u5b66\u4e1c",
    "\u0055\u0073\u0065\u0072\u0073\u002f\u006a\u0069\u006e\u0079\u0075\u0061\u006e",
    "\u516c\u53f8\u002f\u0033\u0036\u0030",
    "\u002f\u0055\u0073\u0065\u0072\u0073\u002f",
    "\u0067\u0066\u002d\u0070\u0072\u0069\u0076\u0061\u0063\u0079",
    "\u0067\u0066\u0070",
]
# 模式全部写成 \uXXXX 转义，避免扫描器把自己当成命中项。

# 豁免：脱敏词表必须列出禁用词本身，扫描器读到它不算泄漏。
# 判据 = 文件既定义了 _KNOWN_ORGS/_EXTRA_NAMES，又导出了 scrub()。
EXEMPT_FILES = {
    "privacy_compliance/redact.py",
    # 本机私有词表：它存在的意义就是把那些名字列全，而且 .gitignore 已排除，
    # 扫它只会天天报同一个假警，让人对真警麻木。
    "data/redact_private.json",
    "data/redact_private.example.json",
}


# out/ 是导出目录（.gitignore 已排除）：里面是按模板渲染的示例报告，
# 正文带示例客户名是设计使然，不会进仓库。
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".DS_Store", "out"}
TEXT_EXT = {
    ".js", ".py", ".md", ".json", ".yml", ".yaml", ".txt", ".csv",
    ".ts", ".sh", ".toml", ".html", ".htm", ".css", ".cjs", ".mjs",
    ".bat", ".command", ".svg", ".xml", ".rels", ".ini", ".cfg", ".conf", ".env",
}
TEXT_NAMES = {".gitignore", ".npmignore", "LICENSE", "Makefile", "Dockerfile"}


def decode_text_bytes(raw: bytes) -> str:
    if raw.startswith(b"\xff\xfe"):
        return raw[2:].decode("utf-16-le", "ignore")
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", "ignore")
    try:
        text = raw.decode("utf-8")
        return text[1:] if text.startswith("\ufeff") else text
    except UnicodeDecodeError:
        try:
            return raw.decode("gb18030")
        except Exception:
            return raw.decode("utf-8", "ignore")


def iter_files(root, include_bytecode=False):
    skip = SKIP_DIRS - {"__pycache__"} if include_bytecode else SKIP_DIRS
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        for name in filenames:
            if name == ".DS_Store":
                continue
            yield os.path.join(dirpath, name)


# 常见明文密钥形态正则（不写字面示例，防止扫描器自命中）
SECRET_REGEXES = [
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "api-key(sk-*)"),
    (re.compile(r"\bghp_[A-Za-z0-9]{30,}\b"), "github-pat(ghp_*)"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "github-pat"),
]


def scan_text(text, label, hits):
    for pat in PATTERNS:
        if pat in text:
            hits.append((label, pat))
    for rx, name in SECRET_REGEXES:
        if rx.search(text):
            hits.append((label, name))


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scan_file(path, base_root, hits, include_bytecode=False):
    rel = os.path.relpath(path, base_root).replace(os.sep, "/")
    rel_repo = os.path.relpath(path, REPO_ROOT).replace(os.sep, "/")
    if rel in EXEMPT_FILES or rel_repo in EXEMPT_FILES:
        return
    if path.lower().endswith((".docx", ".xlsx", ".pptx")):
        try:
            with zipfile.ZipFile(path) as zf:
                for member in zf.namelist():
                    if not (member.endswith(".xml") or member.endswith(".rels")):
                        continue
                    try:
                        data = zf.read(member).decode("utf-8", "ignore")
                    except Exception:
                        continue
                    scan_text(data, "%s!%s" % (rel, member), hits)
        except zipfile.BadZipFile:
            hits.append((rel, "corrupt-office-zip(BadZipFile)"))
        return
    base = os.path.basename(path)
    ext = os.path.splitext(path)[1].lower()
    if include_bytecode and ext in (".pyc", ".pyo"):
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except Exception:
            return
        seen_before = len(hits)
        scan_text(raw.decode("utf-8", "ignore"), rel, hits)
        # 避免 latin-1 与 utf-8 重复报同一条，但捕获 utf-8 忽略掉的字节模式
        utf8_pats = {p for _, p in hits[seen_before:]}
        tmp_hits = []
        scan_text(raw.decode("latin-1", "ignore"), rel, tmp_hits)
        for lbl, pat in tmp_hits:
            if pat not in utf8_pats:
                hits.append((lbl, pat))
        return
    if ext not in TEXT_EXT and base not in TEXT_NAMES:
        if ext != "":
            return
        try:
            if os.path.getsize(path) > 2 * 1024 * 1024:
                return
            with open(path, "rb") as fh:
                raw = fh.read()
        except Exception:
            return
        if b"\x00" in raw[:4096]:
            return
        scan_text(decode_text_bytes(raw), rel, hits)
        return
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except Exception:
        return
    scan_text(decode_text_bytes(raw), rel, hits)


def main():
    args = sys.argv[1:]
    include_bytecode = False
    raw_targets = []
    for a in args:
        if a == "--include-bytecode":
            include_bytecode = True
        else:
            raw_targets.append(a)
    if not raw_targets:
        raw_targets = ["."]
    hits = []
    scanned = 0
    for raw_t in raw_targets:
        target = os.path.abspath(raw_t)
        if not os.path.exists(target):
            print("[FAIL] 扫描路径不存在：%s" % target)
            return 2
        if os.path.isfile(target):
            scan_file(target, REPO_ROOT, hits, include_bytecode=include_bytecode)
            scanned += 1
        else:
            for path in iter_files(target, include_bytecode=include_bytecode):
                scan_file(path, target, hits, include_bytecode=include_bytecode)
                scanned += 1

    if hits:
        print("[FAIL] 发现 %d 处敏感串：" % len(hits))
        for label, pat in hits:
            print("  %-40s  %s" % (label, pat))
        return 1
    print("[PASS] 敏感串 0 命中（%d 个模式，扫描 %d 个文件/目标）"
          % (len(PATTERNS), scanned))
    return 0


if __name__ == "__main__":
    sys.exit(main())
