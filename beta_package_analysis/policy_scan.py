"""包内字节流里的「隐私政策痕迹」扫描。

为什么需要这一层
----------------
判定「App 有没有隐私政策」这件事，静态包里其实有硬证据：如果整个包的字符串
常量里连一处「隐私政策」字样、也没有任何指向 privacy 的 URL，那它大概率连
入口都没有——这不是「文本写得不好」，而是 5.1.1.1「App 无隐私政策」的直接
线索。反过来，找到了入口地址只说明**声明**存在，不能推出「可访问」「能打开」，
那仍然要人工点。

所以本模块只回答两件事：
  * 包里是否存在隐私政策入口（字符串/URL）；
  * 这些入口是 http 还是 https（明文入口本身就是 5.8.6.1 的风险线索）。

不做结论、不做语义判断，也不把「有入口」当成合规——入口点了打不开是常见的。

匹配口径
--------
DEX 里的字符串是 MUTF-8，中文以 UTF-8 字节出现，所以直接在字节流上搜 UTF-8
片段即可，不必解析 string_ids（解析要处理混淆与多 dex，成本高而收益为零）。
英文一律大小写不敏感；中文本来就是精确短语。

安全边界：只读、流式、不落盘、不执行包内代码，读取量由调用方的上限控制。
"""
from __future__ import annotations

import re
import zipfile
from typing import Dict, Iterable, List, Optional

from .limits import ZIP_ERRORS
from .safety import safe_name

# 中文短语按「精确子串」匹配，英文按小写子串匹配。
# 只放**专指短语**：`政策`/`协议`/`隐私` 这类泛词会把「隐私计算」「保密协议」全命中，
# 用在判断「有没有隐私政策入口」上会造出假阳性（宽松档踩过完全一样的坑）。
_POLICY_PHRASES = [
    "隐私政策", "隐私权政策", "隐私保护政策", "个人信息保护政策",
    "隐私政策摘要", "个人信息处理规则", "隐私协议", "隐私条款", "隐私声明",
    "私隐政策", "私隱政策", "隱私政策", "隱私權政策", "私隱聲明",
    "個人資料收集聲明", "個人資料保護政策",
]
_POLICY_PHRASES_ENC = [(ph, ph.encode("utf-8"), len(ph.encode("utf-8"))) for ph in _POLICY_PHRASES]

# 英文关键词：要求带 privacy 或 personal information，且必须像标题/链接片段
_EN_POLICY = re.compile(
    rb"(?:privacy[\s_-]?(?:policy|notice|statement|agreement|terms|clause|protocol)"
    rb"|personal[\s_-]?information[\s_-]?(?:protection|processing|policy))",
    re.I,
)

# 指向隐私页的 URL：域名/路径里带 privacy 才算，避免把普通隐私相关的图片路径算进来（排除 JS 引号/逗号/括号）
_URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#@!$&*+=%-]{6,200}", re.I)
_PRIVACY_IN_URL = re.compile(rb"privac|yinsi|personal[-_]?info", re.I)

_CHUNK = 4 * 1024 * 1024
_OVERLAP = 512
_MAX_SO_POLICY_FILE = 2 * 1024 * 1024
_MAX_SO_POLICY_TOTAL = 4 * 1024 * 1024


class _Acc:
    """累加器：跨块保留尾部，避免短语被切在块边界。"""

    def __init__(self, max_urls: int = 20):
        self.hits: Dict[str, int] = {}
        self.urls: List[str] = []
        self._seen_urls = set()
        self.max_urls = max_urls
        self.carry = b""

    def feed(self, buf: bytes) -> None:
        if not buf:
            return
        data = self.carry + buf if self.carry else buf
        # 尾部 _OVERLAP 字节留到下一块作重叠窗口，防止短语/URL 被切在块边界。
        if len(data) <= _OVERLAP:
            self.carry = data
            return
        limit = len(data) - _OVERLAP
        self._scan(data, limit=limit)
        self.carry = data[limit:]

    def flush(self) -> None:
        if self.carry:
            self._scan(self.carry, limit=None)
            self.carry = b""

    def merge_from(self, other: "_Acc") -> None:
        other.flush()
        for ph, cnt in other.hits.items():
            self.hits[ph] = self.hits.get(ph, 0) + cnt
        for u in other.urls:
            if len(self.urls) >= self.max_urls:
                break
            if u not in self._seen_urls:
                self._seen_urls.add(u)
                self.urls.append(u)

    def _scan(self, data: bytes, limit: Optional[int] = None) -> None:
        hits = self.hits
        if limit is None:
            for ph, b, _bl in _POLICY_PHRASES_ENC:
                n = data.count(b)
                if n:
                    hits[ph] = hits.get(ph, 0) + n
            endpos = len(data)
        else:
            for ph, b, bl in _POLICY_PHRASES_ENC:
                n = data.count(b, 0, limit + bl - 1)
                if n:
                    hits[ph] = hits.get(ph, 0) + n
            endpos = min(len(data), limit + 256)

        en_hits = sum(
            1 for m in _EN_POLICY.finditer(data, 0, endpos)
            if limit is None or m.start() < limit
        )
        if en_hits:
            hits["privacy policy (en)"] = hits.get("privacy policy (en)", 0) + en_hits

        if len(self.urls) < self.max_urls:
            for m in _URL.finditer(data, 0, endpos):
                if limit is not None and m.start() >= limit:
                    break
                u = m.group(0)
                if not _PRIVACY_IN_URL.search(u):
                    continue
                try:
                    text = u.decode("utf-8", "replace").rstrip(".,:")
                except Exception:
                    continue
                if text in self._seen_urls:
                    continue
                self._seen_urls.add(text)
                self.urls.append(text)
                if len(self.urls) >= self.max_urls:
                    break


def finalize_policy_acc(acc: _Acc, scanned: Optional[List[str]] = None, skipped: str = "") -> Dict[str, object]:
    """把 _Acc 累加结果汇总为统一的 policyEntry 字典。"""
    urls = acc.urls
    https = [u for u in urls if u.lower().startswith("https://")]
    http = [u for u in urls if u.lower().startswith("http://")]
    out: Dict[str, object] = {
        "hasEntry": bool(acc.hits) or bool(urls),
        "phrases": acc.hits,
        "urls": urls,
        "httpsUrls": https,
        "httpUrls": http,
        "plaintextEntry": bool(http) and not https,
    }
    if scanned is not None:
        out["scanned"] = scanned[:400]
        out["skipped"] = skipped
    return out


def scan_chunks(chunks: Iterable[bytes]) -> Dict[str, object]:
    """流式扫描，返回 {hasEntry, phrases, urls, httpsUrls, httpUrls}。"""
    acc = _Acc()
    for c in chunks:
        acc.feed(c)
    acc.flush()
    return finalize_policy_acc(acc)


def _entry_reader(zf: zipfile.ZipFile, names: List[str], max_bytes: int):
    """按条目顺序流式读出内容；单个条目超过预算就整体跳过并记账。"""
    budget = max_bytes
    for name in names:
        if budget <= 0:
            return
        try:
            info = zf.getinfo(name)
        except KeyError:
            continue
        if info.file_size > budget:
            continue
        try:
            with zf.open(info) as f:
                while True:
                    b = f.read(_CHUNK)
                    if not b:
                        break
                    budget -= len(b)
                    yield b
                    if budget <= 0:
                        return
        except ZIP_ERRORS:
            # 加密条目（有的加固壳会把 assets 加密）读不出来，跳过即可
            continue


# 值得扫的条目：dex 是字符串主仓库；Info.plist / assets 里常放 H5 链接配置
_TEXTY = (".dex", ".plist", ".json", ".xml", ".js", ".html", ".properties", ".txt", ".so")

# 明确不值得扫的大资源（图片/字体/音视频/素材包）
_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".ttf", ".otf",
             ".woff", ".woff2", ".mp3", ".mp4", ".m4a", ".caf", ".aac", ".wav",
             ".car", ".metallib", ".p12", ".mobileprovision", ".apk", ".zip")


def _is_bundle_executable(name: str) -> bool:
    """识别 Xcode bundle 主二进制（兼容名称含点号，如 Payload/My.App.app/My.App）。"""
    norm = name.replace("\\", "/").rstrip("/")
    parts = norm.rsplit("/", 2)
    if len(parts) < 2:
        return False
    parent, base = parts[-2], parts[-1]
    parent_low = parent.lower()
    for sfx in (".app", ".appex", ".framework"):
        if parent_low.endswith(sfx) and len(parent) > len(sfx) and base == parent[:-len(sfx)]:
            return True
    return False


def _looks_binary_entry(name: str) -> bool:
    """没有扩展名的条目或 bundle 主二进制（IPA 主二进制就是这样）。

    APK 侧没有扩展名的条目基本只有 MANIFEST/签名块，扫了也无害；
    IPA 侧主二进制（CFBundleExecutable）**就是**政策 URL 与「隐私政策」
    字样最常出现的地方，漏掉它会让每个 IPA 都误报「包内无政策入口」。
    """
    low = name.lower()
    if low.endswith("/") or low.endswith(_SKIP_EXT):
        return False
    if _is_bundle_executable(name):
        return True
    base = low.rsplit("/", 1)[-1]
    return "." not in base


def scan_zip(zf: zipfile.ZipFile, max_bytes: int = 64 * 1024 * 1024) -> Dict[str, object]:
    """扫 zip 里所有像文本的条目（APK 与 IPA 通用）。"""
    try:
        names = [i.filename for i in zf.infolist() if safe_name(i.filename)]
    except ZIP_ERRORS:
        return {"hasEntry": False, "phrases": {}, "urls": [],
                "httpsUrls": [], "httpUrls": [], "plaintextEntry": False,
                "scanned": [], "skipped": "读取条目失败"}
    from .dex import dex_sort_key, dex_string_data_span

    all_targets = [n for n in names
                   if (n.lower().endswith(_TEXTY) or _looks_binary_entry(n))
                   and not n.endswith("/")]
    dex_targets = sorted((n for n in all_targets if n.lower().endswith(".dex")), key=dex_sort_key)
    non_dex_targets = [n for n in all_targets if not n.lower().endswith(".dex")]
    targets = dex_targets + non_dex_targets
    acc = _Acc()
    actual_scanned: List[str] = []
    budget = max_bytes
    so_budget = min(max_bytes, _MAX_SO_POLICY_TOTAL)
    for name in targets:
        is_so = name.lower().endswith(".so")
        is_dex = name.lower().endswith(".dex")
        try:
            info = zf.getinfo(name)
        except KeyError:
            continue
        if is_so:
            if so_budget <= 0 or info.file_size <= 0 or info.file_size > _MAX_SO_POLICY_FILE:
                continue
        elif budget <= 0:
            continue
        try:
            with zf.open(info) as f:
                actual_scanned.append(name)
                if is_dex and 0 < info.file_size <= budget:
                    raw_dex = f.read(budget)
                    span = dex_string_data_span(raw_dex)
                    blob = raw_dex[span[0]:span[1]] if span is not None else raw_dex
                    budget -= len(blob)
                    acc.feed(blob)
                else:
                    while (so_budget if is_so else budget) > 0:
                        cur = so_budget if is_so else budget
                        b = f.read(min(_CHUNK, cur))
                        if not b:
                            break
                        if is_so:
                            so_budget -= len(b)
                        else:
                            budget -= len(b)
                        acc.feed(b)
        except ZIP_ERRORS:
            pass
        acc.flush()
    if "resources.arsc" in names:
        try:
            arsc_info = zf.getinfo("resources.arsc")
            if 0 < arsc_info.file_size <= 48 * 1024 * 1024:
                from .pierce import parse_arsc_bytes
                with zf.open(arsc_info) as fh:
                    parse_arsc_bytes(fh.read(48 * 1024 * 1024 + 1), policy_acc=acc)
                actual_scanned.append("resources.arsc")
        except ZIP_ERRORS:
            pass
    acc.flush()
    return finalize_policy_acc(acc, scanned=actual_scanned, skipped="")


def scan_bytes(data: bytes, max_bytes: int = 64 * 1024 * 1024) -> Dict[str, object]:
    """裸字节扫描（wxapkg 这类没有 zip 结构的包用）。"""
    def _gen():
        budget = max_bytes
        for i in range(0, len(data), _CHUNK):
            if budget <= 0:
                return
            b = data[i:i + _CHUNK]
            budget -= len(b)
            yield b
    return dict(scan_chunks(_gen()), scanned=["<bytes>"], skipped="")


__all__ = ["scan_chunks", "scan_zip", "scan_bytes", "_MAX_SO_POLICY_FILE", "_MAX_SO_POLICY_TOTAL"]
