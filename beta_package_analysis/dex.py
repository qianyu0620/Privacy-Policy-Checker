"""DEX 常量池扫描 —— 只提取「类名前缀」，不做反编译。

目标很窄：从 classes*.dex 里捞出「这个包里到底存在哪些第三方包」，
用于和 SDK 指纹库比对。不需要指令流、不需要方法体，因此不去解析
DEX 的 header / string_ids / class_defs（那要处理混淆、多 dex、奇偶版本），
而是直接在字节流里扫 `Lpackage/Class;` 形式的类型描述符。

为什么这么干：
  * DEX 里所有类名都以 MUTF-8 明文存在 string data 段，扫字节就能拿到；
  * 混淆过的 App 也没法藏住「com.umeng.analytics」这种被 SDK 内部硬引用
    的类路径（反射调用除外，那种本来也就检测不到）；
  * 一次全量解析需要几十毫秒并且要为每个 dex 建索引，而按块流式扫描
    65MB 的 dex 只要 0.28s，内存恒定。

安全边界：只读、流式、单文件上限由 limits 控制，不执行代码。
"""
from __future__ import annotations

import re
import struct
import zipfile
from typing import Dict, Iterable, List, Set, Tuple

from .limits import ZIP_ERRORS
from .safety import safe_name

# 类型描述符：L + 若干 package/Class 段 + ;
# 段字符集按 DEX 规范收紧到字母/数字/_/$，避免把 base64 之类误当类名。
_TYPE_DESC = re.compile(rb"L([A-Za-z][A-Za-z0-9_$]*(?:/[A-Za-z0-9_$]+){1,14});")

# 单块读取大小：兼顾速度与内存；尾部 4KB 重叠，防止类名被切在块边界。
_CHUNK = 8 * 1024 * 1024
_OVERLAP = 4096

# 明显属于系统/标准库的前缀，报告里列出来没意义（但保留计数供调试）。
_NOISE_PREFIXES = (
    "android/", "androidx/", "java/", "javax/", "kotlin/", "kotlinx/",
    "dalvik/", "org/json/", "org/xml/", "org/w3c/", "sun/", "jdk/",
    "com/android/", "org/apache/", "org/intellij/", "org/jetbrains/",
)


def _is_noise(prefix: str) -> bool:
    return prefix.startswith(_NOISE_PREFIXES)


def _record_match(m, counts: Dict[str, int], seg_len: int, keep_noise: bool,
                  max_seg_len: int = 5) -> None:
    desc = m.group(1).decode("ascii", "replace")
    parts = desc.split("/")
    if parts and len(parts[0]) >= 3 and parts[0][0] == "L" and parts[0][1:].islower():
        parts[0] = parts[0][1:]
    base_prefix = "/".join(parts[:seg_len])
    if not keep_noise and _is_noise(base_prefix):
        return
    hi = min(max(seg_len, max_seg_len), len(parts))
    for k in range(seg_len, hi + 1):
        prefix = "/".join(parts[:k])
        counts[prefix] = counts.get(prefix, 0) + 1


_VALID_TYPE_DESC_RE = re.compile(rb"^L([A-Za-z][A-Za-z0-9_$]*(?:/[A-Za-z0-9_$]+){1,14});$")


def _read_uleb128_fast(buf: bytes, pos: int) -> Tuple[int, int]:
    n = len(buf)
    if pos >= n:
        return 0, n
    b = buf[pos]
    pos += 1
    if b < 0x80:
        return b, pos
    res = b & 0x7F
    shift = 7
    for _ in range(4):
        if pos >= n:
            return 0, n
        b = buf[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if b < 0x80:
            return res, pos
        shift += 7
    return 0, pos


def dex_string_data_span(data: bytes) -> Optional[Tuple[int, int]]:
    """返回标准 DEX 字符串数据区的字节区间 [start, end]，跳过约 80% 的二进制指令流。"""
    n = len(data)
    if n < 0x70 or data[:4] != b"dex\n":
        return None
    file_size = struct.unpack_from("<I", data, 0x20)[0]
    if file_size != n:
        return None
    endian = struct.unpack_from("<I", data, 0x28)[0]
    if endian != 0x12345678:
        return None
    str_sz, str_off = struct.unpack_from("<II", data, 0x38)
    if str_sz <= 0 or str_off < 0x70 or str_off + str_sz * 4 > n:
        return None
    first_off = struct.unpack_from("<I", data, str_off)[0]
    last_off = struct.unpack_from("<I", data, str_off + (str_sz - 1) * 4)[0]
    # 部分合成/非排序 DEX 字符串表可能不满足 first_off <= last_off，取样本校验后回退
    if first_off < 0x70 or first_off >= n or last_off < 0x70 or last_off >= n or last_off < first_off:
        return None
    # 检查首/中/尾确保大体单调有序，避免误切
    if str_sz >= 4:
        mid_off = struct.unpack_from("<I", data, str_off + (str_sz >> 1) * 4)[0]
        if not (first_off <= mid_off <= last_off):
            return None
    nul = data.find(b"\x00", last_off, min(n, last_off + 8192))
    end = (nul + 1) if nul >= 0 else min(n, last_off + 4096)
    if end <= first_off:
        return None
    return first_off, end


def scan_dex_type_ids(data: bytes, seg_len: int = 2, keep_noise: bool = False,
                      max_seg_len: int = 5) -> Optional[Dict[str, int]]:
    """直接读取标准 DEX 的 type_ids 表提取去重类名包前缀，替代数百 MB 原始字节流正则扫描。

    header 异常、截断或非标准 DEX 返回 None，调用方回退到 scan_dex_stream。
    """
    n = len(data)
    if n < 0x70 or data[:4] != b"dex\n":
        return None
    file_size = struct.unpack_from("<I", data, 0x20)[0]
    if file_size != n:
        return None
    endian = struct.unpack_from("<I", data, 0x28)[0]
    if endian != 0x12345678:
        return None
    str_sz, str_off = struct.unpack_from("<II", data, 0x38)
    type_sz, type_off = struct.unpack_from("<II", data, 0x40)
    if str_sz <= 0 or type_sz <= 0:
        return None
    if str_off < 0x70 or str_off + str_sz * 4 > n:
        return None
    if type_off < 0x70 or type_off + type_sz * 4 > n:
        return None
    if str_sz > 2_000_000 or type_sz > 500_000:
        return None

    counts: Dict[str, int] = {}
    str_mv = memoryview(data)[str_off:str_off + str_sz * 4]
    type_mv = memoryview(data)[type_off:type_off + type_sz * 4]
    try:
        # 一次性用 C unpack 读取 type_ids -> string_ids
        unpack_u32 = struct.unpack_from
        hi_cap = max(seg_len, max_seg_len)
        for (sidx,) in struct.iter_unpack("<I", type_mv):
            if sidx >= str_sz:
                continue
            soff = unpack_u32("<I", str_mv, sidx * 4)[0]
            if soff >= n or soff < 0x70:
                continue
            _, pos = _read_uleb128_fast(data, soff)
            if pos >= n or data[pos] != 0x4C:  # 'L'
                continue
            end = data.find(b"\x00", pos, min(n, pos + 512))
            if end <= pos + 2 or data[end - 1] != 0x3B:  # ';'
                continue
            raw_desc = data[pos + 1:end - 1]
            if b"/" not in raw_desc:
                continue
            desc = raw_desc.decode("ascii", "ignore")
            if len(desc) != len(raw_desc):
                continue
            parts = desc.split("/")
            if len(parts) < 2:
                continue
            if parts[0] and len(parts[0]) >= 3 and parts[0][0] == "L" and parts[0][1:].islower():
                parts[0] = parts[0][1:]
            base_prefix = "/".join(parts[:seg_len])
            if not keep_noise and _is_noise(base_prefix):
                continue
            hi = min(hi_cap, len(parts))
            for k in range(seg_len, hi + 1):
                prefix = "/".join(parts[:k])
                counts[prefix] = counts.get(prefix, 0) + 1
    finally:
        str_mv.release()
        type_mv.release()
    return counts


def scan_dex_stream(chunks: Iterable[bytes], seg_len: int = 2,
                    keep_noise: bool = False, max_seg_len: int = 5) -> Dict[str, int]:
    """流式扫描 DEX 字节，返回 {包名前缀: 出现次数}（默认同时记录 2~5 段前缀）。"""
    counts: Dict[str, int] = {}
    carry = b""
    for chunk in chunks:
        if not chunk:
            continue
        buf = carry + chunk if carry else chunk
        if len(buf) <= _OVERLAP:
            carry = buf
            continue
        safe_end = len(buf) - _OVERLAP
        cut = safe_end
        for m in _TYPE_DESC.finditer(buf):
            if m.start() >= safe_end:
                break
            _record_match(m, counts, seg_len, keep_noise, max_seg_len=max_seg_len)
            if m.end() > cut:
                cut = m.end()
        carry = buf[cut:]
    if carry:
        for m in _TYPE_DESC.finditer(carry):
            _record_match(m, counts, seg_len, keep_noise, max_seg_len=max_seg_len)
    return counts


def scan_dex_file(path: str, seg_len: int = 2, keep_noise: bool = False,
                  max_seg_len: int = 5) -> Dict[str, int]:
    def _reader():
        with open(path, "rb") as f:
            while True:
                b = f.read(_CHUNK)
                if not b:
                    return
                yield b
    return scan_dex_stream(_reader(), seg_len=seg_len, keep_noise=keep_noise, max_seg_len=max_seg_len)


def dex_sort_key(filename: str) -> Tuple[int, int, str]:
    """按自然数字顺序排列 Multi-DEX（classes.dex, classes2.dex, ..., classes10.dex, assets/*.dex）。"""
    fn = (filename or "").strip()
    if "/" not in fn:
        low = fn.lower()
        if low == "classes.dex":
            return (0, 1, fn)
        if low.startswith("classes") and low.endswith(".dex"):
            mid = low[7:-4]
            if mid.isdigit():
                return (0, int(mid), fn)
    return (1, 0, fn)


def scan_apk_dex(zf: zipfile.ZipFile, max_dex_bytes: int = 128 * 1024 * 1024,
                 seg_len: int = 2, keep_noise: bool = False,
                 max_total_bytes: int = 260 * 1024 * 1024,
                 max_seg_len: int = 5) -> Tuple[Dict[str, int], List[str], int]:
    """扫描 APK 内所有 dex（含 split 的 classes2.dex、assets 下的动态 dex）。"""
    counts: Dict[str, int] = {}
    scanned: List[str] = []
    skipped = 0
    total_read = 0
    infos = sorted(
        (i for i in zf.infolist() if safe_name(i.filename) and i.filename.lower().endswith(".dex")),
        key=lambda i: dex_sort_key(i.filename),
    )
    for info in infos:
        name = info.filename
        if info.file_size > max_dex_bytes or total_read >= max_total_bytes:
            skipped += max(0, info.file_size)
            continue
        entry_read = 0
        try:
            with zf.open(info) as f:
                rem = min(max_dex_bytes, max_total_bytes - total_read)
                raw = f.read(rem + 1)
                if len(raw) > rem:
                    raw = raw[:rem]
                total_read += len(raw)
                part = scan_dex_type_ids(raw, seg_len=seg_len, keep_noise=keep_noise, max_seg_len=max_seg_len)
                if part is None:
                    part = scan_dex_stream([raw], seg_len=seg_len, keep_noise=keep_noise, max_seg_len=max_seg_len)
        except ZIP_ERRORS:
            continue
        for k, v in part.items():
            counts[k] = counts.get(k, 0) + v
        scanned.append(name)
    return counts, scanned, skipped


def packages_from_counts(counts: Dict[str, int], limit: int = 2000) -> List[str]:
    """把 `com/umeng` 形态的前缀转成 `com.umeng`，按出现次数降序返回。"""
    items = []
    for prefix, n in counts.items():
        if not prefix:
            continue
        items.append((prefix.replace("/", "."), n))
    items.sort(key=lambda kv: (-kv[1], kv[0]))
    return [name for name, _ in items[:limit]]
