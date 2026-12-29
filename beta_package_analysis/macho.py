# -*- coding: utf-8 -*-
"""iOS Mach-O 二进制符号表与 Objective-C 选择器结构化扫描器（纯标准库，只读）。

支持：
  * Thin Mach-O 64-bit（0xFEEDFACF / 0xCFFAEDFE）
  * Thin Mach-O 32-bit（0xFEEDFACE / 0xCEFAEDFE）
  * Fat / Universal Mach-O（0xCAFEBABE / 0xBEBAFECA / 0xCAFEBABF，优先 arm64 slice）

提取内容：
  * LC_LOAD_DYLIB / WEAK / REEXPORT / LAZY 链接的框架与动态库
  * LC_SYMTAB 导入符号（nlist_64 / nlist）
  * __TEXT,__objc_methname / __TEXT,__objc_classname / __TEXT,__cstring 段
  * 敏感隐私/安全符号（含 Keychain、IDFA/ATT、IDFV、剪贴板、定位、通讯录、相册、
    相机/麦克风、生物识别、私有应用清单 API、动态代码加载、Required Reason API）
  * 网络端点 URL 与域名（来自 __cstring）
"""
from __future__ import annotations

import struct
import zipfile
from typing import Any, Dict, List, Optional, Set, Tuple

from . import endpoints as endpoints_mod
from .limits import ZIP_ERRORS
from .safety import safe_name

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
CPU_TYPE_ARM64 = 0x0100000C

LC_SEGMENT = 0x01
LC_SYMTAB = 0x02
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_SEGMENT_64 = 0x19
LC_LAZY_LOAD_DYLIB = 0x20

_DYLIB_CMDS = frozenset({LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB})

_MAX_FAT_ARCH = 16
_MAX_CMDS = 4096
_MAX_SYMS = 500_000
_MAX_SECTION_BYTES = 16 * 1024 * 1024
_MAX_BINARY_BYTES = 96 * 1024 * 1024

# (symbol_or_selector, label, info, rules, suggested, kind_hint)
_IOS_SYMBOL_RULES: List[Tuple[str, str, str, List[str], str, str]] = [
    ("SecItemAdd", "Keychain 写入凭证/标识", "钥匙串持久化数据（卸载重装仍可能保留）", ["5.7.3.1", "5.8.6.1"], "需实测", "symbol"),
    ("SecItemCopyMatching", "Keychain 读取凭证/标识", "钥匙串持久化数据（可作跨卸载设备标识）", ["5.7.3.1", "5.8.6.1"], "需实测", "symbol"),
    ("SecItemUpdate", "Keychain 更新凭证", "钥匙串数据", ["5.7.3.1", "5.8.6.1"], "需实测", "symbol"),
    ("SecItemDelete", "Keychain 删除凭证", "钥匙串数据", ["5.7.3.1"], "需实测", "symbol"),
    ("ASIdentifierManager", "引用 IDFA 管理器", "广告标识（需 ATT 授权）", ["5.8.7.1"], "需实测", "symbol"),
    ("ATTrackingManager", "引用 ATT 授权框架", "跨应用跟踪授权", ["5.8.7.1"], "需实测", "symbol"),
    ("advertisingIdentifier", "调用 IDFA 读取选择器", "广告标识（IDFA）", ["5.8.7.1"], "需实测", "selector"),
    ("identifierForVendor", "调用 IDFV 读取选择器", "设备供应商标识（IDFV）", ["5.7.3.1", "5.8.7.1"], "需实测", "selector"),
    ("UIPasteboard", "引用剪贴板类", "剪贴板内容", ["5.5.1.8", "5.5.1.3"], "需实测", "symbol"),
    ("generalPasteboard", "访问系统剪贴板", "剪贴板内容", ["5.5.1.8", "5.5.1.3"], "需实测", "selector"),
    ("CLLocationManager", "引用定位管理器", "位置信息", ["5.7.7.1", "5.3.3.2"], "需实测", "symbol"),
    ("startUpdatingLocation", "持续定位选择器", "连续位置轨迹", ["5.7.7.1", "5.3.3.2"], "需实测", "selector"),
    ("startMonitoringSignificantLocationChanges", "显著位置变化监听", "后台持续定位", ["5.7.7.1", "5.3.3.2"], "需实测", "selector"),
    ("CNContactStore", "引用通讯录接口", "联系人", ["5.7.6.1"], "需实测", "symbol"),
    ("ABAddressBook", "引用旧通讯录接口", "联系人", ["5.7.6.1"], "需实测", "symbol"),
    ("PHPhotoLibrary", "引用相册库", "相册图片/视频", ["5.7.11.1"], "需实测", "symbol"),
    ("PHAsset", "引用相册资源对象", "相册图片/视频", ["5.7.11.1"], "需实测", "symbol"),
    ("AVCaptureDevice", "引用相机/麦克风设备", "拍摄画面/音频", ["5.7.9.1"], "需实测", "symbol"),
    ("AVAudioRecorder", "引用录音器", "麦克风音频", ["5.7.9.1"], "需实测", "symbol"),
    ("LAContext", "引用生物识别接口", "指纹/人脸", ["5.7.8.1"], "需实测", "symbol"),
    ("LSApplicationWorkspace", "私有 API 枚举已安装应用", "完整应用清单（私有 API）", ["5.7.2.1", "5.8.6.1"], "倾向不符合", "symbol"),
    ("allInstalledApplications", "私有 API 枚举已安装应用", "完整应用清单（私有 API）", ["5.7.2.1", "5.8.6.1"], "倾向不符合", "selector"),
    ("canOpenURL:", "探测已安装应用 Scheme", "可能用于探测应用列表", ["5.7.2.1", "5.3.1.1"], "需实测", "selector"),
    ("dlopen", "动态加载动态库", "运行时动态加载代码", ["5.5.2.4", "5.8.6.1"], "需实测", "symbol"),
    ("dlsym", "动态获取符号地址", "运行时动态解析私有/外部符号", ["5.8.6.1"], "需实测", "symbol"),
    ("NSClassFromString", "运行时动态取类", "可绕过静态检测调用敏感类", ["5.8.6.1"], "需实测", "symbol"),
    ("sysctlbyname", "读取底层系统参数", "Required Reason API / 硬件指纹", ["5.7.3.1"], "需实测", "symbol"),
    ("mach_absolute_time", "读取系统启动时间", "Required Reason API：系统启动时间", ["5.7.3.1"], "需实测", "symbol"),
    ("statfs", "读取磁盘空间信息", "Required Reason API：磁盘空间", ["5.7.3.1"], "需实测", "symbol"),
    ("fstat", "读取文件时间戳/属性", "Required Reason API：文件时间戳", ["5.7.3.1"], "需实测", "symbol"),
    ("NSUserDefaults", "引用偏好存储", "Required Reason API：UserDefaults", ["5.7.3.1"], "需实测", "symbol"),
]


def _extract_cstrings(blob: bytes, limit: int = 200_000) -> List[str]:
    out: List[str] = []
    pos = 0
    n = len(blob)
    while pos < n and len(out) < limit:
        end = blob.find(b"\x00", pos)
        if end < 0:
            end = n
        if end > pos:
            out.append(blob[pos:end].decode("utf-8", "ignore"))
        pos = end + 1
    return out


def _select_macho_slices(data: bytes) -> List[Tuple[int, int]]:
    """返回 [(offset, size)]，Thin 返回单个，Fat 优先返回 arm64 slice（无则首个合法 slice）。"""
    n = len(data)
    if n < 28:
        return []
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, 0xCAFEBABF):
        if n < 8:
            return []
        nfat = struct.unpack_from(">I", data, 4)[0]
        if nfat == 0 or nfat > _MAX_FAT_ARCH:
            return []
        is_64 = (magic_be == 0xCAFEBABF)
        entry_sz = 32 if is_64 else 20
        if 8 + nfat * entry_sz > n:
            return []
        slices = []
        arm64_slices = []
        for i in range(nfat):
            off = 8 + i * entry_sz
            cputype = struct.unpack_from(">I", data, off)[0]
            if is_64:
                s_off, s_size = struct.unpack_from(">QQ", data, off + 8)
            else:
                s_off, s_size = struct.unpack_from(">II", data, off + 8)
            if s_off < 8 or s_size < 28 or s_off + s_size > n:
                continue
            slices.append((s_off, s_size))
            if cputype == CPU_TYPE_ARM64:
                arm64_slices.append((s_off, s_size))
        if arm64_slices:
            return arm64_slices[:1]
        return slices[:1]
    magic_le = struct.unpack_from("<I", data, 0)[0]
    if magic_le in (MH_MAGIC_64, MH_MAGIC, MH_CIGAM_64, MH_CIGAM):
        return [(0, n)]
    return []


def _parse_macho_slice(buf: bytes, base: int, size: int, binary_name: str) -> Dict[str, Any]:
    end = base + size
    if size < 28 or end > len(buf):
        return {}
    magic_le = struct.unpack_from("<I", buf, base)[0]
    if magic_le == MH_MAGIC_64:
        is_64, endian = True, "<"
    elif magic_le == MH_MAGIC:
        is_64, endian = False, "<"
    elif magic_le == MH_CIGAM_64:
        is_64, endian = True, ">"
    elif magic_le == MH_CIGAM:
        is_64, endian = False, ">"
    else:
        return {}

    hdr_sz = 32 if is_64 else 28
    if size < hdr_sz:
        return {}
    ncmds, sizeofcmds = struct.unpack_from(endian + "II", buf, base + 16)
    if ncmds > _MAX_CMDS or hdr_sz + sizeofcmds > size:
        ncmds = min(ncmds, _MAX_CMDS)

    dylibs: List[str] = []
    symbols: Set[str] = set()
    objc_methnames: Set[str] = set()
    objc_classnames: Set[str] = set()
    cstring_blobs: List[bytes] = []

    cmd_off = base + hdr_sz
    cmd_limit = min(end, base + hdr_sz + sizeofcmds)
    for _ in range(ncmds):
        if cmd_off + 8 > cmd_limit:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", buf, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > end:
            break

        if cmd in _DYLIB_CMDS and cmdsize >= 24:
            name_off = struct.unpack_from(endian + "I", buf, cmd_off + 8)[0]
            if 8 <= name_off < cmdsize:
                raw_name = buf[cmd_off + name_off:cmd_off + cmdsize]
                nul = raw_name.find(b"\x00")
                if nul >= 0:
                    raw_name = raw_name[:nul]
                dname = raw_name.decode("utf-8", "ignore").strip()
                if dname:
                    dylibs.append(dname)

        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(endian + "IIII", buf, cmd_off + 8)
            sym_abs = base + symoff
            str_abs = base + stroff
            ent_sz = 16 if is_64 else 12
            if 0 < nsyms <= _MAX_SYMS and sym_abs + nsyms * ent_sz <= end and str_abs + strsize <= end:
                str_end = str_abs + strsize
                for si in range(nsyms):
                    n_strx = struct.unpack_from(endian + "I", buf, sym_abs + si * ent_sz)[0]
                    if n_strx == 0 or str_abs + n_strx >= str_end:
                        continue
                    s_pos = str_abs + n_strx
                    nul = buf.find(b"\x00", s_pos, min(str_end, s_pos + 256))
                    if nul <= s_pos:
                        continue
                    sym = buf[s_pos:nul].decode("ascii", "ignore")
                    if sym:
                        symbols.add(sym)

        elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
            nsects = struct.unpack_from(endian + "I", buf, cmd_off + 64)[0]
            sect_off = cmd_off + 72
            for _si in range(min(nsects, 256)):
                if sect_off + 80 > cmd_off + cmdsize:
                    break
                sectname = buf[sect_off:sect_off + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                segname = buf[sect_off + 16:sect_off + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                s_size = struct.unpack_from(endian + "Q", buf, sect_off + 40)[0]
                s_fileoff = struct.unpack_from(endian + "I", buf, sect_off + 48)[0]
                sect_off += 80
                if segname == "__TEXT" and 0 < s_size <= _MAX_SECTION_BYTES and base + s_fileoff + s_size <= end:
                    blob = buf[base + s_fileoff:base + s_fileoff + s_size]
                    if sectname == "__objc_methname":
                        objc_methnames.update(_extract_cstrings(blob))
                    elif sectname == "__objc_classname":
                        objc_classnames.update(_extract_cstrings(blob))
                    elif sectname == "__cstring":
                        cstring_blobs.append(blob)

        elif cmd == LC_SEGMENT and cmdsize >= 56:
            nsects = struct.unpack_from(endian + "I", buf, cmd_off + 48)[0]
            sect_off = cmd_off + 56
            for _si in range(min(nsects, 256)):
                if sect_off + 68 > cmd_off + cmdsize:
                    break
                sectname = buf[sect_off:sect_off + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                segname = buf[sect_off + 16:sect_off + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                s_size = struct.unpack_from(endian + "I", buf, sect_off + 36)[0]
                s_fileoff = struct.unpack_from(endian + "I", buf, sect_off + 40)[0]
                sect_off += 68
                if segname == "__TEXT" and 0 < s_size <= _MAX_SECTION_BYTES and base + s_fileoff + s_size <= end:
                    blob = buf[base + s_fileoff:base + s_fileoff + s_size]
                    if sectname == "__objc_methname":
                        objc_methnames.update(_extract_cstrings(blob))
                    elif sectname == "__objc_classname":
                        objc_classnames.update(_extract_cstrings(blob))
                    elif sectname == "__cstring":
                        cstring_blobs.append(blob)

        cmd_off += cmdsize

    # 匹配敏感符号与 ObjC 选择器
    norm_syms = {s.lstrip("_") for s in symbols}
    hits: List[Dict[str, Any]] = []
    selectors_hit: List[str] = []
    for token, label, info, rules, suggested, kind_hint in _IOS_SYMBOL_RULES:
        matched_in = ""
        if token in norm_syms or ("OBJC_CLASS_$_" + token) in norm_syms or ("OBJC_METACLASS_$_" + token) in norm_syms:
            matched_in = "symtab"
        elif token in objc_classnames:
            matched_in = "__objc_classname"
        elif token in objc_methnames or (token.rstrip(":") in objc_methnames):
            matched_in = "__objc_methname"
            if token not in selectors_hit:
                selectors_hit.append(token)
        if matched_in:
            hits.append({
                "symbol": token,
                "label": label,
                "info": info,
                "rules": list(rules),
                "suggested": suggested,
                "source": matched_in,
                "binary": binary_name,
                "kind": kind_hint,
            })

    eps = endpoints_mod.extract_endpoints(cstring_blobs)
    return {
        "linkedFrameworks": dylibs,
        "sensitiveSymbols": hits,
        "objcSelectorsHit": selectors_hit,
        "endpoints": eps,
    }


def scan_macho_bytes(data: bytes, binary_name: str = "main") -> Dict[str, Any]:
    """解析单个 Mach-O 二进制（Thin 或 Fat）。"""
    empty: Dict[str, Any] = {
        "linkedFrameworks": [],
        "sensitiveSymbols": [],
        "objcSelectorsHit": [],
        "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }
    if not isinstance(data, (bytes, bytearray)) or len(data) < 28:
        return empty
    buf = bytes(data)
    slices = _select_macho_slices(buf)
    if not slices:
        return empty
    s_off, s_size = slices[0]
    res = _parse_macho_slice(buf, s_off, s_size, binary_name)
    return res or empty


def _is_candidate_macho(name: str, executable: str, root: str) -> bool:
    if not safe_name(name) or name.endswith("/"):
        return False
    if executable and name == root + executable:
        return True
    norm = name.replace("\\", "/")
    if norm.startswith(root + "Frameworks/"):
        if norm.endswith(".dylib"):
            return True
        rest = norm[len(root + "Frameworks/"):]
        parts = rest.split("/")
        if len(parts) == 2 and parts[0].endswith(".framework") and parts[1] == parts[0][:-len(".framework")]:
            return True
    return False


def scan_ipa_macho(zf: zipfile.ZipFile, root: str, executable: str = "",
                   max_total_bytes: int = _MAX_BINARY_BYTES) -> Dict[str, Any]:
    """扫描 IPA 主二进制及内嵌第三方框架/dylib 的 Mach-O 符号与选择器。"""
    scanned: List[str] = []
    linked_fws: List[str] = []
    seen_fw: Set[str] = set()
    sens_syms: List[Dict[str, Any]] = []
    seen_sym: Set[Tuple[str, str]] = set()
    selectors: List[str] = []
    seen_sel: Set[str] = set()
    ep_parts: List[Dict[str, Any]] = []
    budget = max_total_bytes

    try:
        infos = [i for i in zf.infolist() if _is_candidate_macho(i.filename, executable, root)]
    except ZIP_ERRORS:
        infos = []

    # 主二进制优先扫描
    main_path = root + executable if executable else ""
    infos.sort(key=lambda i: (0 if i.filename == main_path else 1, i.filename))

    for info in infos:
        if budget <= 0:
            break
        if info.file_size <= 0 or info.file_size > budget:
            continue
        try:
            with zf.open(info) as fh:
                raw = fh.read(min(budget + 1, _MAX_BINARY_BYTES + 1))
        except ZIP_ERRORS:
            continue
        if len(raw) > budget or len(raw) < 28:
            continue
        slices = _select_macho_slices(raw)
        if not slices:
            continue
        budget -= len(raw)
        res = scan_macho_bytes(raw, binary_name=info.filename.rsplit("/", 1)[-1])
        scanned.append(info.filename)
        for fw in res.get("linkedFrameworks") or []:
            if fw not in seen_fw and len(linked_fws) < 200:
                seen_fw.add(fw)
                linked_fws.append(fw)
        for sym in res.get("sensitiveSymbols") or []:
            key = (sym.get("symbol") or "", sym.get("source") or "")
            if key not in seen_sym and len(sens_syms) < 120:
                seen_sym.add(key)
                sens_syms.append(sym)
        for sel in res.get("objcSelectorsHit") or []:
            if sel not in seen_sel and len(selectors) < 120:
                seen_sel.add(sel)
                selectors.append(sel)
        if res.get("endpoints"):
            ep_parts.append(res["endpoints"])

    return {
        "binariesScanned": scanned,
        "linkedFrameworks": linked_fws,
        "sensitiveSymbols": sens_syms,
        "objcSelectorsHit": selectors,
        "endpoints": endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }


__all__ = ["scan_macho_bytes", "scan_ipa_macho"]
