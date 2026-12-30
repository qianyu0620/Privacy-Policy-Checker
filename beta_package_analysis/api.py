"""包解析入口 —— APK / WXAPKG 只读事实提取。

设计约束：
  * 纯标准库，不联网、不落盘、不执行包内任何代码；
  * 一个坏包不能毁掉整次分析：结构读不出来就如实返回 error，不伪造字段；
  * 所有上限走 limits.py，超限抛 ValueError，由上层转成 400 而不是 500。

对外只暴露 parse_bytes / parse_file 两个函数，返回值是 JSON 可序列化的 dict。
"""
from __future__ import annotations

import io
import warnings
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, Optional

from .limits import ZIP_ERRORS, check_entries, check_entry_size, check_size, read_zip_member
from .safety import safe_name

# wxapkg 首字节固定 0xBE（单字节），不是 4 字节魔数。
WXAPKG_FIRST_BYTE = 0xBE

# APK 里值得读的条目：Manifest / dex / so / 常见的 SDK 资产文件
_MAX_DEX_ENTRY = 128 * 1024 * 1024
_MAX_ARSC_ENTRY = 48 * 1024 * 1024


class _MemViewReader(io.RawIOBase):
    """基于 memoryview 的只读可定位文件视图：供 ZipFile 零拷贝读取 bytearray/memoryview。"""

    def __init__(self, mv: memoryview):
        super().__init__()
        self._mv = memoryview(mv)
        self._len = len(self._mv)
        self._pos = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        if whence == io.SEEK_SET:
            new_pos = offset
        elif whence == io.SEEK_CUR:
            new_pos = self._pos + offset
        elif whence == io.SEEK_END:
            new_pos = self._len + offset
        else:
            raise ValueError("invalid whence (%r, should be 0, 1 or 2)" % (whence,))
        if new_pos < 0:
            raise ValueError("negative seek position %r" % (new_pos,))
        self._pos = new_pos
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        if self._pos >= self._len:
            return b""
        if size is None or size < 0:
            end = self._len
        else:
            end = min(self._len, self._pos + size)
        out = self._mv[self._pos:end].tobytes()
        self._pos = end
        return out

    def readinto(self, b) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed file")
        if self._pos >= self._len:
            return 0
        dst = memoryview(b).cast("B")
        try:
            n = min(len(dst), self._len - self._pos)
            if n <= 0:
                return 0
            dst[:n] = self._mv[self._pos:self._pos + n]
            self._pos += n
            return n
        finally:
            dst.release()

    def close(self) -> None:
        if not self.closed:
            mv = getattr(self, "_mv", None)
            self._mv = None
            if mv is not None:
                try:
                    mv.release()
                except Exception:
                    pass
            super().close()


def _looks_like_wxapkg(data: bytes) -> bool:
    if not data:
        return False
    if data[:6] == b"V1MMWX":
        return True
    if data[0] == WXAPKG_FIRST_BYTE:
        return True
    return len(data) >= 18 and data[4] == WXAPKG_FIRST_BYTE and data[17] == 0xED


def _looks_like_zip(data: bytes) -> bool:
    return data[:4] == b"PK\x03\x04"


def _looks_like_apk(zf: zipfile.ZipFile) -> bool:
    """有 AndroidManifest.xml 才是 APK；普通 zip 不算，免得把压缩包当安装包解析。"""
    try:
        names = set(zf.namelist())
    except ZIP_ERRORS:
        return False
    return "AndroidManifest.xml" in names


def _looks_like_ipa(zf: zipfile.ZipFile) -> bool:
    """有 Payload/*.app/Info.plist 才是 IPA。"""
    try:
        for n in zf.namelist():
            if n.startswith("Payload/") and n.endswith(".app/Info.plist"):
                return True
    except ZIP_ERRORS:
        return False
    return False


def _human_size(n: int) -> str:
    """字节 → 报告里那种写法（95.6M / 1.2G）。与真实报告单位一致。"""
    if n <= 0:
        return ""
    if n < 1024:
        return "%dB" % n
    val = float(n)
    for unit in ("KB", "MB", "GB"):
        val /= 1024.0
        if val < 1024 or unit == "GB":
            # 精度按量级走：真实报告里 95.6M 与 10.72MB 并存，
            # 小包多给一位小数才有信息量，大包多一位只是噪声。
            return ("%.2f%s" if val < 10 else "%.1f%s") % (val, unit)
    return "%.1fGB" % val


def _parse_apk_zf(zf: zipfile.ZipFile, total_size: int) -> Dict[str, Any]:
    """从已打开的 ZipFile 解析 APK：Manifest + 静态破壳四通道 + 单次流式 DEX/SO/资产扫描。"""
    out: Dict[str, Any] = {
        "format": "apk",
        "size": total_size,
        "entries": [],
        "manifest": None,
        "manifestError": "",
        "packages": [],
        "dexFiles": [],
        "dexSkipped": 0,
        "assets": [],
        "nativeLibs": [],
        # 报告 2.1 表要的几格：包名在 manifest 里，签名/大小在这里补齐。
        # appSize 用人类可读串（真实报告写 "95.6M"），原始字节留在 size。
        "appSize": _human_size(total_size),
        "signature": None,
    }
    with zf:
        infos = zf.infolist()
        try:
            check_entries(len(infos))
        except ValueError as exc:
            out["error"] = str(exc)
            return out

        # 条目名一律先过 safe_name：包内文件名可以含 ../ 或 NUL，
        # 原样透出会让下游把它当路径用（变异成路径穿越或写文件失败）。
        safe = [i for i in infos if safe_name(i.filename)]
        safe_by_name = {i.filename: i for i in safe}
        out["entries"] = [i.filename for i in safe]
        for i in safe:
            name = i.filename
            if name.startswith("assets/"):
                out["assets"].append(name)
            elif name.startswith("lib/") and name.endswith(".so"):
                out["nativeLibs"].append(name)
            elif name == "AndroidManifest.xml":
                try:
                    check_entry_size(i.file_size)
                    from .axml import parse_manifest_safe
                    # 这个函数按契约返回 (Manifest|None, error_msg)，不是抛异常
                    manifest, err = parse_manifest_safe(read_zip_member(zf, i))
                    if manifest is None:
                        out["manifestError"] = err or "AndroidManifest.xml 解析失败"
                    else:
                        out["manifest"] = manifest.to_dict()
                except Exception as exc:  # 加密/损坏的 Manifest 很常见
                    out["manifestError"] = "%s: %s" % (type(exc).__name__, exc)

        # 签名信息：报告 2.1 表「签名信息」一格要证书主题名。
        # 传已打开的 zf，省一次整包读取。
        try:
            from .signing import extract_signature_zip
            out["signature"] = extract_signature_zip(zf)
        except Exception as exc:
            out["signature"] = {
                "schemes": [], "certs": [], "primary": None,
                "signatureInfo": "", "sigValid": None,
                "selfSigned": None, "expired": None, "summary": "",
                "error": "%s: %s" % (type(exc).__name__, exc),
            }

        # 单次 ZIP 解压流式多路复用：
        # 同步喂给 policy_scan / api_scan / dex 包名扫描 / dex_graph（逐个 DEX 驻留内存即释放） / uni-app JS / Flutter libapp.so
        from . import endpoints as endpoints_mod
        from .api_scan import Acc as ApiAcc
        from .dex import (
            _CHUNK as _DEX_CHUNK,
            _OVERLAP as _DEX_OVERLAP,
            _TYPE_DESC,
            _record_match,
            dex_sort_key,
            packages_from_counts,
        )
        from .dex_graph import (
            _FLUTTER_CHANNEL_BYTES,
            analyze_dex_bytes,
            extract_autostart_signals,
            merge_dex_graph_results,
            scan_raw_dex_gate_methods,
        )
        from .features import _UNIAPP_API_TOKENS, detect_packer_and_frameworks, extract_business_features
        from .pierce import parse_arsc_bytes, pierce_disguised_dex_and_native, pierce_manifest_metadata
        from .policy_scan import (
            _Acc as PolicyAcc,
            _MAX_SO_POLICY_FILE,
            _MAX_SO_POLICY_TOTAL,
            _TEXTY,
            finalize_policy_acc,
        )

        m_dict = out.get("manifest") if isinstance(out.get("manifest"), dict) else {}
        policy_acc = PolicyAcc()
        policy_budget = 64 * 1024 * 1024
        so_policy_budget = _MAX_SO_POLICY_TOTAL
        policy_scanned = []
        extra_ep_parts = []

        # 破壳通道 1：解析 resources.arsc（全局字符串池、@0x 资源引用、SDK 资源键前缀与摇一摇特征）
        want_res_ids = set()
        def _add_res_ref(val: Any) -> None:
            if isinstance(val, str) and val.startswith("@0x"):
                try:
                    rid = int(val[1:], 16)
                    if rid > 0:
                        want_res_ids.add(rid)
                except ValueError:
                    pass

        _add_res_ref(m_dict.get("networkSecurityConfig"))
        _add_res_ref(m_dict.get("labelRef"))
        meta_data = m_dict.get("metaData") if isinstance(m_dict.get("metaData"), dict) else {}
        for mv in meta_data.values():
            _add_res_ref(mv)

        arsc_policy_acc = PolicyAcc()
        arsc_scanned_ok = False
        arsc_info_res: Dict[str, Any] = {
            "stringCount": 0, "resolvedIds": {}, "arscSdkIds": [],
            "arscShakeHints": False, "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
        }
        arsc_zi = safe_by_name.get("resources.arsc")
        if arsc_zi is not None and 0 < arsc_zi.file_size <= _MAX_ARSC_ENTRY:
            try:
                with zf.open(arsc_zi) as fh:
                    arsc_raw = fh.read(_MAX_ARSC_ENTRY + 1)
                if len(arsc_raw) <= _MAX_ARSC_ENTRY:
                    arsc_info_res = parse_arsc_bytes(arsc_raw, want_res_ids=want_res_ids, policy_acc=arsc_policy_acc)
                    arsc_scanned_ok = True
                    arsc_ep = arsc_info_res.get("endpoints")
                    if isinstance(arsc_ep, dict) and (arsc_ep.get("urls") or arsc_ep.get("domains")):
                        extra_ep_parts.append(arsc_ep)
                del arsc_raw
            except ZIP_ERRORS:
                pass

        resolved_ids = arsc_info_res.get("resolvedIds") if isinstance(arsc_info_res.get("resolvedIds"), dict) else {}
        def _resolve_ref(val: Any) -> str:
            if isinstance(val, str) and val.startswith("@0x"):
                try:
                    rid = int(val[1:], 16)
                    if rid in resolved_ids:
                        return str(resolved_ids[rid])
                except ValueError:
                    pass
            return ""

        resolved_nsc_path = _resolve_ref(m_dict.get("networkSecurityConfig"))
        if not m_dict.get("label"):
            lbl_val = _resolve_ref(m_dict.get("labelRef"))
            if lbl_val:
                m_dict["label"] = lbl_val
        if meta_data and resolved_ids:
            for mk, mv in list(meta_data.items()):
                rv = _resolve_ref(mv)
                if rv:
                    meta_data[mk] = rv

        # network_security_config.xml 明文流量与用户证书信任解析（优先精确命中 @0x 解析出的路径）
        if m_dict and (
            m_dict.get("networkSecurityConfig")
            or resolved_nsc_path
            or "res/xml/network_security_config.xml" in safe_by_name
        ):
            try:
                from .axml import parse_network_security_config
                exact_zi = safe_by_name.get(resolved_nsc_path) if resolved_nsc_path else None
                if exact_zi is not None and 0 < exact_zi.file_size <= 256 * 1024:
                    detail = parse_network_security_config(read_zip_member(zf, exact_zi))
                    if detail is not None:
                        detail["entry"] = exact_zi.filename
                        m_dict["networkSecurityDetail"] = detail
                if "networkSecurityDetail" not in m_dict and not resolved_nsc_path:
                    xml_candidates = [
                        i for i in safe
                        if i.filename.startswith("res/xml/")
                        and i.filename.endswith(".xml")
                        and 0 < i.file_size <= 256 * 1024
                    ]
                    xml_candidates.sort(key=lambda info: (0 if info.filename == "res/xml/network_security_config.xml" else 1, info.filename))
                    for xi in xml_candidates:
                        detail = parse_network_security_config(read_zip_member(zf, xi))
                        if detail is not None:
                            detail["entry"] = xi.filename
                            m_dict["networkSecurityDetail"] = detail
                            break
            except Exception:
                pass

        # 破壳通道 2：AndroidManifest <meta-data> SDK 还原与原始 Application 提取
        meta_pierce = pierce_manifest_metadata(meta_data)
        real_app_cls = str(meta_pierce.get("realApplication") or "")

        app_cls = str(m_dict.get("applicationName") or "")
        eff_app_cls = real_app_cls or app_cls
        prov_cls = {
            str(c.get("name") or "")
            for c in (m_dict.get("components") or [])
            if isinstance(c, dict) and c.get("kind") == "provider" and c.get("name")
        }

        api_acc = ApiAcc()
        api_budget = _MAX_DEX_ENTRY
        api_scanned = []

        dex_counts: Dict[str, int] = {}
        dex_scanned = []
        dex_skipped = 0
        dex_total_read = 0
        dex_max_total = 260 * 1024 * 1024

        dg_results = []
        extra_gate_methods = set()
        dg_truncated = False

        uni_hits = set()
        uni_budget = 8 * 1024 * 1024
        uni_max_file = 4 * 1024 * 1024

        _MAX_LIBAPP_BYTES = 32 * 1024 * 1024
        primary_libapp = ""
        for i in safe:
            fn = i.filename
            if fn.startswith("lib/") and fn.endswith("/libapp.so") and 0 < i.file_size <= _MAX_LIBAPP_BYTES:
                if fn == "lib/arm64-v8a/libapp.so":
                    primary_libapp = fn
                    break
                if not primary_libapp:
                    primary_libapp = fn

        extra_flutter_channels = set()
        flutter_plugins = set()
        _FLUTTER_NOTICE_CHANNEL_MAP = {
            "geolocator": "flutter.baseflow.com/geolocator",
            "amap_flutter_location": "amap_flutter_location",
            "device_info_plus": "dev.fluttercommunity.plus/device_info",
            "jpush_flutter": "jpush_flutter",
            "fluwx": "fluwx",
            "tobias": "tobias",
            "sensors_analytics_flutter_plugin": "sensors_analytics_flutter_plugin",
        }
        _FLUTTER_KNOWN_PLUGINS = frozenset({
            "geolocator", "amap_flutter_map", "amap_flutter_location",
            "device_info_plus", "jpush_flutter", "fluwx", "tobias",
            "sensors_analytics_flutter_plugin", "flutter_inappwebview",
            "webview_flutter_android", "mobile_scanner", "permission_handler",
            "share_plus", "connectivity_plus", "workmanager",
        })

        # 按自然数字顺序排好 Multi-DEX（classes.dex, classes2.dex, ..., classes10.dex, assets/*.dex），避免主包被挤出预算
        dex_infos = sorted(
            (i for i in safe if not i.filename.endswith("/") and i.filename.lower().endswith(".dex")),
            key=lambda i: dex_sort_key(i.filename),
        )
        non_dex_infos = [
            i for i in safe if not i.filename.endswith("/") and not i.filename.lower().endswith(".dex")
        ]
        ordered_safe = dex_infos + non_dex_infos

        chunk_sz = _DEX_CHUNK
        for info in ordered_safe:
            name = info.filename
            low = name.lower()
            is_dex = low.endswith(".dex")
            is_so = low.endswith(".so")
            is_primary_libapp = bool(primary_libapp) and name == primary_libapp
            is_flutter_notices = name == "assets/flutter_assets/NOTICES.Z" and 0 < info.file_size <= 2 * 1024 * 1024
            need_pol = (
                (0 < info.file_size <= _MAX_SO_POLICY_FILE and so_policy_budget > 0)
                if (is_so and not is_primary_libapp)
                else (low.endswith(_TEXTY) and policy_budget > 0)
            )
            need_uni = (
                name.startswith("assets/apps/")
                and name.endswith(("/www/app-service.js", "/www/app-view.js"))
                and 0 < info.file_size <= uni_max_file
                and uni_budget > 0
            )
            if is_primary_libapp:
                try:
                    with zf.open(info) as fh:
                        if need_pol:
                            policy_scanned.append(name)
                        la_parts = []
                        la_read = 0
                        while la_read < _MAX_LIBAPP_BYTES:
                            b = fh.read(min(chunk_sz, _MAX_LIBAPP_BYTES - la_read))
                            if not b:
                                break
                            la_read += len(b)
                            la_parts.append(b)
                            if need_pol and policy_budget > 0:
                                ps = b if len(b) <= policy_budget else b[:policy_budget]
                                policy_budget -= len(ps)
                                policy_acc.feed(ps)
                        if la_parts:
                            raw_libapp = b"".join(la_parts)
                            del la_parts
                            ep_la = endpoints_mod.extract_endpoints([raw_libapp])
                            if ep_la.get("urls") or ep_la.get("domains"):
                                extra_ep_parts.append(ep_la)
                            for tok, tb in _FLUTTER_CHANNEL_BYTES:
                                if tb in raw_libapp:
                                    extra_flutter_channels.add(tok)
                            del raw_libapp
                except ZIP_ERRORS:
                    pass
                if need_pol:
                    policy_acc.flush()
            elif is_flutter_notices:
                try:
                    with zf.open(info) as fh:
                        raw_nz = fh.read(2 * 1024 * 1024)
                    if need_pol and policy_budget > 0:
                        policy_scanned.append(name)
                        ps = raw_nz if len(raw_nz) <= policy_budget else raw_nz[:policy_budget]
                        policy_budget -= len(ps)
                        policy_acc.feed(ps)
                        policy_acc.flush()
                    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    ntxt = dec.decompress(raw_nz, 8 * 1024 * 1024).decode("utf-8", "ignore")
                    sep = "-" * 80
                    for blk in ntxt.split(sep):
                        for ln in blk.splitlines()[:3]:
                            pkg_tok = ln.strip()
                            if pkg_tok and len(pkg_tok) < 60 and " " not in pkg_tok:
                                if pkg_tok in _FLUTTER_KNOWN_PLUGINS:
                                    flutter_plugins.add(pkg_tok)
                                ch = _FLUTTER_NOTICE_CHANNEL_MAP.get(pkg_tok)
                                if ch:
                                    extra_flutter_channels.add(ch)
                                break
                except (*ZIP_ERRORS, zlib.error):
                    pass
            elif is_dex:
                need_api = api_budget > 0
                can_full_dex = info.file_size <= _MAX_DEX_ENTRY and dex_total_read < dex_max_total
                if not can_full_dex:
                    dex_skipped += max(0, info.file_size)
                    dg_truncated = True
                    # 超限分包仍轻量探测前置合规门禁方法签名，减少多 DEX 误报
                    if 0 < info.file_size <= 24 * 1024 * 1024:
                        try:
                            with zf.open(info) as fh:
                                raw_skip = fh.read(24 * 1024 * 1024)
                            extra_gate_methods.update(scan_raw_dex_gate_methods(raw_skip))
                            if need_pol and policy_budget > 0:
                                policy_scanned.append(name)
                                ps = raw_skip if len(raw_skip) <= policy_budget else raw_skip[:policy_budget]
                                policy_budget -= len(ps)
                                policy_acc.feed(ps)
                                policy_acc.flush()
                            if need_api and api_budget > 0:
                                api_scanned.append(name)
                                as_ = raw_skip if len(raw_skip) <= api_budget else raw_skip[:api_budget]
                                api_budget -= len(as_)
                                api_acc.feed(as_)
                                api_acc.flush()
                        except ZIP_ERRORS:
                            pass
                    continue
                try:
                    with zf.open(info) as fh:
                        dex_parts = []
                        dex_entry_read = 0
                        while True:
                            rem_dex = min(_MAX_DEX_ENTRY - dex_entry_read, dex_max_total - dex_total_read)
                            if rem_dex <= 0:
                                break
                            b = fh.read(min(chunk_sz, rem_dex))
                            if not b:
                                break
                            dex_entry_read += len(b)
                            dex_total_read += len(b)
                            dex_parts.append(b)
                        if can_full_dex and dex_parts:
                            raw_dex = dex_parts[0] if len(dex_parts) == 1 else b"".join(dex_parts)
                            del dex_parts
                            # 优先直接读取 DEX type_ids 表（跳过 260MB 原始字节正则），失败回退流式正则
                            from .dex import dex_string_data_span, scan_dex_stream, scan_dex_type_ids
                            dex_part_counts = scan_dex_type_ids(raw_dex, seg_len=2, keep_noise=False, max_seg_len=5)
                            if dex_part_counts is None:
                                dex_part_counts = scan_dex_stream([raw_dex], seg_len=2, keep_noise=False, max_seg_len=5)
                            for k, v in dex_part_counts.items():
                                dex_counts[k] = dex_counts.get(k, 0) + v
                            dex_scanned.append(name)

                            # 仅对 DEX 字符串池区间做 policy_scan 与 api_scan，跳过 ~80% 二进制 Dalvik 指令流
                            span = dex_string_data_span(raw_dex)
                            str_blob = raw_dex[span[0]:span[1]] if span is not None else raw_dex
                            if need_pol and policy_budget > 0:
                                policy_scanned.append(name)
                                ps = str_blob if len(str_blob) <= policy_budget else str_blob[:policy_budget]
                                policy_budget -= len(ps)
                                policy_acc.feed(ps)
                                policy_acc.flush()
                            if need_api and api_budget > 0:
                                api_scanned.append(name)
                                as_ = str_blob if len(str_blob) <= api_budget else str_blob[:api_budget]
                                api_budget -= len(as_)
                                api_acc.feed(as_)
                                api_acc.flush()

                            if len(raw_dex) <= _MAX_DEX_ENTRY:
                                try:
                                    dg_results.append((
                                        name,
                                        analyze_dex_bytes(
                                            raw_dex, dex_name=name,
                                            app_class=eff_app_cls, provider_classes=prov_cls,
                                        ),
                                    ))
                                except Exception as exc:
                                    out["dexGraphError"] = "%s: %s" % (type(exc).__name__, exc)
                            del raw_dex
                except ZIP_ERRORS:
                    pass
                if need_pol:
                    policy_acc.flush()
                if need_api:
                    api_acc.flush()
            elif need_pol or need_uni:
                try:
                    with zf.open(info) as fh:
                        if need_pol:
                            policy_scanned.append(name)
                        uni_buf = [] if need_uni else None
                        uni_read = 0
                        while (need_pol and (so_policy_budget if is_so else policy_budget) > 0) or (need_uni and uni_read < uni_max_file and uni_budget > 0):
                            rem_pol = (so_policy_budget if is_so else policy_budget) if need_pol else 0
                            rem_uni = min(uni_max_file - uni_read, uni_budget) if need_uni else 0
                            to_read = min(chunk_sz, max(rem_pol, rem_uni))
                            if to_read <= 0:
                                break
                            b = fh.read(to_read)
                            if not b:
                                break
                            if need_pol and rem_pol > 0:
                                ps = b if len(b) <= rem_pol else b[:rem_pol]
                                if is_so:
                                    so_policy_budget -= len(ps)
                                else:
                                    policy_budget -= len(ps)
                                policy_acc.feed(ps)
                            if uni_buf is not None and rem_uni > 0:
                                us = b if len(b) <= rem_uni else b[:rem_uni]
                                uni_read += len(us)
                                uni_budget -= len(us)
                                uni_buf.append(us)
                        if uni_buf:
                            txt = b"".join(uni_buf).decode("utf-8", "ignore")
                            for tok in _UNIAPP_API_TOKENS:
                                if tok in txt:
                                    uni_hits.add(tok)
                except ZIP_ERRORS:
                    pass
                if need_pol:
                    policy_acc.flush()

        # 破壳通道 3：伪装/嵌套 DEX + 加固/VMP 包原生 JNI .so 切片破壳
        pre_packed = bool(detect_packer_and_frameworks(out, "android").get("packed"))
        native_pierce = pierce_disguised_dex_and_native(
            zf, safe,
            is_packed=pre_packed,
            primary_libapp=primary_libapp,
            api_acc=api_acc,
            dex_counts=dex_counts,
            analyze_dex_fn=analyze_dex_bytes,
            dg_results=dg_results,
            app_cls=eff_app_cls,
            prov_cls=prov_cls,
        )
        np_ep = native_pierce.get("endpoints")
        if isinstance(np_ep, dict) and (np_ep.get("urls") or np_ep.get("domains")):
            extra_ep_parts.append(np_ep)
        for sname in native_pierce.get("apiScanned") or []:
            if sname not in api_scanned:
                api_scanned.append(sname)

        pierce_sdk_ids = sorted(
            set(meta_pierce.get("sdkIds") or [])
            | set(arsc_info_res.get("arscSdkIds") or [])
        )
        out["pierce"] = {
            "arscStrings": int(arsc_info_res.get("stringCount") or 0),
            "metaSdkIds": list(meta_pierce.get("sdkIds") or []),
            "arscSdkIds": list(arsc_info_res.get("arscSdkIds") or []),
            "sdkIds": pierce_sdk_ids,
            "arscShakeHints": bool(arsc_info_res.get("arscShakeHints")),
            "realApplication": real_app_cls,
            "hiddenDex": list(native_pierce.get("hiddenDex") or []),
            "jniPackages": list(native_pierce.get("jniPackages") or []),
            "nativeDomainsCount": int(native_pierce.get("nativeDomainsCount") or 0),
        }

        policy_acc.flush()
        if arsc_scanned_ok:
            policy_acc.merge_from(arsc_policy_acc)
            policy_scanned.append("resources.arsc")
        api_acc.flush()
        out["policyEntry"] = finalize_policy_acc(policy_acc, scanned=policy_scanned, skipped="")
        out["apiRefs"] = {
            "hits": api_acc.result(),
            "scanned": api_scanned,
            "truncated": api_budget <= 0,
            "error": "",
        }
        out["packages"] = packages_from_counts(dex_counts)
        out["dexFiles"] = dex_scanned
        out["dexSkipped"] = dex_skipped

        try:
            dg = merge_dex_graph_results(
                dg_results, truncated=dg_truncated, extra_gate_methods=extra_gate_methods,
            )
            if extra_flutter_channels:
                dg["flutterChannels"] = sorted(set(dg.get("flutterChannels") or []) | extra_flutter_channels)
            eps = dg.pop("endpoints", None)
            if extra_ep_parts:
                eps = endpoints_mod.merge_endpoints(*([eps] if eps else []), *extra_ep_parts)
            out["dexGraph"] = dg
            out["autoStart"] = extract_autostart_signals(out.get("manifest"), dg.get("schedulingCalls"))
            if eps:
                out["endpoints"] = eps
            if flutter_plugins:
                out["flutterPlugins"] = sorted(flutter_plugins)
        except Exception as exc:
            out["dexGraphError"] = "%s: %s" % (type(exc).__name__, exc)

        # v2.2：加固壳/跨端容器识别与业务功能画像提取
        try:
            from . import judge as _judge_mod
            if uni_hits:
                out["packer"] = {"crossPlatformApis": sorted(uni_hits)}
            detected_sdks = _judge_mod._detect_sdks(_judge_mod._facts(out), "android")  # noqa: SLF001
            out["packer"] = detect_packer_and_frameworks(out, "android", detected_sdks=detected_sdks)
            out["features"] = extract_business_features(out, "android", detected_sdks=detected_sdks)
        except Exception as exc:
            out.setdefault("packer", {"packed": False, "packers": [], "frameworks": [], "crossPlatformApis": [], "warning": ""})
            out.setdefault("features", [])
            out["featuresError"] = "%s: %s" % (type(exc).__name__, exc)

    return out


def _parse_apk(data: bytes) -> Dict[str, Any]:
    """解析 APK bytes（兼容内存字节调用）。"""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            zf = zipfile.ZipFile(io.BytesIO(data))
    except ZIP_ERRORS as exc:
        return {
            "format": "apk",
            "size": len(data),
            "entries": [],
            "manifest": None,
            "manifestError": "",
            "packages": [],
            "dexFiles": [],
            "dexSkipped": 0,
            "assets": [],
            "nativeLibs": [],
            "appSize": _human_size(len(data)),
            "signature": None,
            "error": "not a valid zip: %s" % exc,
        }
    return _parse_apk_zf(zf, len(data))


def _parse_wxapkg(data: bytes, wxid: str = "") -> Dict[str, Any]:
    """小程序包：复用 wxapkg.parse_wxapkg（支持标准/变体头部与 V1MMWX 离线解密）。"""
    from .wxapkg import parse_wxapkg
    return parse_wxapkg(data, wxid=wxid)


def _select_latest_version_wx_entries(items):
    """若多个 (path_str, payload) 分布在纯数字版本子目录下（如 2448/ vs 2442/），仅选最新版本。"""
    grouped = {}
    for path_str, payload in items:
        norm = path_str.replace("\\", "/")
        parts = [seg for seg in norm.split("/") if seg]
        if len(parts) >= 2 and parts[-2].isdigit():
            parent = "/".join(parts[:-2])
            ver = int(parts[-2])
        else:
            parent = "/".join(parts[:-1])
            ver = -1
        grouped.setdefault(parent, []).append((ver, path_str, payload))
    selected = []
    for _parent, entries in grouped.items():
        num_vers = [v for v, _, _ in entries if v >= 0]
        if num_vers:
            max_v = max(num_vers)
            selected.extend((p, pl) for v, p, pl in entries if v == max_v)
        else:
            selected.extend((p, pl) for _, p, pl in entries)
    return selected


def _looks_like_wxapkg_zip(zf: zipfile.ZipFile) -> bool:
    try:
        for n in zf.namelist():
            if not safe_name(n) or "__MACOSX/" in n or n.rsplit("/", 1)[-1] == ".DS_Store":
                continue
            low = n.lower()
            if low.endswith((".wxapkg", ".wxa")):
                return True
    except ZIP_ERRORS:
        return False
    return False


def _parse_wxapkg_zf(zf: zipfile.ZipFile, total_size: int, name: str, wxid: str = "") -> Dict[str, Any]:
    """从 zip 归档中提取并合并一个或多个 .wxapkg/.wxa 分包（自动挑最新数字版本并推断 wxid）。"""
    from .limits import MAX_FILE_SIZE
    from .wxapkg import extract_wxid_from_hint, parse_multi

    with zf:
        infos = zf.infolist()
        check_entries(len(infos))
        cands = []
        for i in infos:
            if i.is_dir() or not safe_name(i.filename):
                continue
            if "__MACOSX/" in i.filename or i.filename.rsplit("/", 1)[-1] == ".DS_Store":
                continue
            if i.filename.lower().endswith((".wxapkg", ".wxa")):
                cands.append((i.filename, i))
        chosen = _select_latest_version_wx_entries(cands)
        if not chosen:
            return {"format": "zip", "size": total_size, "name": name, "error": "zip 中未找到有效的 .wxapkg/.wxa 文件"}

        raws = []
        part_names = []
        eff_wxid = wxid.strip() or extract_wxid_from_hint(name, *(fn for fn, _ in chosen))
        uncompressed_total = 0
        for fn, info in chosen:
            check_entry_size(info.file_size)
            uncompressed_total += int(info.file_size or 0)
            if uncompressed_total > MAX_FILE_SIZE:
                raise ValueError("解压后的分包总大小超过上限")
            raws.append(read_zip_member(zf, info))
            part_names.append(fn)
        res = parse_multi(raws, wxid=eff_wxid, part_names=part_names)
        res.setdefault("name", name)
        return res


def parse_bytes(data, name: str = "artifact", wxid: str = "", parts=None) -> Dict[str, Any]:
    """按内容判定格式并解析。判定顺序：多文件 wxapkg → wxapkg 首字节/V1MMWX → zip → 未知。

    支持 bytes / bytearray / memoryview，ZIP 类安装包走零拷贝流式视图避免双倍内存。
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("artifact must be bytes")
    mv = memoryview(data)
    if mv.ndim != 1:
        mv.release()
        raise ValueError("artifact must be 1-D byte buffer")
    mv_b = mv.cast("B") if mv.format != "B" else mv
    try:
        total_size = len(mv_b)
        check_size(total_size)
        head = mv_b[:32].tobytes()

        from .wxapkg import extract_wxid_from_hint, parse_multi
        if isinstance(parts, list) and parts:
            part_names = []
            slices = []
            cursor = 0
            for entry in parts:
                if not isinstance(entry, dict):
                    raise ValueError("分包元数据必须是对象")
                pname = str(entry.get("name") or "").strip() or ("part_%d.wxapkg" % (len(slices) + 1))
                try:
                    psize = int(entry.get("size"))
                except (TypeError, ValueError):
                    raise ValueError("分包大小非法：%s" % pname)
                if psize < 0 or cursor + psize > total_size:
                    raise ValueError("分包字节范围越界：%s" % pname)
                chunk = mv_b[cursor:cursor + psize].tobytes()
                if not _looks_like_wxapkg(chunk[:32]):
                    raise ValueError("多文件合并仅支持微信小程序包（.wxapkg / .wxa），无效文件：%s" % pname)
                cursor += psize
                part_names.append(pname)
                slices.append(chunk)
            if cursor != total_size:
                raise ValueError("分包总字节数与上传体积不一致")
            eff_wxid = str(wxid or "").strip() or extract_wxid_from_hint(name, *part_names)
            result = parse_multi(slices, wxid=eff_wxid, part_names=part_names)
            result.setdefault("name", name)
            return result

        if _looks_like_wxapkg(head):
            raw_bytes = data if isinstance(data, bytes) else mv_b.tobytes()
            eff_wxid = str(wxid or "").strip() or extract_wxid_from_hint(name)
            result = _parse_wxapkg(raw_bytes, wxid=eff_wxid)
            result.setdefault("name", name)
            if "policyEntry" not in result:
                try:
                    from .policy_scan import scan_bytes
                    result["policyEntry"] = scan_bytes(raw_bytes)
                except Exception as exc:
                    result["policyEntry"] = {"hasEntry": False, "error": str(exc)[:200]}
            return result

        if _looks_like_zip(head):
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", UserWarning)
                    reader = _MemViewReader(mv_b)
                    try:
                        with zipfile.ZipFile(reader) as zf:
                            if _looks_like_ipa(zf):
                                from .ipa import parse_ipa_zf
                                return parse_ipa_zf(zf, total_size, name)
                            from .hap import looks_like_hap, looks_like_harmony_app, parse_hap_zf, parse_harmony_app_zf
                            if looks_like_hap(zf):
                                sig_tail = mv_b[max(0, total_size - 4 * 1024 * 1024):].tobytes()
                                return parse_hap_zf(zf, total_size, name, sig_bytes=sig_tail)
                            if looks_like_harmony_app(zf):
                                return parse_harmony_app_zf(zf, total_size, name)
                            if _looks_like_apk(zf):
                                result = _parse_apk_zf(zf, total_size)
                                result["name"] = name
                                return result
                            if _looks_like_wxapkg_zip(zf):
                                eff_wxid = str(wxid or "").strip() or extract_wxid_from_hint(name)
                                return _parse_wxapkg_zf(zf, total_size, name, wxid=eff_wxid)
                    finally:
                        reader.close()
            except ZIP_ERRORS:
                pass
            # 是 zip 但不是安装包：如实说明，不猜
            return {"format": "zip", "size": total_size, "name": name,
                    "error": "zip 里既没有 AndroidManifest.xml、Payload/*.app、module.json 也没有 .wxapkg，"
                             "无法按 APK / IPA / HAP / WXAPKG 解析"}

        if head[:4] == b"dex\n":
            return {"format": "dex", "size": total_size, "name": name,
                    "error": "单独 dex 不含 Manifest，请提供完整 APK"}

        return {"format": "unknown", "size": total_size, "name": name,
                "header": head[:8].hex(),
                "error": "无法识别的文件格式（支持 .apk / .ipa / .hap / .wxapkg / 分包 .zip）"}
    finally:
        if mv_b is not mv:
            mv_b.release()
        mv.release()


def parse_file(path, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """流式文件解析入口：支持单文件（APK/IPA/HAP/WXAPKG/分包 ZIP）与微信小程序包目录（自动选最新数字版本）。"""
    p = Path(path)
    wxid = ""
    if isinstance(options, dict) and isinstance(options.get("wxid"), str):
        wxid = options["wxid"].strip()

    from .wxapkg import extract_wxid_from_hint, parse_multi

    if p.is_dir():
        cands = []
        for child in sorted(p.rglob("*")):
            if child.is_file() and child.suffix.lower() in (".wxapkg", ".wxa"):
                rel = child.relative_to(p).as_posix()
                cands.append((rel, child))
        chosen = _select_latest_version_wx_entries(cands)
        if not chosen:
            raise ValueError("目录中未找到 .wxapkg / .wxa 文件: %s" % path)
        total = 0
        raws = []
        part_names = []
        for rel, fp in chosen:
            total += fp.stat().st_size
            check_size(total)
            raws.append(fp.read_bytes())
            part_names.append(rel)
        eff_wxid = wxid or extract_wxid_from_hint(str(p), *(rel for rel, _ in chosen))
        result = parse_multi(raws, wxid=eff_wxid, part_names=part_names)
        result.setdefault("name", p.name)
        return result

    if not p.is_file():
        raise ValueError("artifact path must be a regular file or wxapkg directory: %s" % path)
    fsize = p.stat().st_size
    check_size(fsize)

    with p.open("rb") as fh:
        head = fh.read(32)

    if _looks_like_wxapkg(head):
        eff_wxid = wxid or extract_wxid_from_hint(str(p))
        return parse_bytes(p.read_bytes(), p.name, wxid=eff_wxid)

    if _looks_like_zip(head):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(p) as zf:
                    if _looks_like_ipa(zf):
                        from .ipa import parse_ipa_zf
                        return parse_ipa_zf(zf, fsize, p.name)
                    from .hap import looks_like_hap, looks_like_harmony_app, parse_hap_zf, parse_harmony_app_zf
                    if looks_like_hap(zf):
                        sig_tail = None
                        try:
                            with p.open("rb") as sfh:
                                read_back = min(fsize, 4 * 1024 * 1024)
                                sfh.seek(fsize - read_back)
                                sig_tail = sfh.read(read_back)
                        except OSError:
                            sig_tail = None
                        return parse_hap_zf(zf, fsize, p.name, sig_bytes=sig_tail)
                    if looks_like_harmony_app(zf):
                        return parse_harmony_app_zf(zf, fsize, p.name)
                    if _looks_like_apk(zf):
                        result = _parse_apk_zf(zf, fsize)
                        result["name"] = p.name
                        return result
                    if _looks_like_wxapkg_zip(zf):
                        eff_wxid = wxid or extract_wxid_from_hint(str(p))
                        return _parse_wxapkg_zf(zf, fsize, p.name, wxid=eff_wxid)
        except ZIP_ERRORS:
            pass
        return {
            "format": "zip", "size": fsize, "name": p.name,
            "error": "zip 里既没有 AndroidManifest.xml、Payload/*.app、module.json 也没有 .wxapkg，"
                     "无法按 APK / IPA / HAP / WXAPKG 解析",
        }

    if head[:4] == b"dex\n":
        return {"format": "dex", "size": fsize, "name": p.name,
                "error": "单独 dex 不含 Manifest，请提供完整 APK"}

    return {"format": "unknown", "size": fsize, "name": p.name,
            "header": head[:8].hex(),
            "error": "无法识别的文件格式（支持 .apk / .ipa / .hap / .wxapkg / 分包 .zip）"}


# 兼容旧调用名
analyze_bytes = parse_bytes
analyze_file = parse_file
parse_artifact = parse_file


__all__ = ["parse_bytes", "parse_file", "parse_artifact",
           "analyze_bytes", "analyze_file"]
