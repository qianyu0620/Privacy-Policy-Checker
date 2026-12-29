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
_MAX_DEX_ENTRY = 80 * 1024 * 1024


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


def _parse_apk(data: bytes) -> Dict[str, Any]:
    """解析 APK：Manifest（权限/组件/包名）+ dex 包名前缀 + SDK 资产指纹。"""
    out: Dict[str, Any] = {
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
        # 报告 2.1 表要的几格：包名在 manifest 里，签名/大小在这里补齐。
        # appSize 用人类可读串（真实报告写 "95.6M"），原始字节留在 size。
        "appSize": _human_size(len(data)),
        "signature": None,
    }
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            zf = zipfile.ZipFile(io.BytesIO(data))
    except ZIP_ERRORS as exc:
        out["error"] = "not a valid zip: %s" % exc
        return out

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

        # network_security_config.xml 明文流量与用户证书信任解析
        m_obj = out.get("manifest")
        if isinstance(m_obj, dict) and (
            m_obj.get("networkSecurityConfig")
            or any(i.filename == "res/xml/network_security_config.xml" for i in safe)
        ):
            try:
                from .axml import parse_network_security_config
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
                        m_obj["networkSecurityDetail"] = detail
                        break
            except Exception:
                pass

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
        from .dex import _CHUNK as _DEX_CHUNK, _OVERLAP as _DEX_OVERLAP, _TYPE_DESC, _record_match, packages_from_counts
        from .dex_graph import _FLUTTER_CHANNEL_BYTES, analyze_dex_bytes, extract_autostart_signals, merge_dex_graph_results
        from .features import _UNIAPP_API_TOKENS
        from .policy_scan import (
            _Acc as PolicyAcc,
            _MAX_SO_POLICY_FILE,
            _MAX_SO_POLICY_TOTAL,
            _TEXTY,
            _looks_binary_entry,
            finalize_policy_acc,
        )

        m_dict = out.get("manifest") if isinstance(out.get("manifest"), dict) else {}
        app_cls = str(m_dict.get("applicationName") or "")
        prov_cls = {
            str(c.get("name") or "")
            for c in (m_dict.get("components") or [])
            if isinstance(c, dict) and c.get("kind") == "provider" and c.get("name")
        }

        policy_acc = PolicyAcc()
        policy_budget = 64 * 1024 * 1024
        so_policy_budget = _MAX_SO_POLICY_TOTAL
        policy_scanned = []

        api_acc = ApiAcc()
        api_budget = _MAX_DEX_ENTRY
        api_scanned = []

        dex_counts: Dict[str, int] = {}
        dex_scanned = []
        dex_skipped = 0
        dex_total_read = 0
        dex_max_total = 160 * 1024 * 1024

        dg_results = []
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

        extra_ep_parts = []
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

        chunk_sz = _DEX_CHUNK
        for info in safe:
            name = info.filename
            if name.endswith("/"):
                continue
            low = name.lower()
            is_dex = low.endswith(".dex")
            is_so = low.endswith(".so")
            is_primary_libapp = bool(primary_libapp) and name == primary_libapp
            is_flutter_notices = name == "assets/flutter_assets/NOTICES.Z" and 0 < info.file_size <= 2 * 1024 * 1024
            need_pol = (
                (0 < info.file_size <= _MAX_SO_POLICY_FILE and so_policy_budget > 0)
                if (is_so and not is_primary_libapp)
                else ((low.endswith(_TEXTY) or _looks_binary_entry(name)) and policy_budget > 0)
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
                except (ZIP_ERRORS, zlib.error):
                    pass
            elif is_dex:
                need_api = api_budget > 0
                can_full_dex = info.file_size <= _MAX_DEX_ENTRY and dex_total_read < dex_max_total
                if not (need_pol or need_api or can_full_dex):
                    dex_skipped += max(0, info.file_size)
                    dg_truncated = True
                    continue
                if not can_full_dex:
                    dex_skipped += max(0, info.file_size)
                    dg_truncated = True
                try:
                    with zf.open(info) as fh:
                        if need_pol:
                            policy_scanned.append(name)
                        if need_api:
                            api_scanned.append(name)
                        dex_parts = [] if can_full_dex else None
                        dex_entry_read = 0
                        dex_carry = b""
                        dex_part_counts: Dict[str, int] = {}
                        dex_hit_cap = False
                        while True:
                            rem_dex = min(_MAX_DEX_ENTRY - dex_entry_read, dex_max_total - dex_total_read) if can_full_dex else 0
                            rem_max = max(
                                rem_dex if can_full_dex else 0,
                                policy_budget if need_pol else 0,
                                api_budget if need_api else 0,
                            )
                            if rem_max <= 0:
                                break
                            b = fh.read(min(chunk_sz, rem_max))
                            if not b:
                                break
                            if can_full_dex:
                                dex_slice = b if len(b) <= rem_dex else b[:rem_dex]
                                if dex_slice:
                                    dex_entry_read += len(dex_slice)
                                    dex_total_read += len(dex_slice)
                                    dex_parts.append(dex_slice)
                                    # 流式包名扫描
                                    buf = dex_carry + dex_slice if dex_carry else dex_slice
                                    if len(buf) <= _DEX_OVERLAP:
                                        dex_carry = buf
                                    else:
                                        safe_end = len(buf) - _DEX_OVERLAP
                                        cut = safe_end
                                        for m in _TYPE_DESC.finditer(buf):
                                            if m.start() >= safe_end:
                                                break
                                            _record_match(m, dex_part_counts, 2, False, max_seg_len=5)
                                            if m.end() > cut:
                                                cut = m.end()
                                        dex_carry = buf[cut:]
                                elif not dex_hit_cap and rem_dex <= 0:
                                    dex_hit_cap = True
                            if need_pol and policy_budget > 0:
                                ps = b if len(b) <= policy_budget else b[:policy_budget]
                                policy_budget -= len(ps)
                                policy_acc.feed(ps)
                            if need_api and api_budget > 0:
                                as_ = b if len(b) <= api_budget else b[:api_budget]
                                api_budget -= len(as_)
                                api_acc.feed(as_)
                        if can_full_dex:
                            if dex_carry:
                                for m in _TYPE_DESC.finditer(dex_carry):
                                    _record_match(m, dex_part_counts, 2, False, max_seg_len=5)
                            for k, v in dex_part_counts.items():
                                dex_counts[k] = dex_counts.get(k, 0) + v
                            dex_scanned.append(name)
                            if dex_parts is not None and dex_entry_read <= _MAX_DEX_ENTRY:
                                raw_dex = b"".join(dex_parts)
                                del dex_parts
                                if len(raw_dex) <= _MAX_DEX_ENTRY:
                                    try:
                                        dg_results.append((
                                            name,
                                            analyze_dex_bytes(
                                                raw_dex, dex_name=name,
                                                app_class=app_cls, provider_classes=prov_cls,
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

        policy_acc.flush()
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
            dg = merge_dex_graph_results(dg_results, truncated=dg_truncated)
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
            from .features import detect_packer_and_frameworks, extract_business_features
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


def _parse_wxapkg(data: bytes, wxid: str = "") -> Dict[str, Any]:
    """小程序包：复用 wxapkg.parse_wxapkg（支持标准/变体头部与 V1MMWX 离线解密）。"""
    from .wxapkg import parse_wxapkg
    return parse_wxapkg(data, wxid=wxid)


def parse_bytes(data: bytes, name: str = "artifact", wxid: str = "") -> Dict[str, Any]:
    """按内容判定格式并解析。判定顺序：wxapkg 首字节/V1MMWX → zip → 未知。"""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("artifact must be bytes")
    data = bytes(data)
    check_size(len(data))

    if _looks_like_wxapkg(data):
        result = _parse_wxapkg(data, wxid=wxid)
        result.setdefault("name", name)
        try:
            from .policy_scan import scan_bytes
            result["policyEntry"] = scan_bytes(data)
        except Exception as exc:
            result["policyEntry"] = {"hasEntry": False, "error": str(exc)[:200]}
        return result

    if _looks_like_zip(data):
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(io.BytesIO(data)) as zf:
                    if _looks_like_ipa(zf):
                        from .ipa import parse_ipa
                        return parse_ipa(data, name)
                    from .hap import looks_like_hap, parse_hap
                    if looks_like_hap(zf):
                        return parse_hap(data, name)
                    if _looks_like_apk(zf):
                        result = _parse_apk(data)
                        result["name"] = name
                        return result
        except ZIP_ERRORS:
            pass
        # 是 zip 但不是安装包：如实说明，不猜
        return {"format": "zip", "size": len(data), "name": name,
                "error": "zip 里既没有 AndroidManifest.xml、Payload/*.app 也没有 module.json，"
                         "无法按 APK / IPA / HAP 解析"}

    if data[:4] == b"dex\n":
        return {"format": "dex", "size": len(data), "name": name,
                "error": "单独 dex 不含 Manifest，请提供完整 APK"}

    return {"format": "unknown", "size": len(data), "name": name,
            "header": data[:8].hex(),
            "error": "无法识别的文件格式（支持 .apk / .ipa / .hap / .wxapkg）"}


def parse_file(path, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ValueError("artifact path must be a regular file: %s" % path)
    check_size(p.stat().st_size)
    wxid = ""
    if isinstance(options, dict) and isinstance(options.get("wxid"), str):
        wxid = options["wxid"].strip()
    return parse_bytes(p.read_bytes(), p.name, wxid=wxid)


# 兼容旧调用名
analyze_bytes = parse_bytes
analyze_file = parse_file
parse_artifact = parse_file


__all__ = ["parse_bytes", "parse_file", "parse_artifact",
           "analyze_bytes", "analyze_file"]
