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

        # 隐私政策入口痕迹：整个包（含 dex / assets）都扫，
        # 入口常被放在 assets 的 H5 配置里而不是 dex 里。
        try:
            from .policy_scan import scan_zip
            out["policyEntry"] = scan_zip(zf)
        except Exception as exc:
            out["policyEntry"] = {"hasEntry": False, "error": str(exc)[:200]}

        # 敏感 API 引用痕迹：只扫 dex（方法名是 Java 符号，
        # so 里是另一个命名空间，扫了只有噪声）。
        try:
            from .api_scan import scan_zip as scan_api_zip
            out["apiRefs"] = scan_api_zip(zf, max_bytes=_MAX_DEX_ENTRY)
        except Exception as exc:
            out["apiRefs"] = {"hits": [], "scanned": [], "error": str(exc)[:200]}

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

        # dex 包名：只扫 dex，不扫 so（so 里字符串噪声太大）
        try:
            from .dex import packages_from_counts, scan_apk_dex
            counts, scanned, skipped = scan_apk_dex(zf, max_dex_bytes=_MAX_DEX_ENTRY)
            out["packages"] = packages_from_counts(counts)
            out["dexFiles"] = scanned
            out["dexSkipped"] = skipped
        except Exception as exc:
            out["dexError"] = "%s: %s" % (type(exc).__name__, exc)

        # v2.1/v2.2/v2.3 深度分析：DEX 轻量结构化调用链、SDK 合规门禁、启动期风险（含 ContentProvider）、自启动信号与网络端点提取
        try:
            from .dex_graph import analyze_apk_dex_graph, extract_autostart_signals
            m_dict = out.get("manifest") if isinstance(out.get("manifest"), dict) else {}
            app_cls = str(m_dict.get("applicationName") or "")
            prov_cls = {
                str(c.get("name") or "")
                for c in (m_dict.get("components") or [])
                if isinstance(c, dict) and c.get("kind") == "provider" and c.get("name")
            }
            dg = analyze_apk_dex_graph(zf, max_dex_bytes=_MAX_DEX_ENTRY, app_class=app_cls, provider_classes=prov_cls)
            eps = dg.pop("endpoints", None)
            out["dexGraph"] = dg
            out["autoStart"] = extract_autostart_signals(out.get("manifest"), dg.get("schedulingCalls"))
            if eps:
                out["endpoints"] = eps
        except Exception as exc:
            out["dexGraphError"] = "%s: %s" % (type(exc).__name__, exc)

        # v2.2：加固壳/跨端容器识别（含 uni-app JS 扫描）与业务功能画像提取
        try:
            from . import judge as _judge_mod
            from .features import detect_packer_and_frameworks, extract_business_features, scan_uniapp_js_zip
            uni_apis = scan_uniapp_js_zip(zf)
            if uni_apis:
                out["packer"] = {"crossPlatformApis": uni_apis}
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
