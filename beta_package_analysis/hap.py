# -*- coding: utf-8 -*-
"""HarmonyOS NEXT（纯血鸿蒙）.hap / .hsp 安装包只读解析器（纯标准库）。

支持：
  * Stage 模型 `module.json`（及可选 `pack.info`）
  * 兼容旧版 FA 模型 `config.json`（含 `.abc` 字节码条目时识别）
  * `requestPermissions` 权限映射与敏感权限缺失 `reason` 核查
  * `abilities` / `extensionAbilities` 导出与 `skills` 外部跳转/回调动作（如 `wxentity.action.open`）
  * `.abc` 字节码及 `resources/rawfile/*` 中的 `@ohos.*` 敏感 Kit API、OHPM 第三方包与网络端点提取

安全边界：全程只读内存 bytes，不落盘、不执行代码，条目路径严格经 safe_name 校验。
"""
from __future__ import annotations

import io
import json
import re
import warnings
import zipfile
from typing import Any, Dict, List, Set, Tuple

from . import endpoints as endpoints_mod
from .limits import ZIP_ERRORS, check_entries, check_entry_size, read_zip_member
from .safety import safe_name

_MAX_ABC_BYTES = 80 * 1024 * 1024
_CHUNK = 8 * 1024 * 1024

# 鸿蒙敏感权限 -> (中文说明, 信息类型, harmony 规则号, 是否要求必须写明 reason)
HARMONY_PERMISSIONS: Dict[str, Tuple[str, str, List[str], bool]] = {
    "ohos.permission.LOCATION": ("精确位置信息", "位置信息", ["5.7.7.1"], True),
    "ohos.permission.APPROXIMATELY_LOCATION": ("模糊位置信息", "位置信息", ["5.7.7.1"], True),
    "ohos.permission.LOCATION_IN_BACKGROUND": ("后台持续定位", "位置信息（后台）", ["5.7.7.1", "5.3.3.2"], True),
    "ohos.permission.APP_TRACKING_CONSENT": ("应用跟踪授权（OAID）", "设备标识（OAID）", ["5.8.7.1", "5.7.3.1"], True),
    "ohos.permission.READ_PASTEBOARD": ("读取剪贴板", "剪贴板内容", ["5.5.1.8"], True),
    "ohos.permission.CAMERA": ("使用相机", "摄像头画面", ["5.7.9.1"], True),
    "ohos.permission.MICROPHONE": ("使用麦克风", "麦克风音频", ["5.7.9.1"], True),
    "ohos.permission.READ_CONTACTS": ("读取通讯录", "通讯录", ["5.7.6.1"], True),
    "ohos.permission.WRITE_CONTACTS": ("写入通讯录", "通讯录", ["5.7.6.1"], True),
    "ohos.permission.READ_CALENDAR": ("读取日历", "日历日程", ["5.7.1.1"], True),
    "ohos.permission.WRITE_CALENDAR": ("写入日历", "日历日程", ["5.7.1.1"], True),
    "ohos.permission.READ_IMAGEVIDEO": ("读取图片与视频", "相册图片/视频", ["5.7.11.1"], True),
    "ohos.permission.WRITE_IMAGEVIDEO": ("保存图片与视频", "相册图片/视频", ["5.7.11.1"], True),
    "ohos.permission.READ_MEDIA": ("读取媒体文件", "相册/媒体文件", ["5.7.11.1"], True),
    "ohos.permission.ACTIVITY_MOTION": ("健身运动传感器", "运动/传感器信息", ["5.7.10.1"], True),
    "ohos.permission.READ_HEALTH_DATA": ("读取健康数据", "健康体征数据", ["5.2.2.1"], True),
    "ohos.permission.ACCESS_BLUETOOTH": ("访问蓝牙设备", "周边蓝牙设备", ["5.7.7.1"], True),
    "ohos.permission.GET_WIFI_INFO": ("读取 WiFi 信息", "WiFi SSID/BSSID", ["5.7.7.1", "5.7.3.1"], False),
    "ohos.permission.DISTRIBUTED_DATASYNC": ("分布式数据同步", "跨设备同步数据", ["5.5.1.1"], True),
    "ohos.permission.KEEP_BACKGROUND_RUNNING": ("后台长时运行", "后台持续运行能力", ["5.3.3.2", "5.4.6.1"], False),
}

# 鸿蒙 .abc 字节码 / rawfile 中的敏感 Kit 与设备标识引用
HARMONY_MARKERS: List[Tuple[str, str, str, List[str], str]] = [
    ("@ohos.identifier.oaid", "鸿蒙 OAID 标识服务", "OAID 匿名设备标识", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("@kit.AdsKit", "鸿蒙 AdsKit 广告/OAID 服务", "OAID 广告标识与定向推荐", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("getAdvertisingId", "读取鸿蒙 OAID 广告标识", "OAID 广告标识", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("@ohos.pasteboard", "鸿蒙剪贴板服务", "剪贴板内容", ["5.5.1.8"], "需实测"),
    ("getSystemPasteboard", "读取鸿蒙系统剪贴板", "剪贴板内容", ["5.5.1.8"], "需实测"),
    ("@ohos.geoLocationManager", "鸿蒙位置服务", "经纬度/位置轨迹", ["5.7.7.1"], "需实测"),
    ("@kit.LocationKit", "鸿蒙 LocationKit 定位服务", "经纬度/位置轨迹", ["5.7.7.1"], "需实测"),
    ("@ohos.sensor", "鸿蒙传感器服务", "加速度计/陀螺仪（摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("@kit.SensorServiceKit", "鸿蒙 SensorServiceKit 传感器", "加速度计/陀螺仪（摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("@ohos.multimedia.camera", "鸿蒙相机服务", "摄像头画面", ["5.7.9.1"], "需实测"),
    ("@kit.CameraKit", "鸿蒙 CameraKit 相机服务", "摄像头画面", ["5.7.9.1"], "需实测"),
    ("@ohos.multimedia.audio", "鸿蒙音频服务", "麦克风音频", ["5.7.9.1"], "需实测"),
    ("@kit.AudioKit", "鸿蒙 AudioKit 音频服务", "麦克风音频", ["5.7.9.1"], "需实测"),
    ("@ohos.contact", "鸿蒙通讯录服务", "联系人信息", ["5.7.6.1"], "需实测"),
    ("@kit.ContactsKit", "鸿蒙 ContactsKit 通讯录", "联系人信息", ["5.7.6.1"], "需实测"),
    ("@ohos.calendarManager", "鸿蒙日历服务", "日程信息", ["5.7.1.1"], "需实测"),
    ("@kit.CalendarKit", "鸿蒙 CalendarKit 日历服务", "日程信息", ["5.7.1.1"], "需实测"),
    ("@ohos.telephony", "鸿蒙电话/SIM 服务", "运营商/通话信息", ["5.7.3.1"], "需实测"),
    ("@ohos.bundle.bundleManager", "鸿蒙应用包管理", "应用安装/查询能力", ["5.7.2.1"], "需实测"),
    ("getAllBundleInfo", "鸿蒙枚举已安装应用", "已安装应用列表", ["5.7.2.1"], "倾向不符合"),
    ("@ohos.privacyManager", "鸿蒙隐私管理接口", "隐私权限状态", ["5.1.3.6"], "需实测"),
    ("deviceInfo.ODID", "读取鸿蒙 ODID", "开发者匿名设备标识符（ODID）", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("AAID", "读取鸿蒙 AAID", "应用匿名标识（AAID）", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("updatePrivacyShow", "高德鸿蒙隐私弹窗告知前置", "SDK 合规前置门禁", ["5.2.1.7"], "需实测"),
    ("updatePrivacyAgree", "高德鸿蒙隐私同意前置", "SDK 合规前置门禁", ["5.2.1.7"], "需实测"),
]

_VAGUE_HARMONY_REASON_RE = re.compile(
    r"^(?:用于)?(?:提供)?(?:更好的?)?(?:服务|体验|功能|业务|使用|正常运行|应用运行|app运行|系统功能|优化体验)[。!！.\s]*$",
    re.I,
)


def _load_harmony_string_resources(zf: zipfile.ZipFile, by_name: Dict[str, zipfile.ZipInfo]) -> Dict[str, str]:
    """解析 resources/base/element/string.json 与 resources/zh*/element/string.json，用于还原 $string: 权限说明。"""
    strings: Dict[str, str] = {}
    candidates = [
        fn for fn in by_name
        if fn.endswith("/element/string.json")
        and (fn.startswith("resources/base/") or fn.startswith("resources/zh"))
    ]
    candidates.sort(key=lambda s: (0 if "/zh" in s else 1, s))
    for fn in candidates[:8]:
        info = by_name[fn]
        if info.file_size <= 0 or info.file_size > 2 * 1024 * 1024:
            continue
        try:
            data = json.loads(read_zip_member(zf, info).decode("utf-8", "replace"))
            for item in (data.get("string") if isinstance(data, dict) else []) or []:
                if not isinstance(item, dict):
                    continue
                k = str(item.get("name") or "").strip()
                v = str(item.get("value") or "").strip()
                if k and v and k not in strings:
                    strings[k] = v
        except Exception:
            continue
    return strings


def _is_vague_harmony_reason(reason: str) -> bool:
    r = (reason or "").strip()
    if not r or r.startswith("$string:"):
        return False
    if len(r) < 6:
        return True
    return bool(_VAGUE_HARMONY_REASON_RE.match(r))

_OHPM_RE = re.compile(rb"@[a-z][a-z0-9_-]{1,30}/[a-z][a-z0-9_.-]{1,50}")
_EXTRA_OHPM_TOKENS = (b"jpush-harmony-sdk",)
_IGNORE_OHPM_SCOPES = (b"@ohos/", b"@kit/", b"@types/", b"@arkts/")


def _human_size(n: int) -> str:
    if n <= 0:
        return ""
    if n < 1024:
        return "%dB" % n
    val = float(n)
    for unit in ("KB", "MB", "GB"):
        val /= 1024.0
        if val < 1024 or unit == "GB":
            return ("%.2f%s" if val < 10 else "%.1f%s") % (val, unit)
    return "%.1fGB" % val


def looks_like_hap(zf: zipfile.ZipFile) -> bool:
    """判断 ZIP 是否为 HarmonyOS NEXT `.hap` / `.hsp`。"""
    try:
        names = set(zf.namelist())
    except ZIP_ERRORS:
        return False
    if "AndroidManifest.xml" in names:
        return False
    if "module.json" in names:
        return True
    if "config.json" in names and any(n.endswith(".abc") for n in names):
        return True
    return False


def _scan_hap_bytecode_and_policy(
    zf: zipfile.ZipFile,
    infos: List[zipfile.ZipInfo],
    policy_max_bytes: int = 64 * 1024 * 1024,
) -> Tuple[Dict[str, Any], List[str], Dict[str, List[str]], Dict[str, Any]]:
    """单次 ZIP 解压同步完成鸿蒙字节码/rawfile（API + OHPM + 端点）与隐私政策入口扫描。"""
    from .api_scan import Acc
    from .policy_scan import (
        _Acc as PolicyAcc,
        _MAX_SO_POLICY_FILE,
        _MAX_SO_POLICY_TOTAL,
        _TEXTY,
        _looks_binary_entry,
        finalize_policy_acc,
    )

    acc = Acc(markers=HARMONY_MARKERS)
    policy_acc = PolicyAcc()
    scanned: List[str] = []
    policy_scanned: List[str] = []
    ohpm_hits: Set[str] = set()
    ep_parts: List[Dict[str, List[str]]] = []
    budget = _MAX_ABC_BYTES
    policy_budget = policy_max_bytes
    so_policy_budget = min(policy_max_bytes, _MAX_SO_POLICY_TOTAL)

    for info in infos:
        fn = info.filename
        if fn.endswith("/") or info.file_size <= 0:
            continue
        low = fn.lower()
        is_so = low.endswith(".so")
        need_abc = (fn.endswith(".abc") or fn.startswith("resources/rawfile/")) and budget > 0
        need_pol = (
            (0 < info.file_size <= _MAX_SO_POLICY_FILE and so_policy_budget > 0)
            if is_so
            else ((low.endswith(_TEXTY) or _looks_binary_entry(fn)) and policy_budget > 0)
        )
        if not need_abc and not need_pol:
            continue
        try:
            with zf.open(info) as fh:
                if need_abc:
                    scanned.append(fn)
                if need_pol:
                    policy_scanned.append(fn)
                carry = b""
                while (need_abc and budget > 0) or (need_pol and (so_policy_budget if is_so else policy_budget) > 0):
                    rem_pol = (so_policy_budget if is_so else policy_budget) if need_pol else 0
                    read_sz = min(
                        _CHUNK,
                        max(budget if need_abc else 0, rem_pol),
                    )
                    if read_sz <= 0:
                        break
                    chunk = fh.read(read_sz)
                    if not chunk:
                        break
                    if need_abc and budget > 0:
                        sub = chunk if len(chunk) <= budget else chunk[:budget]
                        budget -= len(sub)
                        acc.feed(sub)
                        blob = carry + sub if carry else sub
                        for m in _OHPM_RE.finditer(blob):
                            tok = m.group(0)
                            if any(tok.startswith(p) for p in _IGNORE_OHPM_SCOPES):
                                continue
                            ohpm_hits.add(tok.decode("ascii", "ignore").lower())
                        for ext in _EXTRA_OHPM_TOKENS:
                            if ext in blob:
                                ohpm_hits.add(ext.decode("ascii", "ignore").lower())
                        if b"http://" in blob or b"https://" in blob:
                            if len(blob) > 256:
                                ep_parts.append(endpoints_mod.extract_endpoints([blob[:-256]]))
                        carry = blob[-256:]
                    if need_pol and rem_pol > 0:
                        psub = chunk if len(chunk) <= rem_pol else chunk[:rem_pol]
                        if is_so:
                            so_policy_budget -= len(psub)
                        else:
                            policy_budget -= len(psub)
                        policy_acc.feed(psub)
                if need_abc and carry and (b"http://" in carry or b"https://" in carry):
                    ep_parts.append(endpoints_mod.extract_endpoints([carry]))
        except ZIP_ERRORS:
            continue
        if need_abc:
            acc.flush()
        if need_pol:
            policy_acc.flush()
    acc.flush()
    policy_acc.flush()

    api_refs = {
        "hits": acc.result(),
        "scanned": scanned,
        "truncated": budget <= 0,
        "error": "",
    }
    eps = endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []}
    policy_entry = finalize_policy_acc(policy_acc, scanned=policy_scanned, skipped="")
    return api_refs, sorted(ohpm_hits)[:200], eps, policy_entry


def _scan_hap_bytecode(zf: zipfile.ZipFile, infos: List[zipfile.ZipInfo]) -> Tuple[Dict[str, Any], List[str], Dict[str, List[str]]]:
    api_refs, ohpm_pkgs, eps, _pol = _scan_hap_bytecode_and_policy(zf, infos, policy_max_bytes=0)
    return api_refs, ohpm_pkgs, eps


def parse_hap_zf(zf: zipfile.ZipFile, total_size: int, name: str = "app.hap") -> Dict[str, Any]:
    """从已打开的 ZipFile 解析 HarmonyOS NEXT `.hap` / `.hsp` 安装包。"""
    out: Dict[str, Any] = {
        "format": "hap",
        "name": name,
        "size": total_size,
        "appSize": _human_size(total_size),
        "bundleId": "",
        "versionName": "",
        "versionCode": "",
        "vendor": "",
        "moduleName": "",
        "moduleType": "",
        "entries": [],
        "harmonyPermissions": [],
        "permissions": [],
        "missingPermissionReasons": [],
        "components": [],
        "ohpmPackages": [],
        "apiRefs": {"hits": [], "scanned": [], "error": ""},
        "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
        "error": "",
    }
    with zf:
        infos = zf.infolist()
        try:
            check_entries(len(infos))
        except ValueError as exc:
            out["error"] = str(exc)
            return out

        safe_infos = [i for i in infos if safe_name(i.filename)]
        out["entries"] = [i.filename for i in safe_infos]
        by_name = {i.filename: i for i in safe_infos}

        # 1) 读取 module.json（Stage 模型）或兼容 config.json（FA 模型）
        mod_obj: Dict[str, Any] = {}
        if "module.json" in by_name:
            try:
                check_entry_size(by_name["module.json"].file_size)
                raw = read_zip_member(zf, by_name["module.json"])
                parsed = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    mod_obj = parsed
            except Exception as exc:
                out["error"] = "module.json 解析失败：%s" % exc
        elif "config.json" in by_name:
            try:
                check_entry_size(by_name["config.json"].file_size)
                raw = read_zip_member(zf, by_name["config.json"])
                parsed = json.loads(raw.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    mod_obj = parsed
            except Exception as exc:
                out["error"] = "config.json 解析失败：%s" % exc

        app_sec = mod_obj.get("app") if isinstance(mod_obj.get("app"), dict) else {}
        mod_sec = mod_obj.get("module") if isinstance(mod_obj.get("module"), dict) else {}
        out["bundleId"] = str(app_sec.get("bundleName") or "")
        ver_obj = app_sec.get("version") if isinstance(app_sec.get("version"), dict) else {}
        out["versionName"] = str(app_sec.get("versionName") or ver_obj.get("name") or "")
        out["versionCode"] = str(app_sec.get("versionCode") or ver_obj.get("code") or "")
        out["vendor"] = str(app_sec.get("vendor") or "")
        out["moduleName"] = str(mod_sec.get("name") or mod_sec.get("package") or "")
        out["moduleType"] = str(mod_sec.get("type") or mod_sec.get("moduleType") or "")

        # 2) 解析 requestPermissions + 还原 $string: 权限申请理由 + 检测过于笼统的 reason
        res_strings = _load_harmony_string_resources(zf, by_name)
        raw_perms = mod_sec.get("requestPermissions") if isinstance(mod_sec.get("requestPermissions"), list) else (
            mod_sec.get("reqPermissions") if isinstance(mod_sec.get("reqPermissions"), list) else []
        )
        h_perms: List[Dict[str, Any]] = []
        perm_names: List[str] = []
        missing_reasons: List[Dict[str, Any]] = []
        vague_reasons: List[Dict[str, Any]] = []
        for rp in raw_perms:
            if not isinstance(rp, dict):
                continue
            pname = str(rp.get("name") or "").strip()
            if not pname:
                continue
            reason = str(rp.get("reason") or "").strip()
            reason_resolved = reason
            if reason.startswith("$string:"):
                rkey = reason[len("$string:"):].strip()
                if rkey in res_strings:
                    reason_resolved = res_strings[rkey]
            used_scene = rp.get("usedScene") if isinstance(rp.get("usedScene"), dict) else {}
            perm_names.append(pname)
            meta = HARMONY_PERMISSIONS.get(pname)
            h_perms.append({
                "name": pname,
                "reason": reason,
                "reasonResolved": reason_resolved,
                "when": str(used_scene.get("when") or ""),
                "label": meta[0] if meta else pname.rsplit(".", 1)[-1],
                "info": meta[1] if meta else "系统能力",
                "rules": list(meta[2]) if meta else [],
            })
            if meta and meta[3]:
                if not reason:
                    missing_reasons.append({
                        "name": pname,
                        "label": meta[0],
                        "info": meta[1],
                        "rules": list(meta[2]),
                    })
                elif _is_vague_harmony_reason(reason_resolved):
                    vague_reasons.append({
                        "name": pname,
                        "label": meta[0],
                        "reason": reason_resolved,
                        "rules": ["5.1.3.6"],
                    })
        out["harmonyPermissions"] = h_perms
        out["permissions"] = perm_names
        out["missingPermissionReasons"] = missing_reasons
        out["vaguePermissionReasons"] = vague_reasons

        # 3) 解析 abilities / extensionAbilities
        comps: List[Dict[str, Any]] = []
        for field_name, kind in (("abilities", "ability"), ("extensionAbilities", "extension")):
            for ab in mod_sec.get(field_name) if isinstance(mod_sec.get(field_name), list) else []:
                if not isinstance(ab, dict):
                    continue
                actions: List[str] = []
                for sk in ab.get("skills") if isinstance(ab.get("skills"), list) else []:
                    if isinstance(sk, dict) and isinstance(sk.get("actions"), list):
                        actions.extend(str(a) for a in sk["actions"] if isinstance(a, str) and a)
                perms_ab = ab.get("permissions") if isinstance(ab.get("permissions"), list) else []
                comps.append({
                    "kind": kind,
                    "name": str(ab.get("name") or "?"),
                    "exported": ab.get("exported"),
                    "permission": "、".join(str(x) for x in perms_ab if x),
                    "intentActions": actions[:12],
                })
        out["components"] = comps

        # 4) 单次 ZIP 解压同步扫描字节码、资源与隐私政策入口
        try:
            api_refs, ohpm_pkgs, eps, policy_entry = _scan_hap_bytecode_and_policy(zf, safe_infos)
            out["apiRefs"] = api_refs
            out["ohpmPackages"] = ohpm_pkgs
            out["endpoints"] = eps
            out["policyEntry"] = policy_entry
        except Exception as exc:
            out["policyEntry"] = {"hasEntry": False, "error": str(exc)[:200]}

        # 6) 业务功能画像提取
        try:
            from . import judge as _judge_mod
            from .features import detect_packer_and_frameworks, extract_business_features
            detected_sdks = _judge_mod._detect_sdks(out, "harmony")  # noqa: SLF001
            out["packer"] = detect_packer_and_frameworks(out, "harmony", detected_sdks=detected_sdks)
            out["features"] = extract_business_features(out, "harmony", detected_sdks=detected_sdks)
        except Exception as exc:
            out["packer"] = {"packed": False, "packers": [], "frameworks": [], "crossPlatformApis": [], "warning": ""}
            out["features"] = []
            out["featuresError"] = "%s: %s" % (type(exc).__name__, exc)

    return out


def parse_hap(data: bytes, name: str = "app.hap") -> Dict[str, Any]:
    """解析 HarmonyOS NEXT `.hap` / `.hsp` 安装包。"""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            zf = zipfile.ZipFile(io.BytesIO(data))
    except ZIP_ERRORS as exc:
        return {
            "format": "hap",
            "name": name,
            "size": len(data),
            "appSize": _human_size(len(data)),
            "bundleId": "",
            "versionName": "",
            "versionCode": "",
            "vendor": "",
            "moduleName": "",
            "moduleType": "",
            "entries": [],
            "harmonyPermissions": [],
            "permissions": [],
            "missingPermissionReasons": [],
            "components": [],
            "ohpmPackages": [],
            "apiRefs": {"hits": [], "scanned": [], "error": ""},
            "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
            "error": "not a valid zip: %s" % exc,
        }
    return parse_hap_zf(zf, len(data), name)


__all__ = ["looks_like_hap", "parse_hap", "parse_hap_zf", "HARMONY_PERMISSIONS", "HARMONY_MARKERS"]
