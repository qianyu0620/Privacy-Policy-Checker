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

import re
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
    # --- 传感器 / 摇一摇广告（iOS）---
    ("CMMotionManager", "运动传感器管理器", "加速度计/陀螺仪（常见于摇一摇广告）", ["5.7.10.1"], "需实测", "symbol"),
    ("startAccelerometerUpdates", "启动加速度计监听", "加速度传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测", "selector"),
    ("startAccelerometerUpdatesToQueue:withHandler:", "启动加速度计监听", "加速度传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测", "selector"),
    ("startGyroUpdates", "启动陀螺仪监听", "陀螺仪传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测", "selector"),
    ("startDeviceMotionUpdates", "启动设备姿态监听", "复合运动传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测", "selector"),
    # --- 国内主流 iOS SDK 核心类与选择器 ---
    ("AMapLocationManager", "高德 iOS 定位 SDK", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测", "symbol"),
    ("BMKLocationManager", "百度 iOS 定位 SDK", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测", "symbol"),
    ("TencentLBSLocationManager", "腾讯 iOS 定位 SDK", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测", "symbol"),
    ("UMConfigure", "友盟 iOS 初始化入口", "设备标识与埋点统计", ["5.2.1.4", "5.7.3.1"], "需实测", "symbol"),
    ("JPUSHService", "极光推送 iOS SDK", "推送令牌与设备标识", ["5.2.4.3"], "需实测", "symbol"),
    ("GeTuiSdk", "个推 iOS SDK", "推送令牌与设备标识", ["5.2.4.3"], "需实测", "symbol"),
    ("SensorsAnalyticsSDK", "神策 iOS 统计 SDK", "行为埋点与设备标识", ["5.2.1.4", "5.7.3.1"], "需实测", "symbol"),
    ("BUAdSDKManager", "穿山甲 iOS 广告 SDK", "广告归因与定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测", "symbol"),
    ("GDTSDKConfig", "优量汇 iOS 广告 SDK", "广告归因与定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测", "symbol"),
    ("KSAdSDKManager", "快手 iOS 广告 SDK", "广告归因与定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测", "symbol"),
    ("WXApi", "微信 iOS OpenSDK", "登录/分享/支付", ["5.1.3.3"], "需实测", "symbol"),
    ("isWXAppInstalled", "探测微信是否安装", "通过 Scheme 探测已安装应用", ["5.7.2.1"], "需实测", "selector"),
    ("AlipaySDK", "支付宝 iOS SDK", "支付交易", ["5.7.13.1"], "需实测", "symbol"),
    ("SmAntiFraud", "数美 iOS 设备指纹", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测", "symbol"),
    ("FMDeviceManager", "同盾 iOS 设备指纹", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测", "symbol"),
    ("UASDKLogin", "中国移动 iOS 一键登录", "手机号与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测", "symbol"),
    ("TXCommonHandler", "阿里云号码认证 iOS 一键登录", "手机号与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测", "symbol"),
    ("JVERIFICATIONService", "极光认证 iOS 一键登录", "手机号与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测", "symbol"),
    ("WBFaceVerifyCustomerService", "腾讯云慧眼 iOS 人脸核身", "人脸生物特征与活体视频", ["5.7.8.1", "5.2.2.1"], "需实测", "symbol"),
    # --- v2.9 真实 IPA 语料补强（扩展/网络隧道/相册选择器/后台定位/Apple 登录/通知/WebView）---
    ("NEPacketTunnelProvider", "VPN 网络隧道扩展", "全局网络流量接管与代理", ["5.8.6.1", "5.1.3.1"], "需实测", "symbol"),
    ("NETunnelProviderManager", "配置系统 VPN/隧道", "全局网络流量接管", ["5.8.6.1", "5.1.3.1"], "需实测", "symbol"),
    ("PHPickerViewController", "系统相册选择器（PHPicker）", "按需读取用户所选图片", ["5.7.11.1"], "倾向符合", "symbol"),
    ("requestAlwaysAuthorization", "申请前后台始终定位授权", "后台持续位置信息", ["5.7.7.1", "5.3.3.2"], "需实测", "selector"),
    ("allowsBackgroundLocationUpdates", "启用后台持续定位更新", "后台持续位置轨迹", ["5.7.7.1", "5.3.3.2"], "需实测", "selector"),
    ("ASAuthorizationAppleIDProvider", "Sign in with Apple 登录", "Apple 账号标识/邮箱", ["5.1.3.1", "5.1.3.3"], "需实测", "symbol"),
    ("UNUserNotificationCenter", "注册/管理本地与远程推送通知", "通知授权与推送令牌", ["5.2.4.3"], "需实测", "symbol"),
    ("WKWebView", "内嵌 WKWebView 网页", "内嵌 H5 与 Cookie/JS 交互", ["5.5.1.3", "5.8.6.1"], "需实测", "symbol"),
    ("SCNetworkReachabilityCreateWithName", "检测网络连通性", "网络状态监控", ["5.7.3.1"], "需实测", "symbol"),
    ("NWPathMonitor", "监听网络路径变化", "网络状态与连接类型", ["5.7.3.1"], "需实测", "symbol"),
]

_APPLE_CLASS_PREFIXES = (
    "NS", "UI", "CF", "CG", "CA", "CL", "CT", "CN", "CM", "CB", "CK", "AV", "AK",
    "MK", "WK", "PH", "EK", "HK", "SK", "LA", "MF", "MP", "SC", "SF", "NW", "OS",
    "CI", "CV", "ML", "AR", "UN", "BG", "CX", "AS", "AT", "PK", "SL", "GL", "SC",
    "__", "_Tt", "std::", "Swift",
)

_IOS_SDK_GATES: List[Tuple[str, str, str, Tuple[str, ...], List[str]]] = [
    ("com.amap.api", "高德 iOS 定位 SDK", "AMapLocationManager", ("updatePrivacyShow", "updatePrivacyAgree"), ["5.2.1.7", "5.5.2.3"]),
    ("com.baidu.map", "百度 iOS 定位 SDK", "BMKLocationManager", ("setAgreePrivacy",), ["5.2.1.7", "5.5.2.3"]),
    ("com.tencent.map", "腾讯 iOS 定位 SDK", "TencentLBSLocationManager", ("setUserAgreePrivacy",), ["5.2.1.7", "5.5.2.3"]),
    ("com.umeng", "友盟 iOS 统计 SDK", "UMConfigure", ("preInit", "initWithAppkey"), ["5.2.1.7", "5.2.1.4"]),
    ("cn.jiguang.jpush", "极光推送 iOS SDK", "JPUSHService", ("setPrivacy", "registrationID"), ["5.2.1.7", "5.2.4.3"]),
    ("com.mob", "MobTech iOS SDK", "MobSDK", ("uploadPrivacyPermissionStatus",), ["5.2.1.7"]),
    ("com.sensorsdata", "神策 iOS 统计 SDK", "SensorsAnalyticsSDK", ("startWithConfigOptions",), ["5.2.1.7", "5.2.1.4"]),
]

_OBJC_CLASS_SYM_RE = re.compile(rb"_?OBJC_(?:CLASS|METACLASS)_\$_([A-Za-z0-9_.$]{2,120})")


def _is_third_party_objc_class(cls_name: str) -> bool:
    if not cls_name or len(cls_name) < 3 or len(cls_name) > 120:
        return False
    if cls_name.startswith(_APPLE_CLASS_PREFIXES):
        return False
    return True


def _eval_ios_sdk_gates(all_classes: Set[str], all_selectors: Set[str], all_syms: Set[str],
                        *, is_embedded_framework: bool = False) -> List[Dict[str, Any]]:
    gates: List[Dict[str, Any]] = []
    sel_bases = {s.split(":", 1)[0] for s in all_selectors}
    sym_norm = {s.lstrip("_") for s in all_syms}
    for sdk_id, sdk_name, trigger_cls, req_methods, rules in _IOS_SDK_GATES:
        has_trigger = (
            trigger_cls in all_classes
            or ("OBJC_CLASS_$_" + trigger_cls) in sym_norm
            or trigger_cls in sym_norm
        )
        if not has_trigger:
            continue
        present = []
        missing = []
        for m in req_methods:
            # 内嵌动态框架自身定义了 SDK 的合规方法名（__objc_methname），
            # 不能当作宿主 App 已调用该前置方法的依据。
            if (not is_embedded_framework) and (m in sel_bases or any(s.startswith(m) for s in sel_bases)):
                present.append(m)
            else:
                missing.append(m)
        status = "missing" if missing else "present"
        if is_embedded_framework:
            detail = f"内嵌框架检出 {trigger_cls}，需核实主二进制是否调用合规前置方法：{'、'.join(req_methods)}"
        elif missing:
            detail = f"检出 {trigger_cls}，但主二进制未见隐私合规前置方法：{'、'.join(missing)}"
        else:
            detail = f"检出 {trigger_cls} 及合规前置方法：{'、'.join(present)}（仍需动态确认调用时序先于初始化）"
        gates.append({
            "sdkId": sdk_id,
            "sdkName": sdk_name,
            "trigger": trigger_cls,
            "required": list(req_methods),
            "present": present,
            "missing": missing,
            "status": status,
            "suggested": "倾向不符合" if status == "missing" else "需实测",
            "rules": list(rules),
            "fromEmbeddedFramework": bool(is_embedded_framework),
            "detail": detail,
        })
    return gates


def _extract_cstrings(blob: bytes, limit: int = 200_000) -> List[str]:
    if not blob:
        return []
    out: List[str] = []
    for part in blob.split(b"\x00"):
        if not part:
            continue
        out.append(part.decode("utf-8", "ignore"))
        if len(out) >= limit:
            break
    return out


_IOS_SYM_PREFILTER_BYTES = tuple(dict.fromkeys(
    tuple(s.encode("ascii", "ignore") for s, *_ in _IOS_SYMBOL_RULES)
    + tuple(s.encode("ascii", "ignore") for _sid, _sn, s, _rm, _rl in _IOS_SDK_GATES)
    + tuple(m.encode("ascii", "ignore") for _sid, _sn, _t, rms, _rl in _IOS_SDK_GATES for m in rms)
))
_IOS_SYM_TOKEN_RE = re.compile(
    rb"(?<![A-Za-z0-9])(" + b"|".join(
        re.escape(b) for b in sorted(_IOS_SYM_PREFILTER_BYTES, key=len, reverse=True) if b
    ) + rb")(?![A-Za-z0-9])"
)


def _select_macho_slices(data: bytes) -> List[Tuple[int, int]]:
    """返回 [(offset, size)]，Thin 返回单个，Fat 优先返回 arm64 slice（无则首个合法 slice）。"""
    n = len(data)
    if n < 28:
        return []
    magic_be = struct.unpack_from(">I", data, 0)[0]
    if magic_be in (FAT_MAGIC, FAT_MAGIC_64, FAT_CIGAM, 0xBFBAFECA):
        if n < 8:
            return []
        f_endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else "<"
        is_64 = magic_be in (FAT_MAGIC_64, 0xBFBAFECA)
        nfat = struct.unpack_from(f_endian + "I", data, 4)[0]
        if nfat == 0 or nfat > _MAX_FAT_ARCH:
            return []
        entry_sz = 32 if is_64 else 20
        if 8 + nfat * entry_sz > n:
            return []
        slices = []
        arm64_slices = []
        for i in range(nfat):
            off = 8 + i * entry_sz
            cputype = struct.unpack_from(f_endian + "I", data, off)[0]
            if is_64:
                s_off, s_size = struct.unpack_from(f_endian + "QQ", data, off + 8)
            else:
                s_off, s_size = struct.unpack_from(f_endian + "II", data, off + 8)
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


def _parse_macho_slice(buf: bytes, base: int, size: int, binary_name: str,
                       *, is_embedded_framework: bool = False) -> Dict[str, Any]:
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
            if 0 < nsyms <= _MAX_SYMS and sym_abs + nsyms * ent_sz <= end and 0 < strsize <= _MAX_BINARY_BYTES and str_abs + strsize <= end:
                str_end = str_abs + strsize
                strtab = buf[str_abs:str_end]
                # 直接在 strtab 上跑单次 C 正则提取 ObjC 类与目标符号，替代数十万次 Python struct.unpack_from
                if b"OBJC_" in strtab:
                    for m in _OBJC_CLASS_SYM_RE.finditer(strtab):
                        full_s = m.group(0).decode("ascii", "ignore")
                        if full_s:
                            symbols.add(full_s)
                        if len(symbols) >= 4000:
                            break
                for m in _IOS_SYM_TOKEN_RE.finditer(strtab):
                    tok_s = m.group(1).decode("ascii", "ignore")
                    if tok_s:
                        symbols.add(tok_s)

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
        elif token in objc_methnames or (token.rstrip(":") in objc_methnames) or any(m.startswith(token) for m in objc_methnames if ":" in token):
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

    # 收集第三方 ObjC 类名（兼容 CocoaPods 静态库 .a 链接进主二进制的国内 SDK 识别）
    third_party_classes: Set[str] = set()
    for cn in objc_classnames:
        if _is_third_party_objc_class(cn):
            third_party_classes.add(cn)
    for sn in norm_syms:
        if sn.startswith("OBJC_CLASS_$_"):
            cn = sn[len("OBJC_CLASS_$_"):]
            if _is_third_party_objc_class(cn):
                third_party_classes.add(cn)
    objc_classes_sorted = sorted(third_party_classes)[:600]
    gates = _eval_ios_sdk_gates(
        third_party_classes | objc_classnames, objc_methnames, norm_syms,
        is_embedded_framework=is_embedded_framework,
    )

    eps = endpoints_mod.extract_endpoints(cstring_blobs)
    return {
        "linkedFrameworks": dylibs,
        "sensitiveSymbols": hits,
        "objcSelectorsHit": selectors_hit,
        "objcClasses": objc_classes_sorted,
        "sdkComplianceGates": gates,
        "endpoints": eps,
    }


def _extract_entitlements(buf: bytes) -> Dict[str, Any]:
    """从 Mach-O 嵌入签名段提取 XML Entitlements（magic 0xFADE7171）。"""
    import plistlib

    if not buf or len(buf) < 16:
        return {}
    idx = buf.find(b"\xfa\xde\x71\x71")
    if idx < 0 or idx + 8 > len(buf):
        return {}
    blen = struct.unpack_from(">I", buf, idx + 4)[0]
    if blen <= 8 or blen > 256 * 1024 or idx + blen > len(buf):
        return {}
    xml_blob = buf[idx + 8:idx + blen]
    try:
        ent = plistlib.loads(xml_blob)
    except Exception:
        return {}
    if not isinstance(ent, dict) or not ent:
        return {}

    def _str_list(v: Any) -> List[str]:
        if isinstance(v, list):
            return [str(x).strip() for x in v if isinstance(x, str) and x.strip()][:40]
        if isinstance(v, str) and v.strip():
            return [v.strip()]
        return []

    return {
        "rawKeys": sorted(str(k) for k in ent.keys())[:80],
        "appGroups": _str_list(ent.get("com.apple.security.application-groups")),
        "keychainAccessGroups": _str_list(ent.get("keychain-access-groups")),
        "apsEnvironment": str(ent.get("aps-environment") or "").strip(),
        "associatedDomains": _str_list(ent.get("com.apple.developer.associated-domains")),
        "networkExtensions": _str_list(ent.get("com.apple.developer.networking.networkextension")),
        "appleSignIn": _str_list(ent.get("com.apple.developer.applesignin")),
        "icloudContainers": _str_list(ent.get("com.apple.developer.icloud-container-identifiers")),
        "healthKit": bool(ent.get("com.apple.developer.healthkit")),
    }


def scan_macho_bytes(data: bytes, binary_name: str = "main",
                     *, is_embedded_framework: bool = False) -> Dict[str, Any]:
    """解析单个 Mach-O 二进制（Thin 或 Fat），含嵌入签名 Entitlements。"""
    empty: Dict[str, Any] = {
        "linkedFrameworks": [],
        "sensitiveSymbols": [],
        "objcSelectorsHit": [],
        "objcClasses": [],
        "sdkComplianceGates": [],
        "entitlements": {},
        "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }
    if not isinstance(data, (bytes, bytearray)) or len(data) < 28:
        return empty
    buf = bytes(data)
    slices = _select_macho_slices(buf)
    if not slices:
        return empty
    s_off, s_size = slices[0]
    res = _parse_macho_slice(buf, s_off, s_size, binary_name, is_embedded_framework=is_embedded_framework)
    if not res:
        return empty
    if not is_embedded_framework:
        ent = _extract_entitlements(buf[s_off:s_off + s_size])
        if ent:
            res["entitlements"] = ent
    return res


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
    # 扫描 App Extension（通知扩展、分享扩展、VPN 隧道扩展等）可执行文件
    if norm.startswith(root + "PlugIns/"):
        rest = norm[len(root + "PlugIns/"):]
        parts = rest.split("/")
        if len(parts) == 2 and parts[0].endswith(".appex") and parts[1] == parts[0][:-len(".appex")]:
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
    objc_classes: List[str] = []
    seen_cls: Set[str] = set()
    gates_by_id: Dict[str, Dict[str, Any]] = {}
    ep_parts: List[Dict[str, Any]] = []
    entitlements_main: Dict[str, Any] = {}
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
        is_fw = "/Frameworks/" in info.filename.replace("\\", "/")
        res = scan_macho_bytes(raw, binary_name=info.filename.rsplit("/", 1)[-1], is_embedded_framework=is_fw)
        scanned.append(info.filename)
        if info.filename == main_path and res.get("entitlements"):
            entitlements_main = res["entitlements"]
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
        for cn in res.get("objcClasses") or []:
            if cn not in seen_cls and len(objc_classes) < 600:
                seen_cls.add(cn)
                objc_classes.append(cn)
        for g in res.get("sdkComplianceGates") or []:
            sid = g.get("sdkId") or ""
            prev = gates_by_id.get(sid)
            # 内嵌动态框架的 gate 不能把主二进制的 missing 覆盖为 present
            if prev is None:
                gates_by_id[sid] = g
            elif prev.get("status") == "missing" and g.get("status") == "present" and not g.get("fromEmbeddedFramework"):
                gates_by_id[sid] = g
        if res.get("endpoints"):
            ep_parts.append(res["endpoints"])

    return {
        "binariesScanned": scanned,
        "linkedFrameworks": linked_fws,
        "sensitiveSymbols": sens_syms,
        "objcSelectorsHit": selectors,
        "objcClasses": objc_classes,
        "sdkComplianceGates": list(gates_by_id.values()),
        "entitlements": entitlements_main,
        "endpoints": endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }


__all__ = ["scan_macho_bytes", "scan_ipa_macho"]
