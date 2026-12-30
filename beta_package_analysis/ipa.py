"""IPA 解析 —— iOS 应用的只读事实提取。

IPA 就是一个 zip，结构固定：

    Payload/
      <Name>.app/
        Info.plist              ← 二进制或 XML plist，权限用途说明都在这里
        <Name>                  ← 主二进制（Mach-O）
        Frameworks/*.framework/ ← 静态/动态链接的第三方 SDK
        PlugIns/*.appex/        ← 扩展
        embedded.mobileprovision

对隐私合规最有用的是 Info.plist 的 `NS*UsageDescription` 键：iOS 强制要求
凡是要访问相机、相册、定位、通讯录等，必须在这一项里写明用途，否则上架
审核会拒。所以「有没有这条键」本身就是「有没有同步告知用户目的」的直接证据 ——
这比 Android 侧只能看权限声明更进一步。

安全边界：只读内存与 zip 条目，不解压到磁盘、不执行二进制、条目路径做穿越校验。
"""
from __future__ import annotations

import io
import plistlib
import re
import warnings
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from .limits import ZIP_ERRORS, check_entries, check_entry_size, check_size, read_zip_member
from .safety import safe_name

# Info.plist 里与个人信息收集相关的用途说明键。
# 键名就是 iOS 的 API 门禁：少了对应说明，调用该 API 会直接崩，上架也会被拒。
USAGE_KEYS: Dict[str, Dict[str, str]] = {
    "NSCameraUsageDescription": {
        "api": "AVCaptureDevice / 相机",
        "info": "摄像头画面、拍摄的照片与视频",
        "rule": "5.7.9.1",
    },
    "NSMicrophoneUsageDescription": {
        "api": "AVAudioRecorder / 麦克风",
        "info": "麦克风音频",
        "rule": "5.7.9.1",
    },
    "NSPhotoLibraryUsageDescription": {
        "api": "PHPhotoLibrary / 相册读取",
        "info": "相册中的照片与视频",
        "rule": "5.7.11.1",
    },
    "NSPhotoLibraryAddUsageDescription": {
        "api": "PHPhotoLibrary / 相册写入",
        "info": "向相册写入图片",
        "rule": "5.7.11.1",
    },
    "NSLocationWhenInUseUsageDescription": {
        "api": "CLLocationManager / 前台定位",
        "info": "前台使用期间的位置信息",
        "rule": "5.7.7.1",
    },
    "NSLocationAlwaysAndWhenInUseUsageDescription": {
        "api": "CLLocationManager / 前后台定位",
        "info": "含后台运行时的持续位置信息",
        "rule": "5.7.7.1",
    },
    "NSLocationAlwaysUsageDescription": {
        "api": "CLLocationManager / 后台定位（旧键）",
        "info": "后台持续位置信息",
        "rule": "5.7.7.1",
    },
    "NSContactsUsageDescription": {
        "api": "CNContactStore / 通讯录",
        "info": "联系人姓名、电话、邮箱",
        "rule": "5.7.6.1",
    },
    "NSCalendarsUsageDescription": {
        "api": "EKEventStore / 日历",
        "info": "日历事件与日程",
        "rule": "5.7.1.1",
    },
    "NSCalendarsFullAccessUsageDescription": {
        "api": "EKEventStore / 日历（iOS 17+）",
        "info": "日历事件与日程",
        "rule": "5.7.1.1",
    },
    "NSRemindersUsageDescription": {
        "api": "EKEventStore / 提醒事项",
        "info": "提醒事项内容",
        "rule": "5.7.1.1",
    },
    "NSHealthShareUsageDescription": {
        "api": "HealthKit / 健康数据读取",
        "info": "健康与健身数据",
        "rule": "5.2.2.1",
    },
    "NSHealthUpdateUsageDescription": {
        "api": "HealthKit / 健康数据写入",
        "info": "健康与健身数据",
        "rule": "5.2.2.1",
    },
    "NSBluetoothAlwaysUsageDescription": {
        "api": "CoreBluetooth / 蓝牙",
        "info": "周边蓝牙设备标识与信号",
        "rule": "5.7.7.1",
    },
    "NSBluetoothPeripheralUsageDescription": {
        "api": "CoreBluetooth / 蓝牙（旧键）",
        "info": "周边蓝牙设备标识与信号",
        "rule": "5.7.7.1",
    },
    "NSMotionUsageDescription": {
        "api": "CoreMotion / 运动与健身",
        "info": "步数、加速度、陀螺仪",
        "rule": "5.7.10.1",
    },
    "NSSpeechRecognitionUsageDescription": {
        "api": "Speech / 语音识别",
        "info": "语音内容转写文本",
        "rule": "5.7.9.1",
    },
    "NSFaceIDUsageDescription": {
        "api": "LocalAuthentication / Face ID",
        "info": "面容特征（本地校验）",
        "rule": "5.7.8.1",
    },
    "NSUserTrackingUsageDescription": {
        "api": "ATT / 广告跟踪",
        "info": "跨应用跟踪标识（IDFA）",
        "rule": "5.8.7.1",
    },
    "NSAppleMusicUsageDescription": {
        "api": "MediaPlayer / 媒体库",
        "info": "媒体库内容",
        "rule": "5.7.12.1",
    },
    "NSLocalNetworkUsageDescription": {
        "api": "Bonjour / 本地网络",
        "info": "局域网内的设备与服务",
        "rule": "5.7.3.1",
    },
    "NSNearbyInteractionUsageDescription": {
        "api": "NearbyInteraction / 超宽带",
        "info": "UWB 测距（可推断与周边设备的相对位置）",
        "rule": "5.7.7.1",
    },
    "NSSensorKitUsageDescription": {
        "api": "SensorKit / 传感器研究",
        "info": "传感器与行为研究数据",
        "rule": "5.7.10.1",
    },
    "NSLocationTemporaryUsageDescriptionDictionary": {
        "api": "CLLocationManager / 临时精确位置",
        "info": "临时精确定位说明",
        "rule": "5.7.7.1",
    },
    "NSLocationUsageDescription": {
        "api": "CLLocationManager / 定位（旧键）",
        "info": "位置信息",
        "rule": "5.7.7.1",
    },
    "NSRemindersFullAccessUsageDescription": {
        "api": "EKEventStore / 提醒事项完全访问（iOS 17+）",
        "info": "提醒事项内容",
        "rule": "5.7.1.1",
    },
    "NSCalendarsWriteOnlyAccessUsageDescription": {
        "api": "EKEventStore / 写入日历（iOS 17+）",
        "info": "日历日程写入",
        "rule": "5.7.1.1",
    },
    "NSContactsFullAccessUsageDescription": {
        "api": "CNContactStore / 通讯录完全访问",
        "info": "联系人姓名、电话、邮箱",
        "rule": "5.7.6.1",
    },
    "NSHealthClinicalHealthRecordsShareUsageDescription": {
        "api": "HealthKit / 临床健康记录",
        "info": "医疗健康记录数据",
        "rule": "5.2.2.1",
    },
    "NSHomeKitUsageDescription": {
        "api": "HomeKit / 智能家居",
        "info": "家庭设备与状态信息",
        "rule": "5.7.3.1",
    },
    "NSSiriUsageDescription": {
        "api": "SiriKit / 语音助理",
        "info": "Siri 语音指令与快捷方式数据",
        "rule": "5.7.9.1",
    },
    "NSFallDetectionUsageDescription": {
        "api": "CoreMotion / 跌倒检测",
        "info": "运动与健康安全传感器数据",
        "rule": "5.7.10.1",
    },
    "NSAlarmKitUsageDescription": {
        "api": "AlarmKit / 闹钟与提醒",
        "info": "闹钟与定时提醒数据",
        "rule": "5.7.1.1",
    },
    "NSIdentityUsageDescription": {
        "api": "PassKit / 身份核验",
        "info": "身份凭证信息",
        "rule": "5.2.2.1",
    },
    "NSNearbyInteractionAllowOnceUsageDescription": {
        "api": "NearbyInteraction / 单次超宽带测距",
        "info": "UWB 相对位置测距",
        "rule": "5.7.7.1",
    },
    "NSGKFriendListUsageDescription": {
        "api": "GameKit / 游戏好友列表",
        "info": "社交好友列表",
        "rule": "5.7.6.1",
    },
    "NSWorldSensingUsageDescription": {
        "api": "ARKit / 空间感知",
        "info": "环境空间扫描数据",
        "rule": "5.7.9.1",
    },
    "NSHandsTrackingUsageDescription": {
        "api": "visionOS / 手部追踪",
        "info": "手部姿态生物运动特征",
        "rule": "5.7.8.1",
    },
    "NFCReaderUsageDescription": {
        "api": "CoreNFC / NFC 读取",
        "info": "NFC 标签与卡片信息",
        "rule": "5.7.3.1",
    },
}

# 值得单独统计的框架（系统框架不算第三方 SDK）
_SYSTEM_FRAMEWORK_PREFIX = (
    "Foundation", "UIKit", "CoreFoundation", "CoreGraphics", "CoreLocation",
    "AVFoundation", "CoreMedia", "CoreVideo", "CoreAudio", "CoreData",
    "CoreText", "CoreImage", "CoreML", "CoreMotion", "CoreBluetooth",
    "CoreTelephony", "CoreSpotlight", "CoreServices", "CoreNFC", "CoreHaptics",
    "Security", "SystemConfiguration", "MobileCoreServices", "WebKit",
    "JavaScriptCore", "Photos", "PhotosUI", "Contacts", "ContactsUI",
    "EventKit", "EventKitUI", "HealthKit", "MapKit", "MessageUI", "SafariServices",
    "Social", "StoreKit", "UserNotifications", "WatchConnectivity", "WidgetKit",
    "SwiftUI", "Combine", "Network", "AuthenticationServices", "CryptoKit",
    "LocalAuthentication", "Speech", "Vision", "ARKit", "RealityKit",
    "SpriteKit", "SceneKit", "Metal", "MetalKit", "OpenGLES", "GLKit",
    "Accelerate", "AudioToolbox", "AudioUnit", "MediaPlayer", "AVKit",
    "PassKit", "MultipeerConnectivity", "ExternalAccessory", "AdSupport",
    "AppTrackingTransparency", "BackgroundTasks", "CallKit", "CarPlay",
    "ClassKit", "CloudKit", "DeviceCheck", "FileProvider", "GameKit",
    "GameplayKit", "HealthKitUI", "HomeKit", "iAd", "IdentityLookup",
    "Intents", "IntentsUI", "LinkPresentation", "MediaAccessibility",
    "MetricKit", "MLCompute", "NaturalLanguage", "NearbyInteraction",
    "NotificationCenter", "OSLog", "PDFKit", "PencilKit", "PushKit",
    "QuickLook", "QuickLookThumbnailing", "ReplayKit", "ScreenTime",
    "SensorKit", "SharedWithYou", "SoundAnalysis", "SpeechRecognition",
    "StoreKitTest", "SystemExtensions", "TabularData", "ThreadNetwork",
    "TVServices", "UniformTypeIdentifiers", "VideoSubscriberAccount",
    "VideoToolbox", "Virtualization", "VisionKit", "WatchKit", "WeatherKit",
    "WebKit", "WidgetKit", "XCTest", "libswift", "libobjc", "libSystem",
)


_SYSTEM_FRAMEWORK_SET = frozenset({
    "Foundation", "UIKit", "CoreFoundation", "CoreGraphics", "CoreLocation",
    "AVFoundation", "CoreMedia", "CoreVideo", "CoreAudio", "CoreData",
    "CoreText", "CoreImage", "CoreML", "CoreMotion", "CoreBluetooth",
    "CoreTelephony", "CoreSpotlight", "CoreServices", "CoreNFC", "CoreHaptics",
    "Security", "SystemConfiguration", "MobileCoreServices", "WebKit",
    "JavaScriptCore", "Photos", "PhotosUI", "Contacts", "ContactsUI",
    "EventKit", "EventKitUI", "HealthKit", "MapKit", "MessageUI", "SafariServices",
    "Social", "StoreKit", "UserNotifications", "WatchConnectivity", "WidgetKit",
    "SwiftUI", "Combine", "Network", "AuthenticationServices", "CryptoKit",
    "LocalAuthentication", "Speech", "Vision", "ARKit", "RealityKit",
    "SpriteKit", "SceneKit", "Metal", "MetalKit", "OpenGLES", "GLKit",
    "Accelerate", "AudioToolbox", "AudioUnit", "MediaPlayer", "AVKit",
    "PassKit", "MultipeerConnectivity", "ExternalAccessory", "AdSupport",
    "AppTrackingTransparency", "BackgroundTasks", "CallKit", "CarPlay",
    "ClassKit", "CloudKit", "DeviceCheck", "FileProvider", "GameKit",
    "GameplayKit", "HealthKitUI", "HomeKit", "iAd", "IdentityLookup",
    "Intents", "IntentsUI", "LinkPresentation", "MediaAccessibility",
    "MetricKit", "MLCompute", "NaturalLanguage", "NearbyInteraction",
    "NotificationCenter", "OSLog", "PDFKit", "PencilKit", "PushKit",
    "QuickLook", "QuickLookThumbnailing", "ReplayKit", "ScreenTime",
    "SensorKit", "SharedWithYou", "SoundAnalysis", "SpeechRecognition",
    "StoreKitTest", "SystemExtensions", "TabularData", "ThreadNetwork",
    "TVServices", "UniformTypeIdentifiers", "VideoSubscriberAccount",
    "VideoToolbox", "Virtualization", "VisionKit", "WatchKit", "WeatherKit",
    "XCTest",
})
_SYSTEM_LIB_PREFIXES = ("libswift", "libobjc", "libSystem")


def _plist_str(value) -> str:
    """Only convert scalar plist values; reject dicts/lists to defeat bplist00 DAG bombs."""
    if value is None or isinstance(value, (dict, list)):
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return ""


def _is_system(name: str) -> bool:
    stem = name.split(".")[0]
    if stem in _SYSTEM_FRAMEWORK_SET:
        return True
    return any(stem.startswith(p) for p in _SYSTEM_LIB_PREFIXES)


def _parse_plist(blob: bytes) -> Optional[Dict[str, Any]]:
    """plist 可能是二进制也可能是 XML，plistlib 两种都吃。"""
    try:
        out = plistlib.loads(blob)
        return out if isinstance(out, dict) else None
    except Exception:
        return None


# ---------------------------------------------------------------------------
# PrivacyInfo.xcprivacy（iOS 17 隐私清单）
# ---------------------------------------------------------------------------
# Apple 自 2024 春季起强制：凡调用 Required Reason API 或收集特定类别数据，
# 必须在隐私清单里声明；常见第三方 SDK 也必须自带清单。
# 它回答的是「包自己声明要采什么」，与 Info.plist 的「系统弹窗说什么」互补，
# 且**不需要运行**就能读到 —— 是静态侧最接近苹果官方口径的证据。
_REQUIRED_REASON_CATEGORIES: Dict[str, str] = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": "文件时间戳（可作设备指纹）",
    "NSPrivacyAccessedAPICategorySystemBootTime": "系统启动时间（可作设备指纹）",
    "NSPrivacyAccessedAPICategoryDiskSpace": "磁盘空间（可作设备指纹）",
    "NSPrivacyAccessedAPICategoryActiveKeyboards": "当前键盘（可推断输入法）",
    "NSPrivacyAccessedAPICategoryUserDefaults": "UserDefaults（跨应用共享时可关联用户）",
}

# 旧版简写 NSPrivacyDataCategories 的代码 → 数据类别名
_DATA_CATEGORY_NAMES: Dict[str, str] = {
    "CD1": "联系信息", "CD2": "位置信息", "CD3": "邮件/短信", "CD4": "通讯录",
    "CD5": "健康与健身", "CD6": "用户内容", "CD7": "浏览/搜索历史",
    "CD8": "诊断数据", "CD9": "偏好设置", "CD10": "其他数据",
}

# Apple Xcode 15+ 官方 NSPrivacyCollectedDataType* 常量 → 中文数据类别名
_APPLE_COLLECTED_DATA_TYPES: Dict[str, str] = {
    "Name": "姓名",
    "EmailAddress": "电子邮箱",
    "PhoneNumber": "手机号",
    "PhysicalAddress": "通讯地址",
    "OtherUserContactInfo": "其他用户联系信息",
    "Health": "健康数据",
    "Fitness": "运动与健身数据",
    "PaymentInfo": "支付信息",
    "CreditInfo": "征信与信用信息",
    "OtherFinancialInfo": "其他财务信息",
    "PreciseLocation": "精确位置",
    "CoarseLocation": "粗略位置",
    "SensitiveInfo": "敏感个人信息",
    "Contacts": "通讯录",
    "EmailsOrTextMessages": "邮件或短信",
    "PhotosOrVideos": "照片或视频",
    "AudioData": "音频数据",
    "GameplayContent": "游戏内容",
    "CustomerSupport": "客服支持内容",
    "OtherUserContent": "其他用户内容",
    "BrowsingHistory": "浏览历史",
    "SearchHistory": "搜索历史",
    "UserID": "用户账号ID",
    "DeviceID": "设备标识",
    "PurchaseHistory": "购买记录",
    "ProductInteraction": "产品交互数据",
    "AdvertisingData": "广告数据",
    "OtherUsageData": "其他使用数据",
    "CrashData": "崩溃数据",
    "PerformanceData": "性能数据",
    "OtherDiagnosticData": "其他诊断数据",
    "EnvironmentScanning": "环境扫描数据",
    "Hands": "手部追踪数据",
    "Head": "头部追踪数据",
    "OtherDataTypes": "其他数据类型",
}

_APPLE_DATA_PURPOSES: Dict[str, str] = {
    "ThirdPartyAdvertising": "第三方广告",
    "DeveloperAdvertising": "开发者广告与营销",
    "Analytics": "分析统计",
    "ProductPersonalization": "产品个性化",
    "AppFunctionality": "应用基础功能",
    "Other": "其他用途",
}


def _map_apple_data_type(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    short = s[len("NSPrivacyCollectedDataType"):] if s.startswith("NSPrivacyCollectedDataType") else s
    return _APPLE_COLLECTED_DATA_TYPES.get(short, short)


def _map_apple_purpose(raw: str) -> str:
    s = (raw or "").strip()
    if not s:
        return ""
    short = s[len("NSPrivacyCollectedDataTypePurpose"):] if s.startswith("NSPrivacyCollectedDataTypePurpose") else s
    return _APPLE_DATA_PURPOSES.get(short, short)


def _privacy_manifest_owner(path: str, root: str) -> str:
    """清单归属：主 App / 某第三方 framework / 某扩展 / 资源 bundle。"""
    norm = (path or "").replace("\\", "/")
    root_n = (root or "").replace("\\", "/")
    if norm == root_n + "PrivacyInfo.xcprivacy":
        return "main"
    rest = norm[len(root_n):] if norm.startswith(root_n) else norm
    parts = [p for p in rest.split("/") if p and p != "PrivacyInfo.xcprivacy"]
    # 从内往外取最近的 .framework / .appex / .bundle 容器名，避免多个子框架折叠成 "Frameworks"
    for seg in reversed(parts):
        if seg.endswith(".framework"):
            return seg[:-len(".framework")]
        if seg.endswith(".appex"):
            return seg[:-len(".appex")]
        if seg.endswith(".bundle"):
            return seg
    if rest.startswith("Frameworks/"):
        seg = rest[len("Frameworks/"):].split("/", 1)[0]
        return seg.split(".framework")[0]
    if rest.startswith("PlugIns/"):
        seg = rest[len("PlugIns/"):].split("/", 1)[0]
        return seg.split(".appex")[0]
    return parts[0] if parts else "unknown"


def _parse_privacy_manifest(blob: bytes, owner: str) -> Optional[Dict[str, Any]]:
    pl = _parse_plist(blob)
    if not isinstance(pl, dict) or not pl:
        return None
    raw_apis = pl.get("NSPrivacyAccessedAPITypes")
    apis: List[Dict[str, Any]] = []
    for item in (raw_apis[:200] if isinstance(raw_apis, list) else []):
        if not isinstance(item, dict):
            continue
        cat = _plist_str(item.get("NSPrivacyAccessedAPIType"))[:200]
        raw_reasons = item.get("NSPrivacyAccessedAPITypeReasons")
        reasons = [
            _plist_str(r)[:120]
            for r in (raw_reasons[:50] if isinstance(raw_reasons, list) else [])
            if isinstance(r, (str, int, float, bool))
        ]
        apis.append({
            "category": cat.replace("NSPrivacyAccessedAPICategory", ""),
            "label": _REQUIRED_REASON_CATEGORIES.get(cat, cat),
            "reasons": [r for r in reasons if r],
        })
    raw_collected = pl.get("NSPrivacyCollectedDataTypes")
    collected: List[Dict[str, Any]] = []
    for item in (raw_collected[:200] if isinstance(raw_collected, list) else []):
        if not isinstance(item, dict):
            continue
        dtype = _plist_str(item.get("NSPrivacyCollectedDataType"))[:200].strip()
        categories: List[str] = []
        if dtype:
            mapped = _map_apple_data_type(dtype)
            if mapped:
                categories.append(mapped)
        raw_cats = item.get("NSPrivacyDataCategories")
        for c in (raw_cats[:50] if isinstance(raw_cats, list) else []):
            cs = _plist_str(c)[:120]
            if not cs:
                continue
            mapped_c = _DATA_CATEGORY_NAMES.get(cs.replace("DataTypes.", ""), cs)
            if mapped_c and mapped_c not in categories:
                categories.append(mapped_c)
        raw_purposes = item.get("NSPrivacyCollectedDataTypePurposes")
        purposes = [
            p for p in (
                _map_apple_purpose(_plist_str(x)[:120])
                for x in (raw_purposes[:50] if isinstance(raw_purposes, list) else [])
                if isinstance(x, (str, int, float, bool))
            )
            if p
        ]
        tracking = bool(
            item.get("NSPrivacyCollectedDataTypeTracking")
            if "NSPrivacyCollectedDataTypeTracking" in item
            else item.get("NSPrivacyTracking")
        )
        linked = bool(
            item.get("NSPrivacyCollectedDataTypeLinked")
            if "NSPrivacyCollectedDataTypeLinked" in item
            else item.get("NSPrivacyLinkedTracking")
        )
        name = _plist_str(item.get("NSPrivacyDataCollectionName"))[:120] or (
            categories[0] if categories else dtype
        ) or ""
        collected.append({
            "type": dtype,
            "name": name,
            "categories": categories,
            "purposes": purposes,
            "tracking": tracking,
            "linked": linked,
        })
    raw_domains = pl.get("NSPrivacyTrackingDomains")
    domains = [
        _plist_str(d)[:200]
        for d in (raw_domains[:200] if isinstance(raw_domains, list) else [])
        if isinstance(d, str) and d.strip()
    ]
    return {
        "owner": owner,
        "accessedAPIs": apis,
        "collectedDataTypes": collected,
        "tracking": bool(pl.get("NSPrivacyTracking")),
        "trackingDomains": domains,
    }


def _find_app_root(names: List[str]) -> str:
    """IPA 里应用目录是 `Payload/<X>.app/`，返回带尾斜杠的前缀。"""
    for n in names:
        if n.startswith("Payload/") and ".app/" in n:
            head = n.split(".app/", 1)[0] + ".app/"
            if head.count("/") == 2:
                return head
    return ""


def _human_size(n: int) -> str:
    """字节 → 报告里那种写法。与 api.py 的实现保持一致（那份供 APK 用）。"""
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


_STRINGS_PAIR_RE = re.compile(r'"((?:\\.|[^"\\])+)"\s*=\s*"((?:\\.|[^"\\])*)"\s*;')


def _parse_strings_file(blob: bytes) -> Dict[str, str]:
    """解析 Apple `.strings` 本地化资源（兼容 bplist/XML plist 与文本 `"k" = "v";`）。"""
    if not blob:
        return {}
    pl = _parse_plist(blob)
    if isinstance(pl, dict):
        return {str(k): _plist_str(v) for k, v in pl.items() if isinstance(v, str)}
    if blob[:2] in (b"\xff\xfe", b"\xfe\xff"):
        txt = blob.decode("utf-16", "ignore")
    else:
        try:
            txt = blob.decode("utf-8")
        except UnicodeDecodeError:
            txt = blob.decode("utf-16", "ignore") if b"\x00" in blob[:64] else blob.decode("latin1", "ignore")
    out: Dict[str, str] = {}
    for m in _STRINGS_PAIR_RE.finditer(txt):
        k = m.group(1).replace('\\"', '"').replace("\\n", "\n")
        v = m.group(2).replace('\\"', '"').replace("\\n", "\n").strip()
        if k and v:
            out[k] = v
    return out


def _load_localized_info_plist(zf: zipfile.ZipFile, infos: List[zipfile.ZipInfo], root: str) -> Dict[str, str]:
    """按 zh-Hans > zh_CN > zh > Base > en 优先级加载 InfoPlist.strings。"""
    pref = ("zh-hans.lproj/", "zh_cn.lproj/", "zh-cn.lproj/", "zh.lproj/", "base.lproj/", "en.lproj/")
    cands = []
    for i in infos:
        fn = i.filename
        if not fn.startswith(root) or not fn.lower().endswith(".lproj/infoplist.strings"):
            continue
        if i.file_size <= 0 or i.file_size > 2 * 1024 * 1024:
            continue
        rel = fn[len(root):].lower()
        rank = 99
        for idx, p in enumerate(pref):
            if rel.startswith(p):
                rank = idx
                break
        if rank < 99:
            cands.append((rank, i))
    cands.sort(key=lambda x: x[0])
    merged: Dict[str, str] = {}
    for _rank, info in cands:
        try:
            parsed = _parse_strings_file(read_zip_member(zf, info, 2 * 1024 * 1024))
        except Exception:
            continue
        for k, v in parsed.items():
            if k not in merged and v:
                merged[k] = v
    return merged


def _extract_ats_detail(ats: Any) -> Dict[str, Any]:
    detail: Dict[str, Any] = {
        "allowArbitraryLoads": False,
        "allowArbitraryLoadsInWebContent": False,
        "allowLocalNetworking": False,
        "exceptionHttpDomains": [],
    }
    if not isinstance(ats, dict):
        return detail
    detail["allowArbitraryLoads"] = bool(ats.get("NSAllowsArbitraryLoads"))
    detail["allowArbitraryLoadsInWebContent"] = bool(ats.get("NSAllowsArbitraryLoadsInWebContent"))
    detail["allowLocalNetworking"] = bool(ats.get("NSAllowsLocalNetworking"))
    ex_doms: List[str] = []
    ex_map = ats.get("NSExceptionDomains")
    if isinstance(ex_map, dict):
        for dom, cfg in ex_map.items():
            if not isinstance(dom, str) or not isinstance(cfg, dict):
                continue
            if cfg.get("NSExceptionAllowsInsecureHTTPLoads") or cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads"):
                ex_doms.append(dom.strip())
    detail["exceptionHttpDomains"] = sorted(set(ex_doms))[:40]
    return detail


def parse_ipa_zf(zf: zipfile.ZipFile, total_size: int, name: str = "artifact") -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "format": "ipa",
        "size": total_size,
        "name": name,
        "appName": "",
        "bundleId": "",
        "versionName": "",
        "versionCode": "",
        # 报告 2.1 表 iOS 那格写「3.2.0（10）」：短版本 + 全角括号包构建号
        "versionFull": "",
        # 报告 2.1 表要的三格，Android 侧同名字段在 api.py 里也有
        "appSize": _human_size(total_size),
        "signature": None,
        "minOS": "",
        "executable": "",
        "entries": [],
        "usage": [],
        "missingUsage": [],
        "querySchemes": [],
        "urlSchemes": [],
        "backgroundModes": [],
        "frameworks": [],
        "thirdPartyFrameworks": [],
        "bundles": [],
        "plugins": [],
        "flutterPlugins": [],
        "trackingEnabled": None,
        "atsAllowsArbitraryLoads": None,
        "atsDetail": None,
        # iOS 17 隐私清单（PrivacyInfo.xcprivacy）：主 App + 各 framework/扩展
        "privacyManifests": [],
        "privacyManifestMissing": False,
        "requiredReasonAPIs": [],
        "privacyCollected": [],
        "trackingDomains": [],
        "error": "",
    }
    return _parse_ipa_zf_dict(out, zf)


def parse_ipa(data: bytes, name: str = "artifact") -> Dict[str, Any]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            zf = zipfile.ZipFile(io.BytesIO(data))
    except ZIP_ERRORS as exc:
        return {
            "format": "ipa",
            "size": len(data),
            "name": name,
            "bundleId": "",
            "versionName": "",
            "versionCode": "",
            "versionFull": "",
            "appSize": _human_size(len(data)),
            "signature": None,
            "minOS": "",
            "executable": "",
            "entries": [],
            "usage": [],
            "missingUsage": [],
            "frameworks": [],
            "thirdPartyFrameworks": [],
            "bundles": [],
            "plugins": [],
            "trackingEnabled": None,
            "atsAllowsArbitraryLoads": None,
            "privacyManifests": [],
            "privacyManifestMissing": False,
            "requiredReasonAPIs": [],
            "privacyCollected": [],
            "trackingDomains": [],
            "error": "not a valid zip: %s" % exc,
        }
    return parse_ipa_zf(zf, len(data), name)

def _parse_ipa_zf_dict(out: Dict[str, Any], zf: zipfile.ZipFile) -> Dict[str, Any]:
    with zf:
        infos = zf.infolist()
        try:
            check_entries(len(infos))
        except ValueError as exc:
            out["error"] = str(exc)
            return out

        infos = [i for i in infos if safe_name(i.filename)]
        names = [i.filename for i in infos]
        out["entries"] = names
        root = _find_app_root(names)
        if not root:
            out["error"] = "不是合法 IPA：找不到 Payload/*.app/"
            return out

        plist_path = root + "Info.plist"
        plist: Optional[Dict[str, Any]] = None
        for i in infos:
            if i.filename == plist_path:
                try:
                    check_entry_size(i.file_size)
                    plist = _parse_plist(read_zip_member(zf, i))
                except Exception as exc:
                    out["error"] = "Info.plist 读取失败：%s" % exc
                break
        loc_strings = _load_localized_info_plist(zf, infos, root)
        if plist is None:
            out["error"] = out["error"] or "找不到或无法解析 %s" % plist_path
        else:
            out["bundleId"] = _plist_str(plist.get("CFBundleIdentifier"))
            out["appName"] = (
                loc_strings.get("CFBundleDisplayName")
                or _plist_str(plist.get("CFBundleDisplayName"))
                or loc_strings.get("CFBundleName")
                or _plist_str(plist.get("CFBundleName"))
                or ""
            )
            out["versionName"] = _plist_str(plist.get("CFBundleShortVersionString"))
            out["versionCode"] = _plist_str(plist.get("CFBundleVersion"))
            if out["versionName"] and out["versionCode"]:
                out["versionFull"] = "%s（%s）" % (out["versionName"], out["versionCode"])
            else:
                out["versionFull"] = out["versionName"] or out["versionCode"]
            out["minOS"] = _plist_str(plist.get("MinimumOSVersion"))
            out["executable"] = _plist_str(plist.get("CFBundleExecutable"))

            raw_qs = plist.get("LSApplicationQueriesSchemes")
            if isinstance(raw_qs, list):
                out["querySchemes"] = [str(x).strip() for x in raw_qs if isinstance(x, str) and x.strip()][:120]
            raw_urls = plist.get("CFBundleURLTypes")
            if isinstance(raw_urls, list):
                u_schemes: List[str] = []
                for ut in raw_urls:
                    if isinstance(ut, dict) and isinstance(ut.get("CFBundleURLSchemes"), list):
                        u_schemes.extend(str(s).strip() for s in ut["CFBundleURLSchemes"] if isinstance(s, str) and s.strip())
                out["urlSchemes"] = sorted(set(u_schemes))[:60]
            raw_bg = plist.get("UIBackgroundModes")
            if isinstance(raw_bg, list):
                out["backgroundModes"] = sorted({str(x).strip() for x in raw_bg if isinstance(x, str) and x.strip()})

            for key, meta in USAGE_KEYS.items():
                val = loc_strings.get(key) or plist.get(key)
                if isinstance(val, dict) and val:
                    val = "；".join("%s:%s" % (k, v) for k, v in list(val.items())[:4] if isinstance(v, str) and v.strip())
                if isinstance(val, str) and val.strip():
                    out["usage"].append({
                        "key": key, "api": meta["api"], "info": meta["info"],
                        "rule": meta["rule"], "text": val.strip(),
                    })
                else:
                    out["missingUsage"].append({
                        "key": key, "api": meta["api"], "info": meta["info"],
                        "rule": meta["rule"],
                    })

            att = loc_strings.get("NSUserTrackingUsageDescription") or plist.get("NSUserTrackingUsageDescription")
            out["trackingEnabled"] = isinstance(att, str) and bool(att.strip())
            ats = plist.get("NSAppTransportSecurity")
            if isinstance(ats, dict):
                out["atsDetail"] = _extract_ats_detail(ats)
                out["atsAllowsArbitraryLoads"] = bool(out["atsDetail"]["allowArbitraryLoads"])

        # 框架清单：Frameworks/*.framework
        fw = set()
        for n in names:
            if not n.startswith(root):
                continue
            rest = n[len(root):]
            if not rest.startswith("Frameworks/"):
                continue
            part = rest[len("Frameworks/"):].split("/", 1)[0]
            if part.endswith(".framework"):
                fw.add(part[: -len(".framework")])
            elif part.endswith(".dylib"):
                fw.add(part)
        out["frameworks"] = sorted(fw)
        out["thirdPartyFrameworks"] = sorted(x for x in fw if not _is_system(x))

        # .bundle 资源包（识别 CocoaPods 静态库 SDK 的重要依据）
        bundles = set()
        for n in names:
            if not n.startswith(root):
                continue
            rest = n[len(root):]
            parts = rest.split("/")
            for seg in parts:
                if seg.endswith(".bundle") and len(seg) > len(".bundle"):
                    bundles.add(seg)
                    break
        out["bundles"] = sorted(bundles)[:200]

        # 扩展（通知服务、小组件等）也算潜在收集点（不依赖显式 .appex/ 目录项）
        plugins = set()
        for n in names:
            if not n.startswith(root + "PlugIns/"):
                continue
            seg = n[len(root + "PlugIns/"):].split("/", 1)[0]
            if seg.endswith(".appex") and len(seg) > len(".appex"):
                plugins.add(seg[: -len(".appex")])
        out["plugins"] = sorted(plugins)

        # iOS 17 隐私清单：主 App、Frameworks、PlugIns 内都可能各有一份。
        manifests: List[Dict[str, Any]] = []
        seen_owner = set()
        for i in infos:
            fn = i.filename
            if not fn.endswith("PrivacyInfo.xcprivacy"):
                continue
            if not (fn.startswith(root) or fn.startswith("Payload/")):
                continue
            owner = _privacy_manifest_owner(fn, root)
            if owner in seen_owner:
                continue
            try:
                check_entry_size(i.file_size)
                parsed = _parse_privacy_manifest(read_zip_member(zf, i), owner)
            except Exception:
                continue
            if parsed:
                manifests.append(parsed)
                seen_owner.add(owner)
        out["privacyManifests"] = manifests
        out["privacyManifestMissing"] = not any(m["owner"] == "main" for m in manifests)
        reasons = sorted({a["category"] for m in manifests for a in m["accessedAPIs"]})
        out["requiredReasonAPIs"] = reasons
        collected = [c for m in manifests for c in m["collectedDataTypes"]]
        out["privacyCollected"] = collected
        out["trackingDomains"] = sorted({d for m in manifests for d in m["trackingDomains"]})

        # iOS 签名信息：证书在 Payload/*.app/embedded.mobileprovision 里。
        try:
            from .ipa_signing import extract_signature_ipa
            out["signature"] = extract_signature_ipa(zf)
        except Exception as exc:
            out["signature"] = {
                "signatureInfo": "", "certs": [], "primary": None,
                "teamName": "", "expiration": "",
                "error": "%s: %s" % (type(exc).__name__, exc),
            }

        # 单次 ZIP 解压同步复用：policy_scan + api_scan(IOS_MARKERS) + macho(主二进制优先)
        from . import endpoints as _ep_mod
        from .api_scan import IOS_MARKERS, Acc as ApiAcc, _is_ios_binary
        from .macho import _MAX_BINARY_BYTES, _is_candidate_macho, _select_macho_slices, scan_macho_bytes
        from .policy_scan import _Acc as PolicyAcc, _CHUNK as _POL_CHUNK, _TEXTY, _looks_binary_entry, finalize_policy_acc

        executable = out.get("executable") or ""
        main_path = root + executable if executable else ""
        ordered_infos = sorted(infos, key=lambda i: (0 if i.filename == main_path else 1, i.filename))

        policy_acc = PolicyAcc()
        policy_budget = 64 * 1024 * 1024
        policy_scanned: List[str] = []

        api_acc = ApiAcc(markers=IOS_MARKERS)
        api_budget = 96 * 1024 * 1024
        api_scanned: List[str] = []

        macho_budget = _MAX_BINARY_BYTES
        m_scanned: List[str] = []
        linked_fws: List[str] = []
        seen_fw = set()
        sens_syms: List[Dict[str, Any]] = []
        seen_sym = set()
        selectors: List[str] = []
        seen_sel = set()
        objc_classes: List[str] = []
        seen_cls = set()
        gates_by_id: Dict[str, Dict[str, Any]] = {}
        entitlements_main: Dict[str, Any] = {}
        flutter_plugins: List[str] = []
        flutter_channels: List[str] = []
        ep_parts: List[Dict[str, Any]] = []

        # 提取 Flutter iOS NOTICES.Z 插件列表
        try:
            from .hap import _FLUTTER_CHANNEL_BYTES, _extract_flutter_plugins_from_notices
            for info in infos:
                if info.filename.startswith(root) and info.filename.lower().endswith(("flutter_assets/notices.z", "flutter_assets/notices")) and 0 < info.file_size <= 16 * 1024 * 1024:
                    flutter_plugins = _extract_flutter_plugins_from_notices(read_zip_member(zf, info, 16 * 1024 * 1024))
                    break
        except Exception:
            _FLUTTER_CHANNEL_BYTES = None

        for info in ordered_infos:
            fn = info.filename
            if fn.endswith("/"):
                continue
            low = fn.lower()
            need_pol = (low.endswith(_TEXTY) or _looks_binary_entry(fn)) and policy_budget > 0
            need_api = _is_ios_binary(fn) and api_budget > 0
            need_macho = _is_candidate_macho(fn, executable, root) and 0 < info.file_size <= macho_budget
            if not (need_pol or need_api or need_macho):
                continue
            try:
                if need_macho:
                    with zf.open(info) as fh:
                        raw = fh.read(min(macho_budget + 1, _MAX_BINARY_BYTES + 1))
                    if _FLUTTER_CHANNEL_BYTES is not None and low.endswith("app.framework/app") and (b"flutter" in raw or b"amap" in raw or b"jpush" in raw):
                        for cm in _FLUTTER_CHANNEL_BYTES.finditer(raw):
                            cs = cm.group(0).decode("ascii", "ignore")
                            if cs not in flutter_channels and len(flutter_channels) < 60:
                                flutter_channels.append(cs)
                    if need_pol and policy_budget > 0:
                        policy_scanned.append(fn)
                        ps = raw if len(raw) <= policy_budget else raw[:policy_budget]
                        policy_budget -= len(ps)
                        policy_acc.feed(ps)
                        policy_acc.flush()
                    if need_api and api_budget > 0:
                        api_scanned.append(fn)
                        as_ = raw if len(raw) <= api_budget else raw[:api_budget]
                        api_budget -= len(as_)
                        api_acc.feed(as_)
                        api_acc.flush()
                    if len(raw) <= macho_budget and len(raw) >= 28 and _select_macho_slices(raw):
                        macho_budget -= len(raw)
                        try:
                            is_fw = "/Frameworks/" in fn.replace("\\", "/")
                            mres = scan_macho_bytes(raw, binary_name=fn.rsplit("/", 1)[-1], is_embedded_framework=is_fw)
                            m_scanned.append(fn)
                            if fn == main_path and mres.get("entitlements"):
                                entitlements_main = mres["entitlements"]
                            for fw_name in mres.get("linkedFrameworks") or []:
                                if fw_name not in seen_fw and len(linked_fws) < 200:
                                    seen_fw.add(fw_name)
                                    linked_fws.append(fw_name)
                            for sym in mres.get("sensitiveSymbols") or []:
                                key = (sym.get("symbol") or "", sym.get("source") or "")
                                if key not in seen_sym and len(sens_syms) < 120:
                                    seen_sym.add(key)
                                    sens_syms.append(sym)
                            for sel in mres.get("objcSelectorsHit") or []:
                                if sel not in seen_sel and len(selectors) < 120:
                                    seen_sel.add(sel)
                                    selectors.append(sel)
                            for cn in mres.get("objcClasses") or []:
                                if cn not in seen_cls and len(objc_classes) < 600:
                                    seen_cls.add(cn)
                                    objc_classes.append(cn)
                            for g in mres.get("sdkComplianceGates") or []:
                                sid = g.get("sdkId") or ""
                                prev = gates_by_id.get(sid)
                                if prev is None:
                                    gates_by_id[sid] = g
                                elif prev.get("status") == "missing" and g.get("status") == "present" and not g.get("fromEmbeddedFramework"):
                                    gates_by_id[sid] = g
                            if mres.get("endpoints"):
                                ep_parts.append(mres["endpoints"])
                        except Exception as exc:
                            out["machoError"] = "%s: %s" % (type(exc).__name__, exc)
                    del raw
                else:
                    with zf.open(info) as fh:
                        if need_pol:
                            policy_scanned.append(fn)
                        if need_api:
                            api_scanned.append(fn)
                        while (need_pol and policy_budget > 0) or (need_api and api_budget > 0):
                            to_read = min(_POL_CHUNK, max(policy_budget if need_pol else 0, api_budget if need_api else 0))
                            if to_read <= 0:
                                break
                            b = fh.read(to_read)
                            if not b:
                                break
                            if need_pol and policy_budget > 0:
                                ps = b if len(b) <= policy_budget else b[:policy_budget]
                                policy_budget -= len(ps)
                                policy_acc.feed(ps)
                            if need_api and api_budget > 0:
                                as_ = b if len(b) <= api_budget else b[:api_budget]
                                api_budget -= len(as_)
                                api_acc.feed(as_)
                    if need_pol:
                        policy_acc.flush()
                    if need_api:
                        api_acc.flush()
            except ZIP_ERRORS:
                continue

        policy_acc.flush()
        api_acc.flush()
        out["flutterPlugins"] = flutter_plugins
        out["policyEntry"] = finalize_policy_acc(policy_acc, scanned=policy_scanned, skipped="")
        out["apiRefs"] = {
            "hits": api_acc.result(),
            "scanned": api_scanned,
            "truncated": api_budget <= 0,
            "error": "",
        }
        out["macho"] = {
            "binariesScanned": m_scanned,
            "linkedFrameworks": linked_fws,
            "sensitiveSymbols": sens_syms,
            "objcSelectorsHit": selectors,
            "objcClasses": objc_classes,
            "sdkComplianceGates": list(gates_by_id.values()),
            "entitlements": entitlements_main,
        }
        if ep_parts:
            out["endpoints"] = _ep_mod.merge_endpoints(*ep_parts)

        # v2.2：跨端容器识别与业务功能画像提取
        try:
            from . import judge as _judge_mod
            from .features import detect_packer_and_frameworks, extract_business_features
            detected_sdks = _judge_mod._detect_sdks(out, "ios")  # noqa: SLF001
            pkr = detect_packer_and_frameworks(out, "ios", detected_sdks=detected_sdks)
            if flutter_channels:
                pkr["crossPlatformApis"] = list(dict.fromkeys((pkr.get("crossPlatformApis") or []) + flutter_channels))[:40]
            out["packer"] = pkr
            out["features"] = extract_business_features(out, "ios", detected_sdks=detected_sdks)
        except Exception as exc:
            out.setdefault("packer", {"packed": False, "packers": [], "frameworks": [], "crossPlatformApis": [], "warning": ""})
            out.setdefault("features", [])
            out["featuresError"] = "%s: %s" % (type(exc).__name__, exc)

    return out


def parse_ipa_file(path) -> Dict[str, Any]:
    p = Path(path)
    if not p.is_file():
        raise ValueError("artifact path must be a regular file: %s" % path)
    check_size(p.stat().st_size)
    return parse_ipa(p.read_bytes(), p.name)


__all__ = ["parse_ipa", "parse_ipa_zf", "parse_ipa_file", "USAGE_KEYS"]
