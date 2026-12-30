# -*- coding: utf-8 -*-
"""HarmonyOS NEXT（纯血鸿蒙）.hap / .hsp / .app 安装包只读解析器（纯标准库）。

支持：
  * Stage 模型 `module.json`（及可选 `pack.info`）
  * 兼容旧版 FA 模型 `config.json`（含 `.abc` 字节码条目时识别）
  * 多模块 `.app` 归档（自动解析并合并多个 `.hap` / `.hsp`）
  * `resources.index`（Restool 5.x / RestoolV2）二进制资源解析与 `string.json` 兜底，还原 `appName` 与权限 `reason`
  * HAP Signing Block（`<hap sign block>`）PKCS#7 证书链与 Provisioning Profile（debug/release、ACL）提取
  * `requestPermissions` 权限映射、缺失/过于笼统 `reason` 核查与 `querySchemes` 探测声明
  * `libs/**/*.so`、`resources/rawfile/**`、Flutter-OHOS `NOTICES.Z` 与 `libapp.so` 敏感通道
  * `.abc` 字节码兼容编译期 `@ohos:` / `@hms:`（冒号语法）与源码期 `@ohos.` / `@kit.`（点语法）敏感 API
  * OHPM 第三方包规范化提取与国内 SDK 合规前置门禁核查

安全边界：全程只读内存 bytes，不落盘、不执行代码，条目路径严格经 safe_name 校验。
"""
from __future__ import annotations

import io
import json
import re
import struct
import warnings
import zipfile
import zlib
from typing import Any, Dict, List, Optional, Set, Tuple

from . import endpoints as endpoints_mod
from .limits import ZIP_ERRORS, check_entries, check_entry_size, read_zip_member
from .safety import safe_name

_MAX_ABC_BYTES = 80 * 1024 * 1024
_MAX_LIBAPP_BYTES = 32 * 1024 * 1024
_CHUNK = 8 * 1024 * 1024
_HAP_SIGN_MAGIC = b"<hap sign block>"
_HAP_SUBBLOCK_SIGN = 0x20000000
_HAP_SUBBLOCK_PROFILE = 0x20000002

# 鸿蒙敏感权限 -> (中文说明, 信息类型, harmony 规则号, 是否要求必须写明 reason)
HARMONY_PERMISSIONS: Dict[str, Tuple[str, str, List[str], bool]] = {
    "ohos.permission.LOCATION": ("精确位置信息", "位置信息", ["5.7.7.1"], True),
    "ohos.permission.APPROXIMATELY_LOCATION": ("模糊位置信息", "位置信息", ["5.7.7.1"], True),
    "ohos.permission.LOCATION_IN_BACKGROUND": ("后台持续定位", "位置信息（后台）", ["5.7.7.1", "5.3.3.2"], True),
    "ohos.permission.MEDIA_LOCATION": ("读取媒体 EXIF 位置", "位置信息（照片经纬度）", ["5.7.7.1", "5.7.11.1"], True),
    "ohos.permission.APP_TRACKING_CONSENT": ("应用跟踪授权（OAID）", "设备标识（OAID）", ["5.8.7.1", "5.7.3.1"], True),
    "ohos.permission.READ_PASTEBOARD": ("读取剪贴板", "剪贴板内容", ["5.5.1.8"], True),
    "ohos.permission.CAMERA": ("使用相机", "摄像头画面", ["5.7.9.1"], True),
    "ohos.permission.MICROPHONE": ("使用麦克风", "麦克风音频", ["5.7.9.1"], True),
    "ohos.permission.READ_CONTACTS": ("读取通讯录", "通讯录", ["5.7.6.1"], True),
    "ohos.permission.WRITE_CONTACTS": ("写入通讯录", "通讯录", ["5.7.6.1"], True),
    "ohos.permission.READ_CALENDAR": ("读取日历", "日历日程", ["5.7.1.1"], True),
    "ohos.permission.WRITE_CALENDAR": ("写入日历", "日历日程", ["5.7.1.1"], True),
    "ohos.permission.READ_CALL_LOG": ("读取通话记录", "通话记录", ["5.7.4.1"], True),
    "ohos.permission.READ_MESSAGES": ("读取短信", "短信内容", ["5.7.5.1"], True),
    "ohos.permission.READ_IMAGEVIDEO": ("读取图片与视频", "相册图片/视频", ["5.7.11.1"], True),
    "ohos.permission.WRITE_IMAGEVIDEO": ("保存图片与视频", "相册图片/视频", ["5.7.11.1"], True),
    "ohos.permission.SHORT_TERM_WRITE_IMAGEVIDEO": ("临时保存图片/视频", "相册图片/视频", ["5.7.11.1"], False),
    "ohos.permission.READ_MEDIA": ("读取媒体文件", "相册/媒体文件", ["5.7.11.1"], True),
    "ohos.permission.READ_AUDIO": ("读取音频文件", "音频媒体文件", ["5.7.9.1"], True),
    "ohos.permission.WRITE_AUDIO": ("写入音频文件", "音频媒体文件", ["5.7.9.1"], True),
    "ohos.permission.READ_DOCUMENT": ("读取文档文件", "本地文档文件", ["5.7.11.1"], True),
    "ohos.permission.WRITE_DOCUMENT": ("写入文档文件", "本地文档文件", ["5.7.11.1"], True),
    "ohos.permission.FILE_ACCESS_PERSIST": ("持久化文件访问", "本地持久化文件", ["5.7.11.1"], False),
    "ohos.permission.ACTIVITY_MOTION": ("健身运动传感器", "运动/传感器信息", ["5.7.10.1"], True),
    "ohos.permission.ACCELEROMETER": ("访问加速度传感器", "加速度计（摇一摇广告）", ["5.7.10.1"], False),
    "ohos.permission.GYROSCOPE": ("访问陀螺仪传感器", "陀螺仪（摇一摇广告）", ["5.7.10.1"], False),
    "ohos.permission.DETECT_GESTURE": ("系统手势识别", "传感器/姿态信息", ["5.7.10.1"], False),
    "ohos.permission.READ_HEALTH_DATA": ("读取健康数据", "健康体征数据", ["5.2.2.1"], True),
    "ohos.permission.ACCESS_BIOMETRIC": ("生物特征认证", "指纹/人脸生物特征", ["5.7.8.1"], False),
    "ohos.permission.ACCESS_FIDO2_ONLINEAUTH": ("FIDO2 生物/在线认证", "生物认证凭证", ["5.7.8.1"], False),
    "ohos.permission.ACCESS_BLUETOOTH": ("访问蓝牙设备", "周边蓝牙设备", ["5.7.7.1"], True),
    "ohos.permission.ACCESS_NEARLINK": ("访问星闪设备", "周边星闪设备", ["5.7.7.1"], True),
    "ohos.permission.NFC_TAG": ("读取 NFC 标签", "NFC 标签信息", ["5.7.3.1"], False),
    "ohos.permission.NFC_CARD_EMULATION": ("NFC 卡模拟", "NFC 卡片信息", ["5.7.3.1"], False),
    "ohos.permission.GET_WIFI_INFO": ("读取 WiFi 信息", "WiFi SSID/BSSID", ["5.7.7.1", "5.7.3.1"], False),
    "ohos.permission.GET_NETWORK_INFO": ("读取网络状态", "网络类型与状态", ["5.7.3.1"], False),
    "ohos.permission.GET_BUNDLE_INFO": ("查询已安装应用信息", "应用包信息", ["5.7.2.1"], False),
    "ohos.permission.USE_FRAUD_APP_PICKER": ("涉诈应用选择器", "应用列表探测相关", ["5.7.2.1"], False),
    "ohos.permission.STORE_PERSISTENT_DATA": ("持久化数据存储（跨卸载）", "设备持久化标识", ["5.7.3.1"], False),
    "ohos.permission.DISTRIBUTED_DATASYNC": ("分布式数据同步", "跨设备同步数据", ["5.5.1.1"], True),
    "ohos.permission.KEEP_BACKGROUND_RUNNING": ("后台长时运行", "后台持续运行能力", ["5.3.3.2", "5.4.6.1"], False),
    "ohos.permission.KEEP_BACKGROUND_RUNNING_SYSTEM": ("系统级后台长时运行", "后台持续运行能力", ["5.3.3.2", "5.4.6.1"], False),
    "ohos.permission.SYSTEM_FLOAT_WINDOW": ("全局悬浮窗", "跨应用悬浮窗显示", ["5.8.6.1"], False),
    "ohos.permission.WINDOW_TOPMOST": ("顶层窗口显示", "顶层覆盖窗口", ["5.8.6.1"], False),
    "ohos.permission.PRIVACY_WINDOW": ("隐私防截屏窗口", "窗口防截屏保护", [], False),
    "ohos.permission.PROTECT_SCREEN_LOCK_DATA": ("锁屏数据保护", "锁屏文件访问控制", [], False),
    "ohos.permission.ACCESS_CERT_MANAGER": ("访问证书管理", "系统证书访问", ["5.8.6.1"], False),
    "ohos.permission.PUBLISH_AGENT_REMINDER": ("后台代理提醒", "定时通知提醒", ["5.2.4.3"], False),
    "ohos.permission.ACCESS_NOTIFICATION_POLICY": ("通知免打扰策略", "通知策略状态", ["5.2.4.3"], False),
}

# 鸿蒙 .abc 字节码 / rawfile 中的敏感 Kit 与设备标识引用。
# 实测 HarmonyOS NEXT 编译器会将源码 `@ohos.xxx` / `@hms.xxx` 编译为冒号语法 `@ohos:xxx` / `@hms:xxx`，
# 因此双语法并存以确保真实 HAP 与源码/合成测试都能 100% 命中。
HARMONY_MARKERS: List[Tuple[str, str, str, List[str], str]] = [
    ("@ohos:identifier.oaid", "鸿蒙 OAID 标识服务", "OAID 匿名设备标识", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("@ohos.identifier.oaid", "鸿蒙 OAID 标识服务", "OAID 匿名设备标识", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("@kit.AdsKit", "鸿蒙 AdsKit 广告/OAID 服务", "OAID 广告标识与定向推荐", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("@ohos:advertising", "鸿蒙广告服务", "广告标识与定向推荐", ["5.8.7.1", "5.2.4.1"], "需实测"),
    ("getAdvertisingId", "读取鸿蒙 OAID 广告标识", "OAID 广告标识", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("@ohos:deviceInfo", "读取鸿蒙设备基础信息", "设备型号/系统版本/硬件信息", ["5.7.3.1"], "需实测"),
    ("deviceInfo.ODID", "读取鸿蒙 ODID", "开发者匿名设备标识符（ODID）", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("AAID", "读取鸿蒙 AAID", "应用匿名标识（AAID）", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("@ohos:pasteboard", "鸿蒙剪贴板服务", "剪贴板内容", ["5.5.1.8"], "需实测"),
    ("@ohos.pasteboard", "鸿蒙剪贴板服务", "剪贴板内容", ["5.5.1.8"], "需实测"),
    ("getSystemPasteboard", "读取鸿蒙系统剪贴板", "剪贴板内容", ["5.5.1.8"], "需实测"),
    ("@ohos:geoLocationManager", "鸿蒙位置服务", "经纬度/位置轨迹", ["5.7.7.1"], "需实测"),
    ("@ohos.geoLocationManager", "鸿蒙位置服务", "经纬度/位置轨迹", ["5.7.7.1"], "需实测"),
    ("@kit.LocationKit", "鸿蒙 LocationKit 定位服务", "经纬度/位置轨迹", ["5.7.7.1"], "需实测"),
    ("@ohos:sensor", "鸿蒙传感器服务", "加速度计/陀螺仪（摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("@ohos.sensor", "鸿蒙传感器服务", "加速度计/陀螺仪（摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("@ohos:multimodalAwareness.motion", "鸿蒙运动/姿态感知", "运动传感器与用户姿态", ["5.7.10.1"], "需实测"),
    ("@kit.SensorServiceKit", "鸿蒙 SensorServiceKit 传感器", "加速度计/陀螺仪（摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("@ohos:multimedia.camera", "鸿蒙相机服务", "摄像头画面", ["5.7.9.1"], "需实测"),
    ("@ohos.multimedia.camera", "鸿蒙相机服务", "摄像头画面", ["5.7.9.1"], "需实测"),
    ("@ohos:multimedia.cameraPicker", "鸿蒙系统相机选择器", "摄像头拍摄画面", ["5.7.9.1"], "需实测"),
    ("@kit.CameraKit", "鸿蒙 CameraKit 相机服务", "摄像头画面", ["5.7.9.1"], "需实测"),
    ("@hms:core.scan.scanBarcode", "鸿蒙扫码服务", "摄像头扫码画面", ["5.7.9.1"], "需实测"),
    ("@hms:core.scan.customScan", "鸿蒙自定义扫码界面", "摄像头扫码画面", ["5.7.9.1"], "需实测"),
    ("@ohos:multimedia.audio", "鸿蒙音频服务", "麦克风音频", ["5.7.9.1"], "需实测"),
    ("@ohos.multimedia.audio", "鸿蒙音频服务", "麦克风音频", ["5.7.9.1"], "需实测"),
    ("@kit.AudioKit", "鸿蒙 AudioKit 音频服务", "麦克风音频", ["5.7.9.1"], "需实测"),
    ("@ohos:file.photoAccessHelper", "鸿蒙相册/媒体库服务", "相册图片与视频", ["5.7.11.1"], "需实测"),
    ("@ohos.multimedia.photoAccessHelper", "鸿蒙相册/媒体库服务", "相册图片与视频", ["5.7.11.1"], "需实测"),
    ("@kit.MediaLibraryKit", "鸿蒙 MediaLibraryKit 媒体库", "相册图片与视频", ["5.7.11.1"], "需实测"),
    ("@ohos:file.picker", "鸿蒙文件选择器", "用户选择本地文件/图片", ["5.7.11.1"], "需实测"),
    ("@ohos:file.cloudSync", "鸿蒙云空间文件同步", "云端同步文件数据", ["5.5.1.1"], "需实测"),
    ("@ohos:contact", "鸿蒙通讯录服务", "联系人信息", ["5.7.6.1"], "需实测"),
    ("@ohos.contact", "鸿蒙通讯录服务", "联系人信息", ["5.7.6.1"], "需实测"),
    ("@kit.ContactsKit", "鸿蒙 ContactsKit 通讯录", "联系人信息", ["5.7.6.1"], "需实测"),
    ("@ohos:calendarManager", "鸿蒙日历服务", "日程信息", ["5.7.1.1"], "需实测"),
    ("@ohos.calendarManager", "鸿蒙日历服务", "日程信息", ["5.7.1.1"], "需实测"),
    ("@kit.CalendarKit", "鸿蒙 CalendarKit 日历服务", "日程信息", ["5.7.1.1"], "需实测"),
    ("@ohos:telephony.sim", "鸿蒙 SIM 卡信息接口", "运营商/SIM 状态", ["5.7.3.1"], "需实测"),
    ("@ohos:telephony.radio", "鸿蒙蜂窝网络/基站接口", "基站/运营商信息", ["5.7.3.1", "5.7.7.1"], "需实测"),
    ("@ohos:telephony.data", "鸿蒙蜂窝数据接口", "运营商网络类型", ["5.7.3.1"], "需实测"),
    ("@ohos:telephony.call", "鸿蒙通话接口", "拨号/通话状态", ["5.7.5.1"], "需实测"),
    ("@ohos.telephony", "鸿蒙电话/SIM 服务", "运营商/通话信息", ["5.7.3.1"], "需实测"),
    ("@ohos:wifiManager", "鸿蒙 WiFi 管理接口", "WiFi SSID/BSSID/状态", ["5.7.7.1", "5.7.3.1"], "需实测"),
    ("@ohos:bluetoothManager", "鸿蒙蓝牙管理接口", "周边蓝牙设备信息", ["5.7.7.1"], "需实测"),
    ("@ohos:userIAM.userAuth", "鸿蒙生物特征认证接口", "指纹/人脸认证", ["5.7.8.1"], "需实测"),
    ("@kit.UserAuthenticationKit", "鸿蒙 UserAuthenticationKit 认证", "指纹/人脸认证", ["5.7.8.1"], "需实测"),
    ("@hms:security.fido2", "鸿蒙 FIDO2 认证服务", "生物/通行密钥认证", ["5.7.8.1"], "需实测"),
    ("@ohos:security.asset", "鸿蒙 Asset 关键资产存储", "跨卸载持久化凭证/标识", ["5.7.3.1", "5.8.6.1"], "需实测"),
    ("@ohos:security.huks", "鸿蒙 HUKS 密钥管理", "设备级持久密钥/标识存储", ["5.7.3.1", "5.8.6.1"], "需实测"),
    ("@kit.UniversalKeystoreKit", "鸿蒙 HUKS 通用密钥库", "设备级持久密钥/标识存储", ["5.7.3.1", "5.8.6.1"], "需实测"),
    ("@ohos:data.distributedKVStore", "鸿蒙分布式键值库", "跨设备同步偏好数据", ["5.5.1.1"], "需实测"),
    ("@ohos:distributedDeviceManager", "鸿蒙分布式设备管理", "周边可信设备信息", ["5.7.7.1", "5.5.1.1"], "需实测"),
    ("@ohos:bundle.bundleManager", "鸿蒙应用包管理", "应用安装/查询能力", ["5.7.2.1"], "需实测"),
    ("@ohos.bundle.bundleManager", "鸿蒙应用包管理", "应用安装/查询能力", ["5.7.2.1"], "需实测"),
    ("getAllBundleInfo", "鸿蒙枚举已安装应用", "已安装应用列表", ["5.7.2.1"], "倾向不符合"),
    ("canOpenLink", "探测目标应用/Scheme 是否安装", "通过 Link 探测已安装应用", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("@ohos:web.webview", "鸿蒙 WebView 内嵌网页", "内嵌 H5 与 Cookie/JS 交互", ["5.8.6.1", "5.5.1.3"], "需实测"),
    ("@kit.ArkWeb", "鸿蒙 ArkWeb 组件", "内嵌 H5 与 Cookie/JS 交互", ["5.8.6.1", "5.5.1.3"], "需实测"),
    ("registerJavaScriptProxy", "WebView 注册原生 JS 桥", "H5 可调用原生敏感接口", ["5.8.6.1"], "需实测"),
    ("@ohos:resourceschedule.backgroundTaskManager", "鸿蒙后台任务管理", "后台长时/延迟任务调度", ["5.3.3.2", "5.4.6.1"], "需实测"),
    ("@ohos:notificationManager", "鸿蒙本地通知管理", "消息通知发送与权限状态", ["5.2.4.3"], "需实测"),
    ("@hms:core.push.pushService", "华为 PushKit 推送服务", "推送 Token 与消息推送", ["5.2.4.3", "5.7.3.1"], "需实测"),
    ("@kit.PushKit", "华为 PushKit 推送服务", "推送 Token 与消息推送", ["5.2.4.3", "5.7.3.1"], "需实测"),
    ("pushService.getToken", "获取 PushKit 推送令牌", "设备推送 Token", ["5.2.4.3", "5.7.3.1"], "需实测"),
    ("@kit.AccountKit", "华为账号一键登录服务", "账号标识与手机号", ["5.1.3.1", "5.1.3.3"], "需实测"),
    ("@kit.PaymentKit", "华为支付服务", "订单与支付交易", ["5.7.13.1"], "需实测"),
    ("@ohos:net.vpnExtension", "鸿蒙 VPN 扩展能力", "全局网络流量接管与代理", ["5.8.6.1", "5.1.3.1"], "需实测"),
    ("@ohos:app.ability.VpnExtensionAbility", "鸿蒙 VPN 后台扩展组件", "全局网络流量接管", ["5.8.6.1", "5.3.3.2"], "需实测"),
    ("@hms:security.antifraudPicker", "鸿蒙涉诈应用选择器", "安全风控/应用识别", ["5.7.2.1"], "需实测"),
    ("@ohos:privacyManager", "鸿蒙隐私管理接口", "隐私权限状态", ["5.1.3.6"], "需实测"),
    ("@hms:core.appgalleryservice.privacyManager", "应用市场隐私管理服务", "隐私合规授权弹窗", ["5.1.3.6", "5.2.1.7"], "需实测"),
    ("updatePrivacyShow", "高德鸿蒙隐私弹窗告知前置", "SDK 合规前置门禁", ["5.2.1.7"], "需实测"),
    ("updatePrivacyAgree", "高德鸿蒙隐私同意前置", "SDK 合规前置门禁", ["5.2.1.7"], "需实测"),
]

_HARMONY_SDK_GATES: List[Tuple[str, str, Tuple[str, ...], Tuple[str, ...], List[str]]] = [
    ("com.amap.api", "高德鸿蒙定位/地图 SDK", ("@amap/", "amap_flutter_location"), ("updatePrivacyShow", "updatePrivacyAgree"), ["5.2.1.7", "5.5.2.3"]),
    ("com.umeng", "友盟鸿蒙统计 SDK", ("@umeng/",), ("preInit", "init"), ["5.2.1.7", "5.2.1.4"]),
    ("cn.jpush", "极光推送鸿蒙 SDK", ("jpush-harmony-sdk", "@jg/push"), ("setPrivacy", "init"), ["5.2.1.7", "5.2.4.3"]),
    ("com.sensorsdata", "神策鸿蒙统计 SDK", ("@sensorsdata/",), ("init",), ["5.2.1.7", "5.2.1.4"]),
    ("com.baidu.map", "百度鸿蒙定位 SDK", ("@bdmap/", "@baidu/"), ("setAgreePrivacy",), ["5.2.1.7", "5.5.2.3"]),
    ("com.tencent.map", "腾讯鸿蒙定位 SDK", ("@tencent/lbs",), ("setUserAgreePrivacy",), ["5.2.1.7", "5.5.2.3"]),
]

_VAGUE_HARMONY_REASON_RE = re.compile(
    r"^(?:用于)?(?:提供)?(?:更好的?)?(?:服务|体验|功能|业务|使用|正常运行|应用运行|app运行|系统功能|优化体验)[。!！.\s]*$",
    re.I,
)

_OHPM_RE = re.compile(rb"@[a-z][a-z0-9_-]{1,30}/[a-z][a-z0-9_.-]{1,50}")
_EXTRA_OHPM_TOKENS = (b"jpush-harmony-sdk",)
_IGNORE_OHPM_SCOPES = (b"@ohos/", b"@kit/", b"@hms/", b"@types/", b"@arkts/")
_FLUTTER_CHANNEL_BYTES = re.compile(rb"(?:flutter\.baseflow\.com/[a-z0-9_./-]+|dev\.fluttercommunity\.plus/[a-z0-9_./-]+|plugins\.flutter\.io/[a-z0-9_./-]+|com\.ryanheise\.[a-z0-9_./-]+|com\.pichillilorenzo/[a-z0-9_./-]+|amap_flutter_location|jpush_flutter|fluwx|tobias|sensors_analytics_flutter_plugin)")

# 仅保留真正具备隐私/设备/网络/系统能力的 Flutter 插件名，避免把 async/args/archive 等纯工具库混入清单
_CURATED_FLUTTER_PLUGINS = frozenset({
    "geolocator", "geolocator_apple", "geolocator_android", "geolocator_ohos",
    "location", "amap_flutter_location", "amap_flutter_map",
    "device_info_plus", "package_info_plus", "connectivity_plus", "battery_plus",
    "network_info_plus", "sensors_plus", "android_id",
    "image_picker", "image_picker_ios", "image_picker_ohos", "image_cropper",
    "file_picker", "file_selector", "file_selector_ohos", "mobile_scanner", "qr_code_scanner",
    "permission_handler", "permission_handler_ohos", "permission_handler_apple",
    "shared_preferences", "shared_preferences_foundation", "shared_preferences_ohos",
    "flutter_secure_storage", "local_auth", "record", "audio_service", "camera",
    "flutter_inappwebview", "flutter_inappwebview_ios", "flutter_inappwebview_ohos",
    "webview_flutter", "url_launcher", "app_links", "share_plus", "open_filex",
    "in_app_purchase", "in_app_purchase_ohos", "jpush_flutter", "fluwx", "tobias",
    "sensors_analytics_flutter_plugin", "firebase_core", "firebase_analytics",
    "firebase_crashlytics", "firebase_messaging", "sentry_flutter",
    "google_mobile_ads", "google_sign_in", "flutter_webrtc", "contacts_service",
    "flutter_blue_plus", "flutter_local_notifications", "workmanager",
    "wakelock_plus", "media_kit", "rhttp", "dio",
})

_FLUTTER_NOTICE_LINE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{2,48}$")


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


def _extract_flutter_plugins_from_notices(raw: bytes) -> List[str]:
    """从 Flutter flutter_assets/NOTICES.Z（或 NOTICES）中提取与隐私/能力相关的插件列表。"""
    if not raw or len(raw) > 16 * 1024 * 1024:
        return []
    text_bytes = raw
    if raw[:2] == b"\x1f\x8b":
        try:
            text_bytes = zlib.decompress(raw, wbits=16 + zlib.MAX_WBITS)
        except zlib.error:
            return []
    elif raw[:1] == b"\x78":
        try:
            text_bytes = zlib.decompress(raw)
        except zlib.error:
            return []
    if len(text_bytes) > 24 * 1024 * 1024:
        text_bytes = text_bytes[:24 * 1024 * 1024]
    found: Set[str] = set()
    for block in text_bytes.decode("utf-8", "ignore").split("-" * 40):
        for ln in block.splitlines()[:4]:
            s = ln.strip()
            if not s or not _FLUTTER_NOTICE_LINE_RE.match(s):
                continue
            low = s.lower()
            if low in _CURATED_FLUTTER_PLUGINS:
                found.add(low)
            break
    return sorted(found)


def _normalize_ohpm_token(tok: str) -> str:
    """将 @device_info_plus/ets、@entry/device_info_plus 等 OHPM 模块路径规整到包级标识。"""
    t = tok.strip().lower()
    if t.startswith("@entry/") and len(t) > 7:
        return t[7:]
    parts = t.split("/", 1)
    if len(parts) == 2 and parts[1] in ("ets", "index", "src", "main"):
        return parts[0].lstrip("@")
    return t


def _load_harmony_string_resources(zf: zipfile.ZipFile, by_name: Dict[str, zipfile.ZipInfo]) -> Dict[str, str]:
    """解析 resources/base/element/string.json 与 resources/zh*/element/string.json。"""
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


def _parse_resources_index(blob: bytes, want_ids: Optional[Set[int]] = None,
                           want_names: Optional[Set[str]] = None) -> Tuple[Dict[int, str], Dict[str, str]]:
    """从编译后的 OpenHarmony `resources.index`（支持 Restool 5.x 与 RestoolV2 6.x）还原字符串值。"""
    by_id: Dict[int, str] = {}
    by_name: Dict[str, str] = {}
    n = len(blob)
    if n < 32 or n > 32 * 1024 * 1024:
        return by_id, by_name

    # 格式 1：Restool 5.x（record = <uint32 size><uint32 type=9><uint32 res_id><uint16 vlen><val><uint16 klen><key>）
    if blob[:8] == b"Restool ":
        pos = blob.find(b"\x09\x00\x00\x00", 128)
        if pos < 0:
            return by_id, by_name
        # 线性扫描带严格边界约束的 string 记录（type=9）
        scanned = 0
        while pos >= 4 and pos + 12 <= n and scanned < 8000:
            idx = blob.find(b"\x09\x00\x00\x00", pos)
            if idx < 0:
                break
            pos = idx + 4
            scanned += 1
            if idx < 4 or idx + 10 > n:
                continue
            rsize = struct.unpack_from("<I", blob, idx - 4)[0]
            if rsize < 14 or rsize > 2048 or idx - 4 + rsize > n:
                continue
            rid = struct.unpack_from("<I", blob, idx + 4)[0]
            if not (0x01000000 <= rid <= 0x0FFFFFFF):
                continue
            vlen = struct.unpack_from("<H", blob, idx + 8)[0]
            if vlen == 0 or vlen > 1024 or idx + 10 + vlen + 2 > n:
                continue
            raw_val = blob[idx + 10:idx + 10 + vlen].rstrip(b"\x00")
            kpos = idx + 10 + vlen
            klen = struct.unpack_from("<H", blob, kpos)[0]
            if klen == 0 or klen > 256 or kpos + 2 + klen > n:
                continue
            raw_key = blob[kpos + 2:kpos + 2 + klen].rstrip(b"\x00")
            if not raw_key or not re.fullmatch(rb"[A-Za-z0-9_.-]+", raw_key):
                continue
            key_s = raw_key.decode("ascii", "ignore")
            try:
                val_s = raw_val.decode("utf-8").strip()
            except UnicodeDecodeError:
                continue
            if not val_s:
                continue
            if (want_ids is None or rid in want_ids) and rid not in by_id:
                by_id[rid] = val_s
            if (want_names is None or key_s in want_names) and key_s not in by_name:
                by_name[key_s] = val_s
        return by_id, by_name

    # 格式 2：RestoolV2 6.x
    # DATA 段结构：DATA<u32 size><u32 count>，每条记录为：
    #   <u32 res_id><u32 rec_size><u32 entry_count> + entry_count * (<u32 cfg_idx><u32 val_off>)
    # 其中 val_off 为文件绝对偏移，指向 <u16 vlen><utf8_bytes>
    if blob[:9] == b"RestoolV2":
        data_pos = blob.find(b"DATA")
        if data_pos < 0 or data_pos + 12 > n:
            return by_id, by_name
        idss_pos = blob.find(b"IDSS")
        id_to_name: Dict[int, str] = {}
        target_ids = set(want_ids or ())
        if idss_pos > 0 and want_names and idss_pos < data_pos:
            seg = blob[idss_pos:data_pos]
            for wname in want_names:
                wb = wname.encode("ascii", "ignore")
                needle = struct.pack("<I", len(wb)) + wb
                koff = seg.find(needle)
                if koff >= 8:
                    for back in range(4, min(koff + 1, 20), 4):
                        cand = struct.unpack_from("<I", seg, koff - back)[0]
                        if 0x01000000 <= cand <= 0x0FFFFFFF:
                            id_to_name[cand] = wname
                            target_ids.add(cand)
                            break
        data_size, rec_count = struct.unpack_from("<II", blob, data_pos + 4)
        cur = data_pos + 12
        end_data = min(n, data_pos + 8 + data_size) if data_size >= 12 else n
        seen = 0
        max_recs = min(rec_count if rec_count > 0 else 50000, 50000)
        while cur + 12 <= end_data and seen < max_recs:
            rid, rsize, ecount = struct.unpack_from("<III", blob, cur)
            if rsize < 12 or cur + rsize > n or ecount == 0 or ecount > 128:
                break
            if (want_ids is None and not want_names) or rid in target_ids:
                # 优先取 base（cfg_idx == 0），无则取首项
                best_val = ""
                for ei in range(ecount):
                    eoff = cur + 12 + ei * 8
                    if eoff + 8 > cur + rsize:
                        break
                    cfg_idx, val_off = struct.unpack_from("<II", blob, eoff)
                    if val_off + 2 >= n:
                        continue
                    vlen = struct.unpack_from("<H", blob, val_off)[0]
                    if not (1 <= vlen <= 512) or val_off + 2 + vlen > n:
                        continue
                    raw_s = blob[val_off + 2:val_off + 2 + vlen].rstrip(b"\x00")
                    if not raw_s:
                        continue
                    try:
                        s_dec = raw_s.decode("utf-8").strip()
                    except UnicodeDecodeError:
                        continue
                    if not s_dec or not all(ch.isprintable() for ch in s_dec):
                        continue
                    if cfg_idx == 0:
                        best_val = s_dec
                        break
                    if not best_val:
                        best_val = s_dec
                if best_val:
                    if (want_ids is None or rid in target_ids) and rid not in by_id:
                        by_id[rid] = best_val
                    if rid in id_to_name and id_to_name[rid] not in by_name:
                        by_name[id_to_name[rid]] = best_val
                if target_ids and target_ids.issubset(by_id.keys()):
                    break
            cur += rsize
            seen += 1
    return by_id, by_name


def _is_vague_harmony_reason(reason: str, app_name: str = "") -> bool:
    r = (reason or "").strip()
    if not r or r.startswith("$string:"):
        return False
    if app_name and r.lower() == app_name.strip().lower():
        return True
    if len(r) < 6:
        return True
    return bool(_VAGUE_HARMONY_REASON_RE.match(r))


def _pick_leaf_cert(certs: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not certs:
        return None
    for c in certs:
        subj = str(c.get("subject") or "")
        iss = str(c.get("issuer") or "")
        if subj and subj != iss and "Root CA" not in subj and "Developer Relations CA" not in subj and " CA " not in subj:
            return c
    return certs[0]


def parse_hap_signature(data_or_tail: bytes, total_size: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """解析 HarmonyOS `<hap sign block>`（v2/v3）签名块，提取叶证书与 Profile 元信息。

    支持传入完整 HAP bytes，或传入文件末尾切片（配合 total_size 换算 ZIP Central Directory 相对偏移）。
    """
    if not data_or_tail or len(data_or_tail) < 32:
        return None
    from .asn1 import DerError, parse_certificate
    from .signing import _certs_from_pkcs7, _is_expired, _is_self_signed, _summary

    base_off = max(0, int(total_size) - len(data_or_tail)) if total_size else 0
    end_pos = len(data_or_tail)
    eocd = data_or_tail.rfind(b"PK\x05\x06", max(0, len(data_or_tail) - 65558))
    if eocd >= 0 and eocd + 20 <= len(data_or_tail):
        cd_off = struct.unpack_from("<I", data_or_tail, eocd + 16)[0]
        rel_cd = cd_off - base_off
        if 32 <= rel_cd <= len(data_or_tail):
            end_pos = rel_cd

    if end_pos < 32:
        return None
    blk_cnt, blk_sz, magic, ver = struct.unpack_from("<IQ16sI", data_or_tail, end_pos - 32)
    if magic != _HAP_SIGN_MAGIC:
        return None
    if blk_cnt == 0 or blk_cnt > 32 or blk_sz < 32 or blk_sz > end_pos or blk_sz > 16 * 1024 * 1024:
        return None

    blk_start = end_pos - blk_sz
    out: Dict[str, Any] = {
        "schemes": ["hap-v%d" % ver],
        "certs": [],
        "primary": None,
        "signatureInfo": "",
        "sigValid": None,
        "selfSigned": None,
        "expired": None,
        "summary": "",
        "profileType": "",
        "developerId": "",
        "allowedAcls": [],
        "error": "",
    }
    for i in range(blk_cnt):
        ent_off = blk_start + i * 12
        if ent_off + 12 > end_pos - 32:
            break
        btype, blen, boff = struct.unpack_from("<III", data_or_tail, ent_off)
        if blen == 0 or boff + blen > blk_sz or blk_start + boff + blen > end_pos:
            continue
        sub = data_or_tail[blk_start + boff:blk_start + boff + blen]
        if btype == _HAP_SUBBLOCK_SIGN:
            try:
                ders = _certs_from_pkcs7(sub)
            except Exception:
                ders = []
            for der in ders:
                try:
                    out["certs"].append(parse_certificate(der))
                except DerError:
                    continue
        elif btype == _HAP_SUBBLOCK_PROFILE:
            js_start = sub.find(b"{")
            js_end = sub.rfind(b"}")
            if 0 <= js_start < js_end:
                try:
                    prof = json.loads(sub[js_start:js_end + 1].decode("utf-8", "ignore"))
                    if isinstance(prof, dict):
                        out["profileType"] = str(prof.get("type") or "")
                        binfo = prof.get("bundle-info") if isinstance(prof.get("bundle-info"), dict) else {}
                        out["developerId"] = str(binfo.get("developer-id") or "")
                        acls = prof.get("acls") if isinstance(prof.get("acls"), dict) else {}
                        allowed = acls.get("allowed-acls")
                        if isinstance(allowed, list):
                            out["allowedAcls"] = [str(a) for a in allowed if isinstance(a, str) and a][:30]
                except Exception:
                    pass

    primary = _pick_leaf_cert(out["certs"])
    if primary is not None:
        out["primary"] = primary
        out["signatureInfo"] = str(primary.get("subject") or "")
        out["selfSigned"] = _is_self_signed(primary)
        out["expired"] = _is_expired(primary)
        base_sum = _summary(out)
        extra = []
        if base_sum:
            extra.append(base_sum)
        if out["profileType"]:
            extra.append("类型 %s" % out["profileType"])
        out["summary"] = " · ".join(extra)
    elif out["profileType"]:
        out["summary"] = "HAP v%d 签名（%s）" % (ver, out["profileType"])
    return out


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


def looks_like_harmony_app(zf: zipfile.ZipFile) -> bool:
    """判断 ZIP 是否为包含多个 `.hap`/`.hsp` 模块的 HarmonyOS `.app` 归档。"""
    try:
        names = set(zf.namelist())
    except ZIP_ERRORS:
        return False
    if "AndroidManifest.xml" in names or "module.json" in names:
        return False
    if any(n.startswith("Payload/") and n.endswith(".app/Info.plist") for n in names):
        return False
    has_hap = any(n.lower().endswith((".hap", ".hsp")) and "/" not in n.strip("/") for n in names)
    return has_hap


def _eval_harmony_sdk_gates(ohpm_pkgs: List[str], abc_text_tokens: Set[str]) -> List[Dict[str, Any]]:
    gates: List[Dict[str, Any]] = []
    ohpm_low = [p.lower() for p in ohpm_pkgs]
    for sdk_id, sdk_name, triggers, req_methods, rules in _HARMONY_SDK_GATES:
        hit_trig = ""
        for t in triggers:
            tl = t.lower()
            if any(tl in p for p in ohpm_low):
                hit_trig = t
                break
        if not hit_trig:
            continue
        present = [m for m in req_methods if m in abc_text_tokens]
        missing = [m for m in req_methods if m not in abc_text_tokens]
        status = "missing" if missing else "present"
        detail = (
            f"检出 {sdk_name}（{hit_trig}），但 .abc 未见隐私合规前置调用：{'、'.join(missing)}"
            if missing else
            f"检出 {sdk_name} 及合规前置调用：{'、'.join(present)}（仍需动态确认调用时序）"
        )
        gates.append({
            "sdkId": sdk_id,
            "sdkName": sdk_name,
            "trigger": hit_trig,
            "required": list(req_methods),
            "present": present,
            "missing": missing,
            "status": status,
            "suggested": "倾向不符合" if status == "missing" else "需实测",
            "rules": list(rules),
            "detail": detail,
        })
    return gates


def _scan_hap_bytecode_and_policy(
    zf: zipfile.ZipFile,
    infos: List[zipfile.ZipInfo],
    policy_max_bytes: int = 64 * 1024 * 1024,
) -> Tuple[Dict[str, Any], List[str], Dict[str, List[str]], Dict[str, Any], List[str], List[str], Set[str]]:
    """单次 ZIP 解压同步完成鸿蒙字节码/rawfile（API + OHPM + 端点）、Flutter 通道/插件与隐私政策入口扫描。"""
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
    flutter_plugins: Set[str] = set()
    flutter_channels: Set[str] = set()
    gate_tokens: Set[str] = set()
    ep_parts: List[Dict[str, List[str]]] = []
    budget = _MAX_ABC_BYTES
    policy_budget = policy_max_bytes
    so_policy_budget = min(policy_max_bytes, _MAX_SO_POLICY_TOTAL)

    _gate_needles = (b"updatePrivacyShow", b"updatePrivacyAgree", b"setAgreePrivacy", b"setUserAgreePrivacy", b"preInit", b"setPrivacy")

    for info in infos:
        fn = info.filename
        if fn.endswith("/") or info.file_size <= 0:
            continue
        low = fn.lower()
        is_so = low.endswith(".so")
        is_libapp = low.endswith("/libapp.so") and info.file_size <= _MAX_LIBAPP_BYTES
        is_notices = low.endswith(("flutter_assets/notices.z", "flutter_assets/notices")) and info.file_size <= 16 * 1024 * 1024
        need_abc = (fn.endswith(".abc") or fn.startswith("resources/rawfile/")) and budget > 0
        need_pol = (
            (0 < info.file_size <= _MAX_SO_POLICY_FILE and so_policy_budget > 0)
            if is_so
            else ((low.endswith(_TEXTY) or _looks_binary_entry(fn)) and policy_budget > 0)
        )
        if not (need_abc or need_pol or is_libapp or is_notices):
            continue
        try:
            if is_notices:
                nraw = read_zip_member(zf, info, 16 * 1024 * 1024)
                flutter_plugins.update(_extract_flutter_plugins_from_notices(nraw))
                continue
            with zf.open(info) as fh:
                if need_abc:
                    scanned.append(fn)
                if need_pol:
                    policy_scanned.append(fn)
                carry = b""
                while (need_abc and budget > 0) or (need_pol and (so_policy_budget if is_so else policy_budget) > 0) or is_libapp:
                    rem_pol = (so_policy_budget if is_so else policy_budget) if need_pol else 0
                    read_sz = min(
                        _CHUNK,
                        max(budget if need_abc else 0, rem_pol, _CHUNK if is_libapp else 0),
                    )
                    if read_sz <= 0:
                        break
                    chunk = fh.read(read_sz)
                    if not chunk:
                        break
                    if is_libapp:
                        if b"flutter" in chunk or b"amap" in chunk or b"jpush" in chunk or b"fluwx" in chunk or b"tobias" in chunk or b"sensors" in chunk:
                            for m in _FLUTTER_CHANNEL_BYTES.finditer(carry + chunk if carry else chunk):
                                flutter_channels.add(m.group(0).decode("ascii", "ignore"))
                    if need_abc and budget > 0:
                        sub = chunk if len(chunk) <= budget else chunk[:budget]
                        budget -= len(sub)
                        acc.feed(sub)
                        blob = carry + sub if carry else sub
                        if b"@" in blob:
                            for m in _OHPM_RE.finditer(blob):
                                tok = m.group(0)
                                if any(tok.startswith(p) for p in _IGNORE_OHPM_SCOPES):
                                    continue
                                ohpm_hits.add(_normalize_ohpm_token(tok.decode("ascii", "ignore")))
                        for ext in _EXTRA_OHPM_TOKENS:
                            if ext in blob:
                                ohpm_hits.add(ext.decode("ascii", "ignore").lower())
                        for gn in _gate_needles:
                            if gn in blob:
                                gate_tokens.add(gn.decode("ascii"))
                        if b"http://" in blob or b"https://" in blob:
                            if len(blob) > 256:
                                ep_parts.append(endpoints_mod.extract_endpoints([blob[:-256]]))
                        carry = blob[-256:]
                    elif is_libapp:
                        carry = chunk[-256:]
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
    return api_refs, sorted(ohpm_hits)[:200], eps, policy_entry, sorted(flutter_plugins)[:100], sorted(flutter_channels)[:60], gate_tokens


def _scan_hap_bytecode(zf: zipfile.ZipFile, infos: List[zipfile.ZipInfo]) -> Tuple[Dict[str, Any], List[str], Dict[str, List[str]]]:
    api_refs, ohpm_pkgs, eps, _pol, _fp, _fc, _gt = _scan_hap_bytecode_and_policy(zf, infos, policy_max_bytes=0)
    return api_refs, ohpm_pkgs, eps


def parse_hap_zf(zf: zipfile.ZipFile, total_size: int, name: str = "app.hap",
                 sig_bytes: Optional[bytes] = None) -> Dict[str, Any]:
    """从已打开的 ZipFile 解析 HarmonyOS NEXT `.hap` / `.hsp` 安装包。"""
    out: Dict[str, Any] = {
        "format": "hap",
        "name": name,
        "size": total_size,
        "appSize": _human_size(total_size),
        "appName": "",
        "bundleId": "",
        "versionName": "",
        "versionCode": "",
        "vendor": "",
        "moduleName": "",
        "moduleType": "",
        "entries": [],
        "nativeLibs": [],
        "assets": [],
        "querySchemes": [],
        "harmonyPermissions": [],
        "permissions": [],
        "missingPermissionReasons": [],
        "vaguePermissionReasons": [],
        "components": [],
        "ohpmPackages": [],
        "flutterPlugins": [],
        "sdkComplianceGates": [],
        "signature": None,
        "apiRefs": {"hits": [], "scanned": [], "error": ""},
        "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
        "error": "",
    }
    if sig_bytes:
        try:
            out["signature"] = parse_hap_signature(sig_bytes, total_size=total_size)
        except Exception as exc:
            out["signature"] = {"signatureInfo": "", "summary": "", "error": str(exc)[:200]}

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
        for i in safe_infos:
            fn = i.filename
            if fn.startswith("libs/") and fn.endswith(".so"):
                out["nativeLibs"].append(fn)
            elif fn.startswith("resources/rawfile/") and not fn.endswith("/"):
                out["assets"].append(fn)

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
        if isinstance(mod_sec.get("querySchemes"), list):
            out["querySchemes"] = [str(q).strip() for q in mod_sec["querySchemes"] if isinstance(q, str) and q.strip()][:80]

        # 2) 解析 string.json + 编译后的 resources.index（Restool 5.x / RestoolV2）
        res_strings = _load_harmony_string_resources(zf, by_name)
        raw_perms = mod_sec.get("requestPermissions") if isinstance(mod_sec.get("requestPermissions"), list) else (
            mod_sec.get("reqPermissions") if isinstance(mod_sec.get("reqPermissions"), list) else []
        )
        want_ids: Set[int] = set()
        want_names: Set[str] = set()
        app_lbl = str(app_sec.get("label") or "").strip()
        app_lbl_id = app_sec.get("labelId")
        if isinstance(app_lbl_id, int) and app_lbl_id > 0:
            want_ids.add(app_lbl_id)
        if app_lbl.startswith("$string:"):
            want_names.add(app_lbl[len("$string:"):].strip())
        for rp in raw_perms:
            if not isinstance(rp, dict):
                continue
            rid = rp.get("reasonId")
            if isinstance(rid, int) and rid > 0:
                want_ids.add(rid)
            rtxt = str(rp.get("reason") or "").strip()
            if rtxt.startswith("$string:"):
                want_names.add(rtxt[len("$string:"):].strip())

        idx_by_id: Dict[int, str] = {}
        idx_by_name: Dict[str, str] = {}
        if "resources.index" in by_name and (want_ids or want_names) and by_name["resources.index"].file_size <= 32 * 1024 * 1024:
            try:
                ri_raw = read_zip_member(zf, by_name["resources.index"], 32 * 1024 * 1024)
                idx_by_id, idx_by_name = _parse_resources_index(ri_raw, want_ids=want_ids, want_names=want_names)
            except Exception:
                pass

        # 还原 appName
        resolved_app_name = ""
        if app_lbl and not app_lbl.startswith("$string:"):
            resolved_app_name = app_lbl
        elif isinstance(app_lbl_id, int) and app_lbl_id in idx_by_id:
            resolved_app_name = idx_by_id[app_lbl_id]
        elif app_lbl.startswith("$string:"):
            ak = app_lbl[len("$string:"):].strip()
            resolved_app_name = res_strings.get(ak) or idx_by_name.get(ak) or ""
        out["appName"] = resolved_app_name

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
            rid = rp.get("reasonId")
            if isinstance(rid, int) and rid in idx_by_id:
                reason_resolved = idx_by_id[rid]
            elif reason.startswith("$string:"):
                rkey = reason[len("$string:"):].strip()
                reason_resolved = res_strings.get(rkey) or idx_by_name.get(rkey) or reason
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
                elif _is_vague_harmony_reason(reason_resolved, resolved_app_name):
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

        # 4) 单次 ZIP 解压同步扫描字节码、资源、Flutter 插件/通道与隐私政策入口
        flutter_channels: List[str] = []
        gate_tokens: Set[str] = set()
        try:
            api_refs, ohpm_pkgs, eps, policy_entry, flutter_plugins, flutter_channels, gate_tokens = _scan_hap_bytecode_and_policy(zf, safe_infos)
            out["apiRefs"] = api_refs
            out["ohpmPackages"] = ohpm_pkgs
            out["endpoints"] = eps
            out["policyEntry"] = policy_entry
            out["flutterPlugins"] = flutter_plugins
            out["sdkComplianceGates"] = _eval_harmony_sdk_gates(ohpm_pkgs, gate_tokens)
        except Exception as exc:
            out["policyEntry"] = {"hasEntry": False, "error": str(exc)[:200]}

        # 5) 跨端容器与业务功能画像提取
        try:
            from . import judge as _judge_mod
            from .features import detect_packer_and_frameworks, extract_business_features
            detected_sdks = _judge_mod._detect_sdks(out, "harmony")  # noqa: SLF001
            pkr = detect_packer_and_frameworks(out, "harmony", detected_sdks=detected_sdks)
            if flutter_channels:
                merged_ca = list(dict.fromkeys((pkr.get("crossPlatformApis") or []) + flutter_channels))
                pkr["crossPlatformApis"] = merged_ca[:40]
            out["packer"] = pkr
            out["features"] = extract_business_features(out, "harmony", detected_sdks=detected_sdks)
        except Exception as exc:
            out["packer"] = {"packed": False, "packers": [], "frameworks": [], "crossPlatformApis": [], "warning": ""}
            out["features"] = []
            out["featuresError"] = "%s: %s" % (type(exc).__name__, exc)

    return out


def parse_harmony_app_zf(zf: zipfile.ZipFile, total_size: int, name: str = "bundle.app") -> Dict[str, Any]:
    """解析包含多个 `.hap` / `.hsp` 模块的 HarmonyOS `.app` 安装归档。"""
    modules: List[Dict[str, Any]] = []
    with zf:
        infos = [i for i in zf.infolist() if safe_name(i.filename) and i.filename.lower().endswith((".hap", ".hsp")) and "/" not in i.filename.strip("/")]
        infos.sort(key=lambda i: (0 if "entry" in i.filename.lower() else 1, i.filename))
        for info in infos[:16]:
            try:
                check_entry_size(info.file_size)
                raw_mod = read_zip_member(zf, info)
                modules.append(parse_hap(raw_mod, info.filename))
            except Exception:
                continue
    if not modules:
        return {
            "format": "hap", "name": name, "size": total_size, "appSize": _human_size(total_size),
            "error": ".app 中未找到可解析的 .hap / .hsp 模块",
        }
    base = dict(modules[0])
    base["name"] = name
    base["size"] = total_size
    base["appSize"] = _human_size(total_size)
    base["moduleCount"] = len(modules)
    if len(modules) == 1:
        return base

    # 合并其余模块事实
    def _merge_unique(key: str) -> List[Any]:
        seen = set()
        out_l = []
        for m in modules:
            for item in m.get(key) or []:
                sig = json.dumps(item, ensure_ascii=False, sort_keys=True) if isinstance(item, dict) else str(item)
                if sig not in seen:
                    seen.add(sig)
                    out_l.append(item)
        return out_l

    for k in ("permissions", "harmonyPermissions", "missingPermissionReasons", "vaguePermissionReasons",
              "components", "nativeLibs", "assets", "querySchemes", "ohpmPackages", "flutterPlugins",
              "sdkComplianceGates"):
        base[k] = _merge_unique(k)
    hit_map: Dict[str, Dict[str, Any]] = {}
    scanned_all: List[str] = []
    for m in modules:
        ar = m.get("apiRefs") or {}
        scanned_all.extend(ar.get("scanned") or [])
        for h in ar.get("hits") or []:
            mk = str(h.get("marker") or "")
            if mk not in hit_map:
                hit_map[mk] = dict(h)
            else:
                hit_map[mk]["count"] = int(hit_map[mk].get("count") or 0) + int(h.get("count") or 0)
    base["apiRefs"] = {"hits": list(hit_map.values()), "scanned": scanned_all[:100], "error": ""}
    base["endpoints"] = endpoints_mod.merge_endpoints(*(m.get("endpoints") or {} for m in modules))
    if not base.get("appName"):
        for m in modules:
            if m.get("appName"):
                base["appName"] = m["appName"]
                break
    try:
        from . import judge as _judge_mod
        from .features import detect_packer_and_frameworks, extract_business_features
        detected_sdks = _judge_mod._detect_sdks(base, "harmony")  # noqa: SLF001
        base["packer"] = detect_packer_and_frameworks(base, "harmony", detected_sdks=detected_sdks)
        base["features"] = extract_business_features(base, "harmony", detected_sdks=detected_sdks)
    except Exception:
        pass
    return base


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
            "appName": "",
            "bundleId": "",
            "versionName": "",
            "versionCode": "",
            "vendor": "",
            "moduleName": "",
            "moduleType": "",
            "entries": [],
            "nativeLibs": [],
            "assets": [],
            "querySchemes": [],
            "harmonyPermissions": [],
            "permissions": [],
            "missingPermissionReasons": [],
            "vaguePermissionReasons": [],
            "components": [],
            "ohpmPackages": [],
            "flutterPlugins": [],
            "sdkComplianceGates": [],
            "signature": None,
            "apiRefs": {"hits": [], "scanned": [], "error": ""},
            "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
            "error": "not a valid zip: %s" % exc,
        }
    return parse_hap_zf(zf, len(data), name, sig_bytes=data)


__all__ = [
    "looks_like_hap",
    "looks_like_harmony_app",
    "parse_hap",
    "parse_hap_zf",
    "parse_harmony_app_zf",
    "parse_hap_signature",
    "HARMONY_PERMISSIONS",
    "HARMONY_MARKERS",
]
