# -*- coding: utf-8 -*-
"""Android DEX 轻量结构化解析与 1~2 层敏感调用链回溯（纯标准库，只读）。

目标：
  1. 解析 DEX Header -> string_ids / type_ids / field_ids / method_ids / class_defs / code_item；
  2. 以完整 Dalvik 256 指令宽度表遍历字节码，记录 caller -> callee 调用边、
     敏感字段读取与 const-string 字面量（用于识别 android_id、content://sms、URL）；
  3. 对敏感隐私 API 与后台/自启动调度 API 回溯 1~2 层调用链并归属至 App 代码或第三方 SDK；
  4. 结合 AndroidManifest.xml 的自启动权限与广播接收器输出 autoStart 线索；
  5. 从 DEX 字符串池提取去重后的 HTTP/HTTPS 网络端点与域名。

安全边界：
  * 全程只读内存 bytes，严格校验表数量、偏移、ULEB128 长度与指令预算；
  * 任何截断、畸形、混淆或损坏 DEX 均降级返回空/部分结果，绝不抛未捕获异常。
"""
from __future__ import annotations

import json
import struct
import sys
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import endpoints as endpoints_mod
from .limits import ZIP_ERRORS
from .safety import safe_name

# 完整 256 项 Dalvik 指令宽度表（单位：16 位 code unit）
def _build_opcode_widths() -> List[int]:
    w = [1] * 256
    for op in (
        0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20,
        0x22, 0x23, 0x29, 0xFE, 0xFF,
    ):
        w[op] = 2
    for op in range(0x2D, 0x3E):
        w[op] = 2
    for op in range(0x44, 0x6E):
        w[op] = 2
    for op in range(0xD0, 0xE3):
        w[op] = 2
    for op in (
        0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26,
        0x2A, 0x2B, 0x2C, 0xFC, 0xFD,
    ):
        w[op] = 3
    for op in range(0x6E, 0x73):
        w[op] = 3
    for op in range(0x74, 0x79):
        w[op] = 3
    w[0xFA] = 4
    w[0xFB] = 4
    w[0x18] = 5
    return w


_OPCODE_WIDTHS = _build_opcode_widths()
_INVOKE_OPS = frozenset(list(range(0x6E, 0x73)) + list(range(0x74, 0x79)) + [0xFA, 0xFB])
_FIELD_GET_OPS = frozenset(list(range(0x52, 0x59)) + list(range(0x60, 0x67)))

# (class_prefix_or_exact, method_name, label, info, rules, suggested)
_SENSITIVE_METHODS: List[Tuple[str, str, str, str, List[str], str]] = [
    ("android.telephony.TelephonyManager", "getDeviceId", "读取 IMEI/MEID", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.telephony.TelephonyManager", "getImei", "读取 IMEI", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.telephony.TelephonyManager", "getMeid", "读取 MEID", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.telephony.TelephonyManager", "getSubscriberId", "读取 IMSI", "SIM 卡用户标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.telephony.TelephonyManager", "getSimSerialNumber", "读取 ICCID", "SIM 卡序列号", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.telephony.TelephonyManager", "getLine1Number", "读取本机号码", "手机号", ["5.7.3.1"], "需实测"),
    ("android.telephony.TelephonyManager", "getCellLocation", "读取基站定位", "基站位置", ["5.7.7.1"], "需实测"),
    ("android.telephony.TelephonyManager", "getAllCellInfo", "读取全部基站", "基站列表", ["5.7.7.1", "5.2.1.4"], "需实测"),
    ("android.net.wifi.WifiInfo", "getMacAddress", "读取 WiFi MAC", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.net.wifi.WifiInfo", "getSSID", "读取 WiFi 名称", "所在 WiFi 名称", ["5.7.7.1"], "需实测"),
    ("android.net.wifi.WifiInfo", "getBSSID", "读取 WiFi BSSID", "所在 WiFi BSSID", ["5.7.7.1", "5.7.3.1"], "需实测"),
    ("android.net.wifi.WifiManager", "getScanResults", "读取 WiFi 扫描结果", "周边 AP 列表", ["5.7.7.1", "5.2.1.4"], "需实测"),
    ("java.net.NetworkInterface", "getHardwareAddress", "读取网卡 MAC", "设备唯一标识", ["5.7.3.1"], "需实测"),
    ("android.os.Build", "getSerial", "读取设备序列号", "设备硬件序列号", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.content.pm.PackageManager", "getInstalledPackages", "读取已安装应用列表", "应用清单", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("android.content.pm.PackageManager", "getInstalledApplications", "读取已安装应用列表", "应用清单", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("android.app.ActivityManager", "getRunningAppProcesses", "读取运行中进程", "应用运行状态", ["5.7.2.1"], "需实测"),
    ("android.app.usage.UsageStatsManager", "queryUsageStats", "读取应用使用时长", "应用使用行为", ["5.7.2.1", "5.2.1.4"], "需实测"),
    ("android.content.ClipboardManager", "getPrimaryClip", "读取剪贴板", "剪贴板内容", ["5.5.1.8", "5.5.1.3"], "需实测"),
    ("android.content.ClipboardManager", "addPrimaryClipChangedListener", "监听剪贴板变化", "剪贴板内容", ["5.5.1.8", "5.5.1.3"], "需实测"),
    ("android.location.LocationManager", "getLastKnownLocation", "读取最后位置", "经纬度", ["5.7.7.1", "5.3.3.2"], "需实测"),
    ("android.location.LocationManager", "requestLocationUpdates", "持续请求定位", "位置轨迹", ["5.7.7.1", "5.3.2.2"], "需实测"),
    ("android.telephony.SmsManager", "sendTextMessage", "发送短信", "短信能力", ["5.7.4.1"], "需实测"),
    ("android.media.MediaRecorder", "start", "启动录音/录像", "音频/视频", ["5.7.9.1"], "需实测"),
    ("android.hardware.camera2.CameraManager", "openCamera", "打开相机", "拍摄画面", ["5.7.9.1"], "需实测"),
    ("android.hardware.biometrics.BiometricPrompt", "authenticate", "调用生物识别", "指纹/人脸", ["5.7.8.1"], "需实测"),
    ("android.webkit.WebView", "addJavascriptInterface", "注册 JS 桥", "WebView 与原生互调", ["5.8.6.1", "5.5.1.3"], "需实测"),
    ("dalvik.system.DexClassLoader", "<init>", "动态加载代码", "热更新/插件化", ["5.5.2.4"], "需实测"),
    ("dalvik.system.InMemoryDexClassLoader", "<init>", "内存动态加载代码", "热更新/插件化", ["5.5.2.4"], "需实测"),
    ("android.accounts.AccountManager", "getAccountsByType", "读取设备账号", "已登录账号", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.bluetooth.BluetoothAdapter", "startDiscovery", "扫描蓝牙设备", "周边蓝牙设备", ["5.7.7.1", "5.2.1.4"], "需实测"),
    # --- 传感器 / 摇一摇广告（国内监管重点）---
    ("android.hardware.SensorManager", "getDefaultSensor", "获取设备传感器", "加速度计/陀螺仪（摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("android.hardware.SensorManager", "registerListener", "注册传感器监听", "加速度计/陀螺仪实时数据", ["5.7.10.1"], "需实测"),
    # --- 国内主流地图/定位 SDK 封装入口 ---
    ("com.amap.api.location.AMapLocationClient", "startLocation", "高德定位启动", "位置信息（GPS/基站/WiFi）", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("com.amap.api.location.AMapLocationClient", "<init>", "高德定位初始化", "位置信息（高德定位 SDK）", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("com.baidu.location.LocationClient", "start", "百度定位启动", "位置信息（GPS/基站/WiFi）", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("com.baidu.location.LocationClient", "requestLocation", "百度单次定位请求", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("com.tencent.map.geolocation.TencentLocationManager", "requestLocationUpdates", "腾讯连续定位请求", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("com.tencent.map.geolocation.TencentLocationManager", "requestSingleFreshLocation", "腾讯单次定位请求", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("com.huawei.hms.location.FusedLocationProviderClient", "requestLocationUpdates", "华为 HMS 融合定位", "位置信息", ["5.7.7.1"], "需实测"),
    # --- OAID / 国内设备指纹与风控 SDK ---
    ("com.bun.miitmdid.core.MdidSdkHelper", "InitSdk", "MSA 移动安全联盟 OAID 初始化", "OAID/VAID/AAID 设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.bun.miitmdid.interfaces.IdSupplier", "getOAID", "读取 MSA OAID", "OAID 设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.huawei.hms.ads.identifier.AdvertisingIdClient", "getAdvertisingIdInfo", "读取华为 HMS OAID", "OAID 广告标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.vivo.identifier.IdentifierManager", "getOAID", "读取 vivo OAID", "OAID 设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.ta.utdid2.device.UTDevice", "getUtdid", "读取阿里 UTDID", "设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.ut.device.UTDevice", "getUtdid", "读取阿里 UTDID", "设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.ishumei.smantifraud.SmAntiFraud", "create", "数美反欺诈初始化", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.ishumei.smantifraud.SmAntiFraud", "getDeviceId", "读取数美设备指纹", "设备指纹", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("cn.tongdun.android.shell.FMAgent", "init", "同盾风控初始化", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.tongdun.android.shell.FMAgent", "init", "同盾风控初始化", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.dingxiang.mob.risk.DXRisk", "getToken", "顶象风控获取 Token", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    # --- 国内统计/崩溃/推送/广告 SDK ---
    ("com.umeng.commonsdk.UMConfigure", "init", "友盟 SDK 初始化", "设备标识/埋点统计", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.sensorsdata.analytics.android.sdk.SensorsDataAPI", "sharedInstance", "神策统计获取实例", "设备标识/行为埋点", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.sensorsdata.analytics.android.sdk.SensorsDataAPI", "startWithConfigOptions", "神策统计初始化", "设备标识/行为埋点", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.bytedance.applog.AppLog", "init", "火山引擎 AppLog 初始化", "设备标识/行为埋点", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.tencent.beacon.event.UserAction", "initUserAction", "腾讯灯塔初始化", "设备标识/行为埋点", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.baidu.mobstat.StatService", "start", "百度移动统计启动", "设备标识/行为埋点", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("cn.jpush.android.api.JPushInterface", "init", "极光推送初始化", "推送 token/设备标识", ["5.2.4.3", "5.4.6.1"], "需实测"),
    ("com.igexin.sdk.PushManager", "initialize", "个推初始化", "推送 token/设备标识", ["5.2.4.3", "5.4.6.1"], "需实测"),
    ("com.umeng.message.PushAgent", "register", "友盟推送注册", "推送 token/设备标识", ["5.2.4.3", "5.4.6.1"], "需实测"),
    ("com.tencent.android.tpush.XGPushManager", "registerPush", "腾讯信鸽推送注册", "推送 token/设备标识", ["5.2.4.3", "5.4.6.1"], "需实测"),
    ("com.xiaomi.mipush.sdk.MiPushClient", "registerPush", "小米推送注册", "推送 token/设备标识", ["5.2.4.3"], "需实测"),
    ("com.heytap.msp.push.HeytapPushManager", "init", "OPPO 推送初始化", "推送 token/设备标识", ["5.2.4.3"], "需实测"),
    ("com.vivo.push.PushClient", "initialize", "vivo 推送初始化", "推送 token/设备标识", ["5.2.4.3"], "需实测"),
    ("com.tencent.bugly.crashreport.CrashReport", "initCrashReport", "腾讯 Bugly 初始化", "设备信息与崩溃日志", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.tencent.bugly.Bugly", "init", "腾讯 Bugly 初始化", "设备信息与崩溃日志", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("com.bytedance.sdk.openadsdk.TTAdSdk", "init", "穿山甲广告初始化", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("com.bytedance.sdk.openadsdk.TTAdSdk", "start", "穿山甲广告启动", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("com.qq.e.comm.managers.GDTAdSdk", "init", "优量汇广告初始化", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("com.kwad.sdk.api.KsAdSDK", "init", "快手广告初始化", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("com.kwad.sdk.api.KsAdSDK", "start", "快手广告启动", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("com.anythink.core.api.ATSDK", "init", "TopOn 聚合广告初始化", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    # --- 运营商及聚合「本机号码一键登录」---
    ("com.cmic.sso.sdk.auth.AuthnHelper", "loginAuth", "中国移动一键登录取号", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("com.cmic.sso.sdk.auth.AuthnHelper", "getPhoneInfo", "中国移动一键登录预取号", "手机号掩码与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("com.unicom.xiaowo.account.shield.UniAccountHelper", "login", "中国联通一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("cn.com.chinatelecom.account.api.CtAuth", "requestPreLogin", "中国电信一键登录预取号", "手机号掩码与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("com.mobile.auth.gatewayauth.PhoneNumberAuthHelper", "getLoginToken", "阿里云号码认证一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("cn.jiguang.verifysdk.api.JVerificationInterface", "loginAuth", "极光认证一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("com.g.gysdk.GYManager", "eAccountLogin", "个验一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("com.chuanglan.shanyan_sdk.OneKeyLoginManager", "openLoginAuth", "创蓝闪验一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("com.mob.secverify.SecVerify", "verify", "Mob 秒验一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("cn.fly.verify.FlyVerify", "verify", "Mob 秒验一键登录（cn.fly）", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("cn.fly.verify.SecVerify", "verify", "Mob 秒验一键登录（cn.fly）", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    # --- 微信/支付宝/人脸实人核身 ---
    ("com.tencent.mm.opensdk.openapi.IWXAPI", "sendReq", "微信开放平台调起", "登录/分享/支付", ["5.1.3.3", "5.5.3.1"], "需实测"),
    ("com.tencent.mm.opensdk.openapi.IWXAPI", "isWXAppInstalled", "探测微信是否安装", "应用安装状态探测", ["5.7.2.1"], "需实测"),
    ("com.alipay.sdk.app.PayTask", "payV2", "支付宝支付调起", "支付交易信息", ["5.7.13.1"], "需实测"),
    ("com.alipay.sdk.app.AuthTask", "authV2", "支付宝授权登录", "账号授权信息", ["5.1.3.3", "5.7.13.1"], "需实测"),
    ("com.tencent.cloud.huiyansdkface.facelight.api.WbCloudFaceVerifySdk", "initSdk", "腾讯云慧眼人脸核身", "人脸生物特征与活体视频", ["5.7.8.1", "5.2.2.1"], "需实测"),
    ("com.alipay.mobile.security.zim.api.ZIMFacade", "verify", "阿里云实人认证", "人脸生物特征与活体视频", ["5.7.8.1", "5.2.2.1"], "需实测"),
    # --- 隐蔽绕过、卓信 ID 与社交分享（Camille / PrivacySentry 对抗清单）---
    ("android.media.MediaDrm", "getPropertyByteArray", "读取 MediaDrm 硬件唯一 ID", "Widevine 硬件永久标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("android.content.pm.PackageManager", "queryIntentActivities", "批量查询桌面应用/意图", "已安装应用列表可见性探测", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("android.content.pm.PackageManager", "queryIntentServices", "查询其他应用服务", "已安装应用服务探测", ["5.7.2.1"], "需实测"),
    ("android.os.SystemProperties", "get", "读取底层系统硬件属性", "硬件/序列号底层属性", ["5.7.3.1"], "需实测"),
    ("com.zx.sdk.api.ZXManager", "init", "卓信 ID 初始化", "设备标识与安全风控", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("com.zx.sdk.api.ZXManager", "getZXID", "读取卓信 ID（ZXID）", "设备标识与安全风控", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("cn.sharesdk.framework.ShareSDK", "initSDK", "ShareSDK 初始化", "社交账号与分享", ["5.1.3.3", "5.2.1.7"], "需实测"),
]

_APP_SUPERCLASSES = frozenset({
    "android.app.Application",
    "androidx.multidex.MultiDexApplication",
    "android.support.multidex.MultiDexApplication",
})
_PROVIDER_SUPERCLASSES = frozenset({
    "android.content.ContentProvider",
    "androidx.core.content.FileProvider",
})

_EARLY_INIT_METHODS = frozenset({"onCreate", "attachBaseContext", "<init>", "<clinit>"})
_SAFE_PREINIT_TOKENS = (
    "preInit", "initWithoutStart", "updatePrivacyShow", "updatePrivacyAgree",
    "setAgreePrivacy", "setUserAgreePrivacy", "setAuth", "submitPolicyGrantResult",
    "setAuthorizedState", "setAgreePrivacyStrategy",
)

_SUPPORT_WRAPPER_PREFIXES = (
    "android.support.",
    "androidx.",
    "com.google.android.material.",
    "com.google.android.datatransport.",
)


def _is_support_wrapper(cls_name: str) -> bool:
    return bool(cls_name) and cls_name.startswith(_SUPPORT_WRAPPER_PREFIXES)


_REFLECTED_GATE_METHODS = frozenset({
    "updatePrivacyShow",
    "updatePrivacyAgree",
    "setAgreePrivacy",
    "setUserAgreePrivacy",
})


# 每条门禁：(sdk_id, sdk_name, triggers, req_groups, rules, miss_suggested)
# req_groups 中每个元素为 (显示名, [替代 (cls, method) ...])；method="<subclass>" 表示匹配继承父类
_SDK_GATES_ANDROID: List[Tuple[str, str, Set[Tuple[str, str]], List[Tuple[str, List[Tuple[str, str]]]], List[str], str]] = [
    (
        "com.amap.api", "高德地图/定位 SDK",
        {("com.amap.api.location.AMapLocationClient", "startLocation"), ("com.amap.api.location.AMapLocationClient", "<init>")},
        [
            ("updatePrivacyShow", [
                ("com.amap.api.location.AMapLocationClient", "updatePrivacyShow"),
                ("com.amap.flutter.map.utils.ConvertUtil", "setPrivacyStatement"),
                ("com.amap.flutter.location.AMapFlutterLocationPlugin", "updatePrivacyStatement"),
            ]),
            ("updatePrivacyAgree", [
                ("com.amap.api.location.AMapLocationClient", "updatePrivacyAgree"),
                ("com.amap.flutter.map.utils.ConvertUtil", "setPrivacyStatement"),
                ("com.amap.flutter.location.AMapFlutterLocationPlugin", "updatePrivacyStatement"),
            ]),
        ],
        ["5.2.1.7", "5.5.2.3"], "倾向不符合",
    ),
    (
        "com.baidu.map", "百度地图/定位 SDK",
        {("com.baidu.location.LocationClient", "start"), ("com.baidu.location.LocationClient", "<init>")},
        [("setAgreePrivacy", [("com.baidu.location.LocationClient", "setAgreePrivacy")])],
        ["5.2.1.7", "5.5.2.3"], "倾向不符合",
    ),
    (
        "com.tencent.map", "腾讯地图/定位 SDK",
        {("com.tencent.map.geolocation.TencentLocationManager", "requestLocationUpdates"), ("com.tencent.map.geolocation.TencentLocationManager", "requestSingleFreshLocation")},
        [("setUserAgreePrivacy", [("com.tencent.map.geolocation.TencentLocationManager", "setUserAgreePrivacy")])],
        ["5.2.1.7", "5.5.2.3"], "倾向不符合",
    ),
    (
        "com.umeng", "友盟统计 SDK",
        {("com.umeng.commonsdk.UMConfigure", "init")},
        [("preInit", [("com.umeng.commonsdk.UMConfigure", "preInit")])],
        ["5.2.1.7"], "需实测",
    ),
    (
        "cn.jpush", "极光推送/认证 SDK",
        {("cn.jpush.android.api.JPushInterface", "init"), ("cn.jiguang.verifysdk.api.JVerificationInterface", "loginAuth")},
        [("JCollectionAuth.setAuth", [("cn.jiguang.api.utils.JCollectionAuth", "setAuth")])],
        ["5.2.1.7"], "需实测",
    ),
    (
        "com.mob", "MobTech（ShareSDK / 秒验）",
        {
            ("com.mob.secverify.SecVerify", "verify"),
            ("cn.fly.verify.FlyVerify", "verify"),
            ("cn.fly.verify.SecVerify", "verify"),
            ("cn.sharesdk.framework.ShareSDK", "initSDK"),
        },
        [("MobSDK.submitPolicyGrantResult", [
            ("com.mob.MobSDK", "submitPolicyGrantResult"),
            ("cn.fly.MobSDK", "submitPolicyGrantResult"),
        ])],
        ["5.2.1.7", "5.5.2.3"], "倾向不符合",
    ),
    (
        "com.bytedance.openadsdk", "穿山甲广告 SDK",
        {("com.bytedance.sdk.openadsdk.TTAdSdk", "init")},
        [("TTCustomController", [
            ("com.bytedance.sdk.openadsdk.TTCustomController", "<subclass>"),
            ("com.bytedance.sdk.openadsdk.TTAdConfig$Builder", "customController"),
            ("com.bytedance.sdk.openadsdk.TTAdConfig$Builder", "ttCustomController"),
        ])],
        ["5.5.2.3", "5.7.2.1"], "需实测",
    ),
    (
        "com.qq.e", "优量汇广告 SDK",
        {("com.qq.e.comm.managers.GDTAdSdk", "init")},
        [("GlobalSetting/initWithoutStart", [
            ("com.qq.e.comm.managers.setting.GlobalSetting", "setAgreePrivacyStrategy"),
            ("com.qq.e.comm.managers.setting.GlobalSetting", "setEnableCollectAppInstallStatus"),
            ("com.qq.e.comm.managers.GDTAdSdk", "initWithoutStart"),
        ])],
        ["5.5.2.3", "5.2.1.7"], "需实测",
    ),
    (
        "com.kwad", "快手联盟广告 SDK",
        {("com.kwad.sdk.api.KsAdSDK", "init")},
        [("KsCustomController", [
            ("com.kwad.sdk.api.KsCustomController", "<subclass>"),
            ("com.kwad.sdk.api.SdkConfig$Builder", "customController"),
            ("com.kwad.sdk.api.SdkConfig$Builder", "setCustomController"),
        ])],
        ["5.5.2.3", "5.7.2.1"], "需实测",
    ),
    (
        "com.baidu.mobstat", "百度移动统计 SDK",
        {("com.baidu.mobstat.StatService", "start")},
        [("StatService.setAuthorizedState", [("com.baidu.mobstat.StatService", "setAuthorizedState")])],
        ["5.2.1.7"], "需实测",
    ),
]

_WATCH_STRINGS = frozenset({
    "android_id",
    "content://sms",
    "content://com.android.contacts",
    "content://call_log",
    "pm list packages",
    "/sys/class/net/wlan0/address",
    "device_name",
    "bluetooth_name",
    "updatePrivacyShow",
    "updatePrivacyAgree",
    "setAgreePrivacy",
    "setUserAgreePrivacy",
})

_FLUTTER_CHANNEL_TOKENS = (
    "flutter.baseflow.com/geolocator",
    "amap_flutter_location",
    "dev.fluttercommunity.plus/device_info",
    "jpush_flutter",
    "fluwx",
    "tobias",
    "sensors_analytics_flutter_plugin",
)
_FLUTTER_CHANNEL_BYTES = tuple((tok, tok.encode("ascii")) for tok in _FLUTTER_CHANNEL_TOKENS)

_SENSITIVE_INDEX: Dict[Tuple[str, str], Tuple[str, str, List[str], str]] = {
    (cls, m): (label, info, rules, sug)
    for cls, m, label, info, rules, sug in _SENSITIVE_METHODS
}

_SENSITIVE_FIELDS: Dict[Tuple[str, str], Tuple[str, str, List[str], str]] = {
    ("android.os.Build", "SERIAL"): ("读取 Build.SERIAL", "设备硬件序列号", ["5.7.3.1"], "需实测"),
    ("android.provider.MediaStore$Images$Media", "EXTERNAL_CONTENT_URI"): ("访问相册图片库", "相册图片", ["5.7.11.1"], "需实测"),
    ("android.provider.ContactsContract$Contacts", "CONTENT_URI"): ("访问通讯录", "联系人", ["5.7.6.1"], "需实测"),
    ("android.provider.CallLog$Calls", "CONTENT_URI"): ("访问通话记录", "通话记录", ["5.7.5.1"], "需实测"),
}

_SENSITIVE_FIELD_NAMES = frozenset(fn for _, fn in _SENSITIVE_FIELDS)
_WATCH_STRING_EXACT_BYTES = tuple(
    (s, bytes([len(b)]) + b + b"\x00")
    for s in _WATCH_STRINGS
    for b in (s.encode("ascii"),)
)
_WATCH_SUBSTRINGS = (
    ("pm list packages", b"pm list packages"),
    ("/sys/class/net/wlan0/address", b"/sys/class/net/wlan0/address"),
)
_GATE_METHOD_NAMES: Set[str] = {
    am
    for _sid, _sn, _tr, req_groups, _r, _s in _SDK_GATES_ANDROID
    for _rl, alts in req_groups
    for _ac, am in alts
    if am != "<subclass>"
}

_SCHEDULING_METHODS: Dict[Tuple[str, str], str] = {
    ("android.app.job.JobScheduler", "schedule"): "JobScheduler.schedule",
    ("androidx.work.WorkManager", "enqueue"): "WorkManager.enqueue",
    ("androidx.work.WorkManager", "enqueueUniqueWork"): "WorkManager.enqueueUniqueWork",
    ("androidx.work.WorkManager", "enqueueUniquePeriodicWork"): "WorkManager.enqueueUniquePeriodicWork",
    ("android.app.AlarmManager", "setRepeating"): "AlarmManager.setRepeating",
    ("android.app.AlarmManager", "setInexactRepeating"): "AlarmManager.setInexactRepeating",
    ("android.app.AlarmManager", "setExact"): "AlarmManager.setExact",
    ("android.app.AlarmManager", "setExactAndAllowWhileIdle"): "AlarmManager.setExactAndAllowWhileIdle",
    ("android.content.Context", "startForegroundService"): "Context.startForegroundService",
    ("android.os.PowerManager$WakeLock", "acquire"): "PowerManager.WakeLock.acquire",
}

_AUTOSTART_PERMS = frozenset({
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.USE_EXACT_ALARM",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
})

_AUTOSTART_ACTION_TOKENS = (
    "BOOT_COMPLETED",
    "LOCKED_BOOT_COMPLETED",
    "QUICKBOOT_POWERON",
    "USER_PRESENT",
    "CONNECTIVITY_CHANGE",
    "PACKAGE_ADDED",
    "PACKAGE_REPLACED",
    "MY_PACKAGE_REPLACED",
    "ACTION_POWER_CONNECTED",
    "ACTION_POWER_DISCONNECTED",
    "PUSH_RECEIVE",
    "NOTIFICATION_RECEIVE",
)

_MAX_STRINGS = 2_000_000
_MAX_TYPES = 500_000
_MAX_FIELDS = 500_000
_MAX_METHODS = 500_000
_MAX_CLASSES = 200_000
_MAX_CODE_UNITS_PER_DEX = 6_000_000
_MAX_CALL_CHAINS = 80
_MAX_SCHEDULING = 40
_MAX_STRING_SCAN = 200_000

_RAW_GATE_SIGNATURES: List[Tuple[str, bytes, bytes]] = []
for _sid, _sname, _trigs, _req_groups, _rules, _sug in _SDK_GATES_ANDROID:
    for _req_label, _alts in _req_groups:
        _tag = f"{_sid}:{_req_label}"
        for _ac, _am in _alts:
            if _am == "<subclass>":
                continue
            _pkg_pfx = _ac.rsplit(".", 2)[0]
            _RAW_GATE_SIGNATURES.append((
                _tag,
                b"L" + _pkg_pfx.replace(".", "/").encode("ascii"),
                _am.encode("ascii"),
            ))


def scan_raw_dex_gate_methods(data: bytes) -> List[str]:
    """在字节码预算截断或超大 DEX 分包场景下，直接从原始 DEX 字节流探测合规前置方法签名。"""
    if not data:
        return []
    hits: Set[str] = set()
    for tag, cls_b, m_b in _RAW_GATE_SIGNATURES:
        if tag in hits:
            continue
        if cls_b in data and m_b in data:
            hits.add(tag)
    return sorted(hits)

_SDK_PREFIX_CACHE: Optional[List[Tuple[str, str]]] = None


class _DexParseError(ValueError):
    pass


def _load_sdk_prefixes() -> List[Tuple[str, str]]:
    global _SDK_PREFIX_CACHE
    if _SDK_PREFIX_CACHE is not None:
        return _SDK_PREFIX_CACHE
    out: List[Tuple[str, str]] = []
    fp = Path(__file__).resolve().parent.parent / "data" / "artifact" / "sdk_fingerprints.json"
    try:
        data = json.loads(fp.read_text(encoding="utf-8"))
        for sdk in data.get("sdks") or []:
            name = str(sdk.get("name") or sdk.get("id") or "").strip()
            for pkg in sdk.get("packages") or []:
                p = str(pkg or "").strip().lower().rstrip(".")
                if p:
                    out.append((p, name))
        out.sort(key=lambda kv: -len(kv[0]))
    except Exception:
        out = []
    _SDK_PREFIX_CACHE = out
    return out


def _attribute_caller(cls_name: str) -> str:
    low = (cls_name or "").lower()
    for prefix, sdk_name in _load_sdk_prefixes():
        if low == prefix or low.startswith(prefix + "."):
            return "sdk:" + sdk_name
    return "app"


def _short_cls(cls_name: str) -> str:
    return cls_name.rsplit(".", 1)[-1] if "." in cls_name else cls_name


def _read_uleb128(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    n = len(buf)
    for _ in range(5):
        if pos >= n:
            raise _DexParseError("truncated uleb128")
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise _DexParseError("uleb128 too long")


def _norm_type(desc: str) -> str:
    s = (desc or "").strip()
    if s.startswith("L") and s.endswith(";"):
        s = s[1:-1]
    return s.replace("/", ".")


class _DexReader:
    def __init__(self, data: bytes):
        self.buf = data
        self.size = len(data)
        if self.size < 0x70 or data[:4] != b"dex\n":
            raise _DexParseError("not a dex file")
        endian = struct.unpack_from("<I", data, 0x28)[0]
        if endian != 0x12345678:
            raise _DexParseError("unsupported dex endian")
        self.string_ids_size, self.string_ids_off = struct.unpack_from("<II", data, 0x38)
        self.type_ids_size, self.type_ids_off = struct.unpack_from("<II", data, 0x40)
        self.proto_ids_size, self.proto_ids_off = struct.unpack_from("<II", data, 0x48)
        self.field_ids_size, self.field_ids_off = struct.unpack_from("<II", data, 0x50)
        self.method_ids_size, self.method_ids_off = struct.unpack_from("<II", data, 0x58)
        self.class_defs_size, self.class_defs_off = struct.unpack_from("<II", data, 0x60)

        for label, count, off, elem, cap in (
            ("string_ids", self.string_ids_size, self.string_ids_off, 4, _MAX_STRINGS),
            ("type_ids", self.type_ids_size, self.type_ids_off, 4, _MAX_TYPES),
            ("field_ids", self.field_ids_size, self.field_ids_off, 8, _MAX_FIELDS),
            ("method_ids", self.method_ids_size, self.method_ids_off, 8, _MAX_METHODS),
            ("class_defs", self.class_defs_size, self.class_defs_off, 32, _MAX_CLASSES),
        ):
            if count > cap:
                raise _DexParseError("%s count exceeds cap" % label)
            if count > 0 and (off < 0x70 or off + count * elem > self.size):
                raise _DexParseError("%s out of bounds" % label)

        self._str_cache: Dict[int, str] = {}
        self._type_cache: Dict[int, str] = {}
        self._method_cache: Dict[int, Tuple[str, str]] = {}
        self._field_cache: Dict[int, Tuple[str, str]] = {}

    def get_string(self, idx: int) -> str:
        if idx < 0 or idx >= self.string_ids_size:
            return ""
        hit = self._str_cache.get(idx)
        if hit is not None:
            return hit
        off = struct.unpack_from("<I", self.buf, self.string_ids_off + idx * 4)[0]
        if off >= self.size:
            return ""
        try:
            _, pos = _read_uleb128(self.buf, off)
        except _DexParseError:
            return ""
        end = self.buf.find(b"\x00", pos, min(self.size, pos + 4096))
        if end < 0:
            end = min(self.size, pos + 4096)
        s = self.buf[pos:end].decode("utf-8", "replace")
        if len(self._str_cache) < 200_000:
            self._str_cache[idx] = s
        return s

    def get_type(self, idx: int) -> str:
        if idx < 0 or idx >= self.type_ids_size:
            return ""
        hit = self._type_cache.get(idx)
        if hit is not None:
            return hit
        str_idx = struct.unpack_from("<I", self.buf, self.type_ids_off + idx * 4)[0]
        s = _norm_type(self.get_string(str_idx))
        if len(self._type_cache) < 100_000:
            self._type_cache[idx] = s
        return s

    def get_method(self, idx: int) -> Tuple[str, str]:
        if idx < 0 or idx >= self.method_ids_size:
            return "", ""
        hit = self._method_cache.get(idx)
        if hit is not None:
            return hit
        cls_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", self.buf, self.method_ids_off + idx * 8)
        res = (self.get_type(cls_idx), self.get_string(name_idx))
        if len(self._method_cache) < 150_000:
            self._method_cache[idx] = res
        return res

    def get_field(self, idx: int) -> Tuple[str, str]:
        if idx < 0 or idx >= self.field_ids_size:
            return "", ""
        hit = self._field_cache.get(idx)
        if hit is not None:
            return hit
        cls_idx, _type_idx, name_idx = struct.unpack_from("<HHI", self.buf, self.field_ids_off + idx * 8)
        res = (self.get_type(cls_idx), self.get_string(name_idx))
        if len(self._field_cache) < 100_000:
            self._field_cache[idx] = res
        return res


def _find_string_idx(reader: _DexReader, target: str,
                     str_blob: Optional[bytes] = None, span_start: int = 0) -> Optional[int]:
    """在 DEX string_ids 中查找精确字符串索引。

    当提供标准 DEX 字符串数据区间 (str_blob, span_start) 时，直接对 uint32 文件偏移做
    整数二分查找：零 UTF-8 解码、零 MUTF-8/UTF-16 排序差异、单次约 3 微秒！
    """
    n = reader.string_ids_size
    if n <= 0:
        return None
    tb = target.encode("utf-8")
    exact_mutf8 = (bytes([len(tb)]) + tb + b"\x00") if len(tb) < 128 else tb
    hay = str_blob if str_blob is not None else reader.buf
    if str_blob is not None and len(tb) < 128:
        pos = str_blob.find(exact_mutf8)
        if pos < 0:
            return None
        buf = reader.buf
        s_off = reader.string_ids_off
        unpack_u32 = struct.unpack_from
        for _ in range(8):
            if pos < 0:
                break
            target_off = span_start + pos
            lo, hi = 0, n - 1
            while lo <= hi:
                mid = (lo + hi) >> 1
                moff = unpack_u32("<I", buf, s_off + mid * 4)[0]
                if moff == target_off:
                    return mid
                if moff < target_off:
                    lo = mid + 1
                else:
                    hi = mid - 1
            pos = str_blob.find(exact_mutf8, pos + 1)
    elif exact_mutf8 not in hay:
        return None

    # 兜底：合成或非严格字典序 DEX 字符串表回退
    lo, hi = 0, n - 1
    while lo <= hi:
        mid = (lo + hi) >> 1
        sv = reader.get_string(mid)
        if sv == target:
            return mid
        if sv < target:
            lo = mid + 1
        else:
            hi = mid - 1
    unsorted = n <= 8192
    if unsorted:
        limit = min(n, _MAX_STRING_SCAN)
        for si in range(limit):
            if reader.get_string(si) == target:
                return si
    return None


def _build_watch_field_idxs(reader: _DexReader,
                            str_blob: Optional[bytes] = None,
                            span_start: int = 0) -> Dict[int, Tuple[str, str]]:
    """预建本 DEX 中待关注的敏感静态字段索引表，避免字节码循环里数百万次 get_field。"""
    if reader.field_ids_size <= 0:
        return {}
    name_idxs: Set[int] = set()
    for fn in _SENSITIVE_FIELD_NAMES:
        idx = _find_string_idx(reader, fn, str_blob, span_start)
        if idx is not None:
            name_idxs.add(idx)
    if not name_idxs:
        return {}
    out: Dict[int, Tuple[str, str]] = {}
    off = reader.field_ids_off
    end = off + reader.field_ids_size * 8
    mv = memoryview(reader.buf)[off:end]
    try:
        for fi, (cls_idx, _type_idx, name_idx) in enumerate(struct.iter_unpack("<HHI", mv)):
            if name_idx not in name_idxs:
                continue
            cls_name = reader.get_type(cls_idx)
            fname = reader.get_string(name_idx)
            if (cls_name, fname) in _SENSITIVE_FIELDS:
                out[fi] = (cls_name, fname)
    finally:
        mv.release()
    return out


def _build_watch_string_idxs(reader: _DexReader,
                             str_blob: Optional[bytes] = None,
                             span_start: int = 0) -> Dict[int, Tuple[str, ...]]:
    """预建本 DEX 中待关注的字符串索引表，避免字节码循环里数百万次 get_string。"""
    n = reader.string_ids_size
    if n <= 0:
        return {}
    hits: Dict[int, Set[str]] = {}
    hay = str_blob if str_blob is not None else reader.buf
    for tok, exact_b in _WATCH_STRING_EXACT_BYTES:
        if exact_b not in hay:
            continue
        si = _find_string_idx(reader, tok, str_blob, span_start)
        if si is not None:
            hits.setdefault(si, set()).add(tok)
    sub_needed = [tok for tok, tb in _WATCH_SUBSTRINGS if tb in hay]
    if sub_needed:
        check_pm = "pm list packages" in sub_needed
        check_wl = "/sys/class/net/wlan0/address" in sub_needed
        limit = min(n, _MAX_STRING_SCAN)
        for si in range(limit):
            if si in hits:
                continue
            sv = reader.get_string(si)
            if check_pm and "pm list packages" in sv:
                hits.setdefault(si, set()).add("pm list packages")
            elif check_wl and "/sys/class/net/wlan0/address" in sv:
                hits.setdefault(si, set()).add("/sys/class/net/wlan0/address")
    return {si: tuple(vals) for si, vals in hits.items()}


def _walk_code_item(
    reader: _DexReader,
    code_off: int,
    budget_left: int,
    watch_field_idxs: Optional[Dict[int, Any]] = None,
    watch_string_idxs: Optional[Dict[int, Any]] = None,
    full_u16: Optional[memoryview] = None,
) -> Tuple[List[int], List[int], List[int], int]:
    """解析单个 method 的 code_item，返回 (callee_method_idxs, field_idxs, string_idxs, units_used)。"""
    buf = reader.buf
    if code_off <= 0 or code_off + 16 > reader.size:
        return [], [], [], 0
    insns_size = struct.unpack_from("<I", buf, code_off + 12)[0]
    insns_base = code_off + 16
    if insns_size == 0 or insns_base + insns_size * 2 > reader.size:
        return [], [], [], 0
    if insns_size > budget_left:
        return [], [], [], 0

    callees: List[int] = []
    fields: List[int] = []
    strings: List[int] = []
    opcode_widths = _OPCODE_WIDTHS
    invoke_ops = _INVOKE_OPS
    field_get_ops = _FIELD_GET_OPS
    has_watch_fields = watch_field_idxs is None or bool(watch_field_idxs)
    has_watch_strings = watch_string_idxs is None or bool(watch_string_idxs)

    # 快速路径：复用 DEX 级全量 uint16 视图，避免百万次 memoryview 分配/释放
    if full_u16 is not None and (insns_base & 1) == 0:
        base_u = insns_base >> 1
        end_u = base_u + insns_size
        pc_u = base_u
        while pc_u < end_u:
            unit0 = full_u16[pc_u]
            op = unit0 & 0xFF
            if op == 0x00 and unit0 != 0x0000:
                if unit0 == 0x0100 and pc_u + 2 <= end_u:
                    width = 4 + full_u16[pc_u + 1] * 2
                elif unit0 == 0x0200 and pc_u + 2 <= end_u:
                    width = 2 + full_u16[pc_u + 1] * 4
                elif unit0 == 0x0300 and pc_u + 4 <= end_u:
                    elem_w = full_u16[pc_u + 1]
                    sz = full_u16[pc_u + 2] | (full_u16[pc_u + 3] << 16)
                    width = 4 + (sz * elem_w + 1) // 2
                else:
                    width = 1
            else:
                width = opcode_widths[op]
            if width < 1 or pc_u + width > end_u:
                break
            if op in invoke_ops and pc_u + 2 <= end_u:
                callees.append(full_u16[pc_u + 1])
            elif has_watch_fields and op in field_get_ops and pc_u + 2 <= end_u:
                fidx = full_u16[pc_u + 1]
                if watch_field_idxs is None or fidx in watch_field_idxs:
                    fields.append(fidx)
            elif has_watch_strings and op == 0x1A and pc_u + 2 <= end_u:
                sidx = full_u16[pc_u + 1]
                if watch_string_idxs is None or sidx in watch_string_idxs:
                    strings.append(sidx)
            elif has_watch_strings and op == 0x1B and pc_u + 3 <= end_u:
                sidx = full_u16[pc_u + 1] | (full_u16[pc_u + 2] << 16)
                if watch_string_idxs is None or sidx in watch_string_idxs:
                    strings.append(sidx)
            pc_u += width
        return callees, fields, strings, pc_u - base_u

    pc = 0
    if sys.byteorder == "little":
        raw_slice = None
        units = None
        try:
            raw_slice = memoryview(buf)[insns_base : insns_base + insns_size * 2]
            units = raw_slice.cast("H")
        except (TypeError, ValueError):
            if raw_slice is not None:
                raw_slice.release()
                raw_slice = None
            units = None
        if units is not None:
            try:
                while pc < insns_size:
                    unit0 = units[pc]
                    op = unit0 & 0xFF
                    # 变长伪指令 payload（packed-switch / sparse-switch / fill-array-data）
                    if op == 0x00 and unit0 != 0x0000:
                        if unit0 == 0x0100 and pc + 2 <= insns_size:
                            width = 4 + units[pc + 1] * 2
                        elif unit0 == 0x0200 and pc + 2 <= insns_size:
                            width = 2 + units[pc + 1] * 4
                        elif unit0 == 0x0300 and pc + 4 <= insns_size:
                            elem_w = units[pc + 1]
                            sz = units[pc + 2] | (units[pc + 3] << 16)
                            width = 4 + (sz * elem_w + 1) // 2
                        else:
                            width = 1
                    else:
                        width = opcode_widths[op]
                    if width < 1 or pc + width > insns_size:
                        break
                    if op in invoke_ops and pc + 2 <= insns_size:
                        callees.append(units[pc + 1])
                    elif has_watch_fields and op in field_get_ops and pc + 2 <= insns_size:
                        fidx = units[pc + 1]
                        if watch_field_idxs is None or fidx in watch_field_idxs:
                            fields.append(fidx)
                    elif has_watch_strings and op == 0x1A and pc + 2 <= insns_size:
                        sidx = units[pc + 1]
                        if watch_string_idxs is None or sidx in watch_string_idxs:
                            strings.append(sidx)
                    elif has_watch_strings and op == 0x1B and pc + 3 <= insns_size:
                        sidx = units[pc + 1] | (units[pc + 2] << 16)
                        if watch_string_idxs is None or sidx in watch_string_idxs:
                            strings.append(sidx)
                    pc += width
                return callees, fields, strings, pc
            finally:
                units.release()
                if raw_slice is not None:
                    raw_slice.release()

    # 大端架构或极端视图异常回退路径
    unpack_from = struct.unpack_from
    while pc < insns_size:
        byte_off = insns_base + pc * 2
        unit0 = unpack_from("<H", buf, byte_off)[0]
        op = unit0 & 0xFF
        if op == 0x00 and unit0 != 0x0000:
            if unit0 == 0x0100 and pc + 2 <= insns_size:
                sz = unpack_from("<H", buf, byte_off + 2)[0]
                width = 4 + sz * 2
            elif unit0 == 0x0200 and pc + 2 <= insns_size:
                sz = unpack_from("<H", buf, byte_off + 2)[0]
                width = 2 + sz * 4
            elif unit0 == 0x0300 and pc + 4 <= insns_size:
                elem_w = unpack_from("<H", buf, byte_off + 2)[0]
                sz = unpack_from("<I", buf, byte_off + 4)[0]
                width = 4 + (sz * elem_w + 1) // 2
            else:
                width = 1
        else:
            width = opcode_widths[op]
        if width < 1 or pc + width > insns_size:
            break
        if op in invoke_ops and pc + 2 <= insns_size:
            callees.append(unpack_from("<H", buf, byte_off + 2)[0])
        elif has_watch_fields and op in field_get_ops and pc + 2 <= insns_size:
            fidx = unpack_from("<H", buf, byte_off + 2)[0]
            if watch_field_idxs is None or fidx in watch_field_idxs:
                fields.append(fidx)
        elif has_watch_strings and op == 0x1A and pc + 2 <= insns_size:
            sidx = unpack_from("<H", buf, byte_off + 2)[0]
            if watch_string_idxs is None or sidx in watch_string_idxs:
                strings.append(sidx)
        elif has_watch_strings and op == 0x1B and pc + 3 <= insns_size:
            sidx = unpack_from("<I", buf, byte_off + 2)[0]
            if watch_string_idxs is None or sidx in watch_string_idxs:
                strings.append(sidx)
        pc += width
    return callees, fields, strings, pc


_GATE_SUBCLASS_SUPERS: Set[str] = {
    ac
    for _sid, _sn, _tr, req_groups, _r, _s in _SDK_GATES_ANDROID
    for _rl, alts in req_groups
    for ac, am in alts
    if am == "<subclass>"
}
_SPECIAL_EXTRA_METHODS: Set[Tuple[str, str]] = {
    ("android.provider.Settings$Secure", "getString"),
    ("android.provider.Settings$System", "getString"),
    ("android.provider.Settings$Global", "getString"),
    ("java.lang.Runtime", "exec"),
    ("java.lang.ProcessBuilder", "<init>"),
    ("java.lang.ProcessBuilder", "command"),
    ("java.io.FileInputStream", "<init>"),
    ("java.io.File", "<init>"),
    ("java.io.FileReader", "<init>"),
    ("android.content.ContentResolver", "query"),
    ("java.lang.Class", "getMethod"),
    ("java.lang.Class", "getDeclaredMethod"),
}
_ALL_WATCHED_METHOD_NAMES: Set[str] = (
    {m for _c, m in _SENSITIVE_INDEX}
    | {m for _c, m in _SCHEDULING_METHODS}
    | _GATE_METHOD_NAMES
    | {m for _c, m in _SPECIAL_EXTRA_METHODS}
    | {m for _sid, _sn, trigs, _rg, _r, _s in _SDK_GATES_ANDROID for _c, m in trigs}
)
_ALL_WATCHED_METHOD_PAIRS: Set[Tuple[str, str]] = (
    set(_SENSITIVE_INDEX.keys())
    | set(_SCHEDULING_METHODS.keys())
    | _SPECIAL_EXTRA_METHODS
    | {pair for _sid, _sn, trigs, _rg, _r, _s in _SDK_GATES_ANDROID for pair in trigs}
)
_GATE_PKG_PREFIXES_BY_METHOD: Dict[str, Tuple[str, ...]] = {}
for _sid, _sn, _tr, _rg, _r, _s in _SDK_GATES_ANDROID:
    for _rl, _alts in _rg:
        for _ac, _am in _alts:
            if _am != "<subclass>":
                _pfx = _ac.rsplit(".", 2)[0]
                _cur = list(_GATE_PKG_PREFIXES_BY_METHOD.get(_am, ()))
                if _pfx not in _cur:
                    _cur.append(_pfx)
                _GATE_PKG_PREFIXES_BY_METHOD[_am] = tuple(_cur)

_SENSOR_TYPE_LABELS = {
    1: "加速度传感器(摇一摇常见)",
    2: "磁力传感器",
    4: "陀螺仪传感器(摇一摇常见)",
    5: "光线传感器",
    8: "距离传感器",
    9: "重力传感器",
    10: "线性加速度传感器(摇一摇常见)",
    11: "旋转矢量传感器",
}


def _classify_stage(cls_name: str, m_name: str, app_classes: Set[str], prov_classes: Set[str]) -> str:
    if cls_name in prov_classes and m_name in ("onCreate", "attachInfo", "<init>", "<clinit>"):
        return "pre_consent_provider"
    if cls_name in app_classes and m_name in _EARLY_INIT_METHODS:
        return "app_startup"
    short = _short_cls(cls_name).lower()
    if m_name in ("onResume", "onWindowFocusChanged", "onRestart"):
        return "foreground_resume"
    if m_name == "onReceive" or "receiver" in short:
        return "background_receiver"
    if m_name in ("onStartCommand", "onHandleIntent", "doWork", "onStartJob") or short.endswith(("service", "worker")):
        return "background_service"
    if m_name == "onCreate" and any(k in short for k in ("splash", "welcome", "launch", "guide")):
        return "splash_launch"
    return "runtime_feature"


def _build_watch_method_idxs(reader: _DexReader,
                             present_watch_strings: Set[str],
                             str_blob: Optional[bytes] = None,
                             span_start: int = 0) -> Dict[int, Tuple[str, str]]:
    """预建本 DEX 中待关注的方法索引表：优先按 cls_idx 过滤，彻底消除泛型方法名 (<init>/get) 的全表解码。"""
    if reader.method_ids_size <= 0:
        return {}
    active_pairs: Set[Tuple[str, str]] = (
        set(_SENSITIVE_INDEX.keys())
        | set(_SCHEDULING_METHODS.keys())
        | {pair for _sid, _sn, trigs, _rg, _r, _s in _SDK_GATES_ANDROID for pair in trigs}
    )
    if present_watch_strings & {"android_id", "device_name", "bluetooth_name"}:
        active_pairs.update({
            ("android.provider.Settings$Secure", "getString"),
            ("android.provider.Settings$System", "getString"),
            ("android.provider.Settings$Global", "getString"),
        })
    if "pm list packages" in present_watch_strings:
        active_pairs.update({
            ("java.lang.Runtime", "exec"),
            ("java.lang.ProcessBuilder", "<init>"),
            ("java.lang.ProcessBuilder", "command"),
        })
    if "/sys/class/net/wlan0/address" in present_watch_strings:
        active_pairs.update({
            ("java.io.FileInputStream", "<init>"),
            ("java.io.File", "<init>"),
            ("java.io.FileReader", "<init>"),
        })
    if present_watch_strings & {"content://sms", "content://com.android.contacts", "content://call_log"}:
        active_pairs.add(("android.content.ContentResolver", "query"))
    if present_watch_strings & _REFLECTED_GATE_METHODS:
        active_pairs.update({
            ("java.lang.Class", "getMethod"),
            ("java.lang.Class", "getDeclaredMethod"),
        })

    # 1) 先用 O(1) 偏移二分找出本 DEX 中实际存在的目标类 type_idx
    active_classes = {c for c, _m in active_pairs}
    watched_cls_map = _find_type_idxs(reader, active_classes, str_blob, span_start)
    # 2) 再找特定的合规门禁方法名（仅 ~15 个非泛型名，如 updatePrivacyShow / preInit）
    gate_name_idxs: Dict[int, str] = {}
    hay = str_blob if str_blob is not None else reader.buf
    for mn in _GATE_METHOD_NAMES:
        mb = mn.encode("ascii")
        exact = (bytes([len(mb)]) + mb + b"\x00") if len(mb) < 128 else mb
        if exact not in hay:
            continue
        si = _find_string_idx(reader, mn, str_blob, span_start)
        if si is not None:
            gate_name_idxs[si] = mn

    if not watched_cls_map and not gate_name_idxs:
        return {}

    active_pair_names = {m for _c, m in active_pairs}
    out: Dict[int, Tuple[str, str]] = {}
    off = reader.method_ids_off
    end = off + reader.method_ids_size * 8
    mv = memoryview(reader.buf)[off:end]
    try:
        for mi, (cls_idx, _proto_idx, name_idx) in enumerate(struct.iter_unpack("<HHI", mv)):
            cls_name = watched_cls_map.get(cls_idx)
            if cls_name is not None:
                m_name = reader.get_string(name_idx)
                if m_name in active_pair_names and (cls_name, m_name) in active_pairs:
                    out[mi] = (cls_name, m_name)
                    continue
            gm_name = gate_name_idxs.get(name_idx)
            if gm_name is not None:
                c_name = cls_name if cls_name is not None else reader.get_type(cls_idx)
                if c_name and any(c_name.startswith(pfx) for pfx in _GATE_PKG_PREFIXES_BY_METHOD[gm_name]):
                    out[mi] = (c_name, gm_name)
    finally:
        mv.release()
    return out


def _find_type_idxs(reader: _DexReader, descs: Set[str],
                    str_blob: Optional[bytes] = None, span_start: int = 0) -> Dict[int, str]:
    """一次遍历 type_ids 找到指定类的 type_idx，免去全量 class_defs / method_ids 字符串解码。"""
    if reader.type_ids_size <= 0 or not descs:
        return {}
    str_to_desc: Dict[int, str] = {}
    hay = str_blob if str_blob is not None else reader.buf
    for d in descs:
        ld = "L" + d.replace(".", "/") + ";"
        lb = ld.encode("utf-8")
        exact = (bytes([len(lb)]) + lb + b"\x00") if len(lb) < 128 else lb
        if exact not in hay:
            continue
        si = _find_string_idx(reader, ld, str_blob, span_start)
        if si is not None:
            str_to_desc[si] = d
    if not str_to_desc:
        return {}
    out: Dict[int, str] = {}
    off = reader.type_ids_off
    end = off + reader.type_ids_size * 4
    mv = memoryview(reader.buf)[off:end]
    try:
        for ti, (sidx,) in enumerate(struct.iter_unpack("<I", mv)):
            d = str_to_desc.get(sidx)
            if d is not None:
                out[ti] = d
    finally:
        mv.release()
    return out


def _extract_method_consts(reader: _DexReader, code_off: int) -> Tuple[Set[int], Set[str]]:
    """仅对命中的少数调用点提取小整数常量与字符串常量（如 Sensor TYPE_ACCELEROMETER=1, 'gps'）。"""
    ints: Set[int] = set()
    strs: Set[str] = set()
    buf = reader.buf
    if code_off <= 0 or code_off + 16 > reader.size:
        return ints, strs
    insns_size = struct.unpack_from("<I", buf, code_off + 12)[0]
    insns_base = code_off + 16
    if insns_size == 0 or insns_base + insns_size * 2 > reader.size:
        return ints, strs
    lim = min(insns_size, 512)
    opcode_widths = _OPCODE_WIDTHS
    unpack_u16 = struct.unpack_from
    pc = 0
    while pc < lim:
        boff = insns_base + pc * 2
        u0 = unpack_u16("<H", buf, boff)[0]
        op = u0 & 0xFF
        if op == 0x12:  # const/4 vA, #+B
            nib = (u0 >> 12) & 0xF
            ints.add(nib - 16 if nib >= 8 else nib)
            width = 1
        elif op == 0x13 and pc + 2 <= lim:  # const/16
            raw = unpack_u16("<H", buf, boff + 2)[0]
            ints.add(raw - 0x10000 if raw >= 0x8000 else raw)
            width = 2
        elif op == 0x1A and pc + 2 <= lim:  # const-string
            sv = reader.get_string(unpack_u16("<H", buf, boff + 2)[0])
            if sv in ("gps", "network", "passive", "fused", "android_id", "device_name", "bluetooth_name"):
                strs.add(sv)
            width = 2
        elif op == 0x00 and u0 != 0x0000:
            if u0 == 0x0100 and pc + 2 <= lim:
                width = 4 + unpack_u16("<H", buf, boff + 2)[0] * 2
            elif u0 == 0x0200 and pc + 2 <= lim:
                width = 2 + unpack_u16("<H", buf, boff + 2)[0] * 4
            elif u0 == 0x0300 and pc + 4 <= lim:
                elem_w = unpack_u16("<H", buf, boff + 2)[0]
                sz = struct.unpack_from("<I", buf, boff + 4)[0]
                width = 4 + (sz * elem_w + 1) // 2
            else:
                width = 1
        else:
            width = opcode_widths[op]
        if width < 1:
            break
        pc += width
    return ints, strs


def analyze_dex_bytes(data: bytes, *, dex_name: str = "classes.dex",
                      max_code_units: int = _MAX_CODE_UNITS_PER_DEX,
                      app_class: str = "",
                      provider_classes: Optional[Set[str]] = None) -> Dict[str, Any]:
    """解析单个 DEX 字节块，提取敏感 API 调用链、隐蔽绕过、合规前置门禁、启动期风险与网络端点。"""
    empty: Dict[str, Any] = {
        "callChains": [],
        "schedulingCalls": [],
        "sdkComplianceGates": [],
        "gateMethodsSeen": [],
        "earlyInitRisks": [],
        "flutterChannels": [],
        "methodsScanned": 0,
        "truncated": False,
        "endpoints": {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
        "error": "",
    }
    try:
        reader = _DexReader(data)
    except _DexParseError as exc:
        empty["error"] = str(exc)
        return empty

    # 1) 直接对 DEX 字符串池区间做 C 正则端点提取与 Flutter 通道检测（跳过 80% 二进制指令流）
    from .dex import dex_string_data_span
    span = dex_string_data_span(data)
    str_blob = data[span[0]:span[1]] if span is not None else None
    span_start = span[0] if span is not None else 0
    scan_blob = str_blob if str_blob is not None else data
    eps = endpoints_mod.extract_endpoints([scan_blob])
    flutter_channels: Set[str] = {tok for tok, tok_b in _FLUTTER_CHANNEL_BYTES if tok_b in scan_blob}

    # 2) 预建本 DEX 的关注索引表：先字符串/字段，再按类索引筛方法，最后关键父类表
    watch_string_idxs = _build_watch_string_idxs(reader, str_blob, span_start)
    present_watch_strings: Set[str] = {s for tup in watch_string_idxs.values() for s in tup}
    watch_field_idxs = _build_watch_field_idxs(reader, str_blob, span_start)
    watch_method_map = _build_watch_method_idxs(reader, present_watch_strings, str_blob, span_start)
    super_type_map = _find_type_idxs(
        reader,
        set(_APP_SUPERCLASSES) | set(_PROVIDER_SUPERCLASSES) | _GATE_SUBCLASS_SUPERS,
        str_blob,
        span_start,
    )
    app_classes: Set[str] = {app_class} if app_class else set()
    prov_classes: Set[str] = set(provider_classes or ())
    seen_superclasses: Set[str] = set()

    # 快速跳过：本 DEX 无任何敏感方法/敏感字段/敏感字符串/关键父类时，0ms 跳过全部字节码遍历
    if not watch_method_map and not watch_field_idxs and not watch_string_idxs and not super_type_map:
        empty["flutterChannels"] = sorted(flutter_channels)
        empty["endpoints"] = eps
        return empty

    buf = reader.buf
    buf_len = reader.size
    reverse_edges: Dict[int, List[int]] = defaultdict(list)
    reverse_edge_sets: Dict[int, Set[int]] = defaultdict(set)
    method_strings: Dict[int, Set[str]] = {}
    method_fields: Dict[int, List[Tuple[str, str]]] = {}
    method_code_offs: Dict[int, int] = {}
    sensitive_callees: List[Tuple[int, Tuple[str, str, List[str], str], str, Optional[Set[int]]]] = []
    reflected_gate_methods: Set[str] = set()
    scheduling_hits: List[Dict[str, str]] = []
    seen_sched: Set[Tuple[str, str]] = set()
    all_called_pairs: Set[Tuple[str, str]] = set()
    called_by_method: Dict[str, List[str]] = defaultdict(list)
    budget = max(0, int(max_code_units))
    methods_scanned = 0
    truncated = False

    def _skip_encoded_fields(pos: int, count: int) -> int:
        for _ in range(count):
            if pos >= buf_len:
                raise _DexParseError("truncated uleb128")
            b = buf[pos]
            if b < 0x80:
                pos += 1
            else:
                _, pos = _read_uleb128(buf, pos)
            if pos >= buf_len:
                raise _DexParseError("truncated uleb128")
            b = buf[pos]
            if b < 0x80:
                pos += 1
            else:
                _, pos = _read_uleb128(buf, pos)
        return pos

    # 仅在需要回溯字节码调用点时扫描 class_defs & code_item
    need_bytecode = bool(watch_method_map or watch_field_idxs or watch_string_idxs)
    buf_mv: Optional[memoryview] = None
    full_u16: Optional[memoryview] = None
    if need_bytecode and sys.byteorder == "little" and buf_len >= 2:
        try:
            buf_mv = memoryview(buf)[: buf_len & ~1]
            full_u16 = buf_mv.cast("H")
        except (TypeError, ValueError):
            if buf_mv is not None:
                buf_mv.release()
                buf_mv = None
            full_u16 = None

    unpack_u32 = struct.unpack_from
    try:
        for ci in range(reader.class_defs_size):
            cls_off = reader.class_defs_off + ci * 32
            cls_type_idx = unpack_u32("<I", buf, cls_off)[0]
            super_type_idx = unpack_u32("<I", buf, cls_off + 8)[0]
            sup_name = super_type_map.get(super_type_idx)
            if sup_name is not None:
                seen_superclasses.add(sup_name)
                if sup_name in _APP_SUPERCLASSES:
                    cname = reader.get_type(cls_type_idx)
                    if cname:
                        app_classes.add(cname)
                elif sup_name in _PROVIDER_SUPERCLASSES:
                    cname = reader.get_type(cls_type_idx)
                    if cname:
                        prov_classes.add(cname)
            if not need_bytecode:
                continue
            if budget <= 0:
                truncated = True
                continue
            class_data_off = unpack_u32("<I", buf, cls_off + 24)[0]
            if class_data_off == 0 or class_data_off >= buf_len:
                continue
            try:
                pos = class_data_off
                static_fields_sz, pos = _read_uleb128(buf, pos)
                instance_fields_sz, pos = _read_uleb128(buf, pos)
                direct_methods_sz, pos = _read_uleb128(buf, pos)
                virtual_methods_sz, pos = _read_uleb128(buf, pos)
                pos = _skip_encoded_fields(pos, static_fields_sz + instance_fields_sz)
                # DEX 规范：direct_methods 与 virtual_methods 的 method_idx_diff 各自从 0 累加
                for m_count in (direct_methods_sz, virtual_methods_sz):
                    midx = 0
                    for _ in range(m_count):
                        if pos >= buf_len:
                            raise _DexParseError("truncated uleb128")
                        b = buf[pos]
                        if b < 0x80:
                            diff = b
                            pos += 1
                        else:
                            diff, pos = _read_uleb128(buf, pos)
                        if pos >= buf_len:
                            raise _DexParseError("truncated uleb128")
                        b = buf[pos]
                        if b < 0x80:
                            pos += 1
                        else:
                            _, pos = _read_uleb128(buf, pos)
                        if pos >= buf_len:
                            raise _DexParseError("truncated uleb128")
                        b = buf[pos]
                        pos += 1
                        if b < 0x80:
                            code_off = b
                        else:
                            code_off = b & 0x7F
                            if pos >= buf_len:
                                raise _DexParseError("truncated uleb128")
                            b = buf[pos]
                            pos += 1
                            code_off |= (b & 0x7F) << 7
                            if b >= 0x80:
                                if pos >= buf_len:
                                    raise _DexParseError("truncated uleb128")
                                b = buf[pos]
                                pos += 1
                                code_off |= (b & 0x7F) << 14
                                if b >= 0x80:
                                    if pos >= buf_len:
                                        raise _DexParseError("truncated uleb128")
                                    b = buf[pos]
                                    pos += 1
                                    code_off |= (b & 0x7F) << 21
                                    if b >= 0x80:
                                        if pos >= buf_len:
                                            raise _DexParseError("truncated uleb128")
                                        b = buf[pos]
                                        pos += 1
                                        if b >= 0x80:
                                            raise _DexParseError("uleb128 too long")
                                        code_off |= b << 28
                        midx += diff
                        if code_off == 0 or budget <= 0:
                            if budget <= 0:
                                truncated = True
                            continue
                        callees, fidxs, sidxs, used = _walk_code_item(
                            reader, code_off, budget, watch_field_idxs, watch_string_idxs, full_u16
                        )
                        budget -= used
                        methods_scanned += 1
                        hit_watched = False
                        for callee in callees:
                            is_w = callee in watch_method_map
                            if is_w:
                                hit_watched = True
                            s_set = reverse_edge_sets[callee]
                            if midx in s_set:
                                continue
                            # 对关注敏感 sink 提高调用者去重上限，防止高频库函数挤掉真实调用方
                            cap = 48 if is_w else 16
                            if len(s_set) < cap:
                                s_set.add(midx)
                                reverse_edges[callee].append(midx)
                        if hit_watched:
                            method_code_offs[midx] = code_off
                        if fidxs:
                            method_fields[midx] = [watch_field_idxs[fi] for fi in fidxs]
                        if sidxs:
                            interesting = set()
                            for si in sidxs:
                                interesting.update(watch_string_idxs[si])
                            method_strings[midx] = interesting
            except (_DexParseError, struct.error):
                continue

        # 3) 仅遍历预建的 watch_method_map（通常 0~40 个），彻底消除 80 万次无意义的 reader.get_method()
        seen_sinks: Set[int] = set()
        for callee_idx, (cls_name, m_name) in watch_method_map.items():
            callers = reverse_edges.get(callee_idx)
            if not callers:
                continue
            all_called_pairs.add((cls_name, m_name))
            if m_name in _GATE_METHOD_NAMES:
                called_by_method[m_name].append(cls_name)
            if cls_name == "java.lang.Class" and m_name in ("getMethod", "getDeclaredMethod"):
                for caller_idx in callers:
                    for sv in method_strings.get(caller_idx, ()):
                        if sv in _REFLECTED_GATE_METHODS:
                            reflected_gate_methods.add(sv)
            sched_api = _SCHEDULING_METHODS.get((cls_name, m_name))
            if sched_api:
                for caller_idx in callers[:8]:
                    c_cls, c_m = reader.get_method(caller_idx)
                    eff_cls, eff_m = c_cls, c_m
                    if _is_support_wrapper(c_cls):
                        real_h2 = [
                            h2 for h2 in reverse_edges.get(caller_idx, [])
                            if not _is_support_wrapper(reader.get_method(h2)[0])
                        ]
                        if not real_h2:
                            continue
                        eff_cls, eff_m = reader.get_method(real_h2[0])
                    key = (sched_api, f"{eff_cls}.{eff_m}")
                    if key not in seen_sched and len(scheduling_hits) < _MAX_SCHEDULING:
                        seen_sched.add(key)
                        scheduling_hits.append({
                            "api": sched_api,
                            "caller": f"{eff_cls}.{eff_m}",
                            "owner": _attribute_caller(eff_cls),
                            "dex": dex_name,
                        })
            meta = _SENSITIVE_INDEX.get((cls_name, m_name))
            if meta and callee_idx not in seen_sinks:
                seen_sinks.add(callee_idx)
                sensitive_callees.append((callee_idx, meta, f"{_short_cls(cls_name)}.{m_name}", None))
            elif cls_name in ("android.provider.Settings$Secure", "android.provider.Settings$System", "android.provider.Settings$Global") and m_name == "getString":
                aid_callers = {c for c in callers if "android_id" in method_strings.get(c, ())}
                if aid_callers:
                    seen_sinks.add(callee_idx)
                    sensitive_callees.append((
                        callee_idx,
                        ("读取 ANDROID_ID", "设备标识", ["5.7.3.1"], "需实测"),
                        f"{_short_cls(cls_name)}.getString(android_id)",
                        aid_callers,
                    ))
                dn_callers = {
                    c for c in callers
                    if ("device_name" in method_strings.get(c, ()) or "bluetooth_name" in method_strings.get(c, ()))
                }
                if dn_callers:
                    sensitive_callees.append((
                        callee_idx,
                        ("读取设备/蓝牙名称（常含用户姓名）", "设备名称", ["5.7.3.1"], "需实测"),
                        f"{_short_cls(cls_name)}.getString(device_name)",
                        dn_callers,
                    ))
            elif (cls_name == "java.lang.Runtime" and m_name == "exec") or (cls_name == "java.lang.ProcessBuilder" and m_name in ("<init>", "command")):
                pm_callers = {c for c in callers if "pm list packages" in method_strings.get(c, ())}
                if pm_callers:
                    seen_sinks.add(callee_idx)
                    sensitive_callees.append((
                        callee_idx,
                        ("Shell 命令偷读应用列表", "已安装应用清单", ["5.7.2.1", "5.8.6.1"], "倾向不符合"),
                        f"{_short_cls(cls_name)}.{m_name}(pm list packages)",
                        pm_callers,
                    ))
            elif cls_name in ("java.io.FileInputStream", "java.io.File", "java.io.FileReader") and m_name == "<init>":
                wl_callers = {c for c in callers if "/sys/class/net/wlan0/address" in method_strings.get(c, ())}
                if wl_callers:
                    seen_sinks.add(callee_idx)
                    sensitive_callees.append((
                        callee_idx,
                        ("直读 wlan0 硬件 MAC", "网卡硬件 MAC", ["5.7.3.1", "5.8.6.1"], "倾向不符合"),
                        f"{_short_cls(cls_name)}.<init>(wlan0/address)",
                        wl_callers,
                    ))
            elif cls_name == "android.content.ContentResolver" and m_name == "query":
                sms_callers = {c for c in callers if "content://sms" in method_strings.get(c, ())}
                contacts_callers = {c for c in callers if "content://com.android.contacts" in method_strings.get(c, ())}
                call_callers = {c for c in callers if "content://call_log" in method_strings.get(c, ())}
                if sms_callers:
                    sensitive_callees.append((callee_idx, ("读取短信库", "短信内容", ["5.7.4.1"], "需实测"), "ContentResolver.query(sms)", sms_callers))
                if contacts_callers:
                    sensitive_callees.append((callee_idx, ("查询联系人", "通讯录", ["5.7.6.1"], "需实测"), "ContentResolver.query(contacts)", contacts_callers))
                if call_callers:
                    sensitive_callees.append((callee_idx, ("读取通话记录", "通话记录", ["5.7.5.1"], "需实测"), "ContentResolver.query(call_log)", call_callers))

        # 仅在命中的 SensorManager / LocationManager 调用点上提取参数语义
        param_cache: Dict[int, List[str]] = {}

        def _get_params(midx_key: int, sink_api: str) -> List[str]:
            if sink_api.startswith("SensorManager.") or sink_api.startswith("LocationManager."):
                if midx_key not in param_cache:
                    co = method_code_offs.get(midx_key)
                    notes: List[str] = []
                    if co:
                        ints, strs = _extract_method_consts(reader, co)
                        if sink_api.startswith("SensorManager."):
                            for iv in sorted(ints):
                                if iv in _SENSOR_TYPE_LABELS:
                                    notes.append(_SENSOR_TYPE_LABELS[iv])
                        else:
                            for sv in ("gps", "network", "passive", "fused"):
                                if sv in strs:
                                    notes.append(f"provider={sv}")
                    param_cache[midx_key] = notes[:4]
                return param_cache[midx_key]
            return []
    finally:
        if full_u16 is not None:
            full_u16.release()
        if buf_mv is not None:
            buf_mv.release()

    # 4) 回溯 1~2 层调用链（附带 stage 与 params 参数语义）
    chains: List[Dict[str, Any]] = []
    seen_chain: Set[str] = set()
    for sink_idx, (label, info, rules, suggested), sink_api, allowed_callers in sensitive_callees:
        for hop1 in reverse_edges.get(sink_idx, [])[:16]:
            if allowed_callers is not None and hop1 not in allowed_callers:
                continue
            h1_cls, h1_m = reader.get_method(hop1)
            if not h1_cls or not h1_m:
                continue
            params = _get_params(hop1, sink_api)
            hop2_list = [h2 for h2 in reverse_edges.get(hop1, [])[:8] if h2 != hop1 and h2 != sink_idx]
            if _is_support_wrapper(h1_cls):
                hop2_list = [h2 for h2 in hop2_list if not _is_support_wrapper(reader.get_method(h2)[0])]
                if not hop2_list:
                    continue
            if hop2_list:
                added_2hop = False
                for hop2 in hop2_list:
                    h2_cls, h2_m = reader.get_method(hop2)
                    if not h2_cls or not h2_m:
                        continue
                    if (h2_cls, h2_m) == (h1_cls, h1_m):
                        ext_h3 = None
                        for h3 in reverse_edges.get(hop2, [])[:4]:
                            if h3 in (hop2, hop1, sink_idx):
                                continue
                            h3_cls, h3_m = reader.get_method(h3)
                            if not h3_cls or not h3_m or _is_support_wrapper(h3_cls):
                                continue
                            if (h3_cls, h3_m) != (h1_cls, h1_m):
                                ext_h3 = (h3_cls, h3_m)
                                break
                        if ext_h3 is None:
                            continue
                        h2_cls, h2_m = ext_h3
                    chain_str = f"{h2_cls}.{h2_m} → {h1_cls}.{h1_m} → {sink_api}"
                    if chain_str in seen_chain or len(chains) >= _MAX_CALL_CHAINS:
                        continue
                    seen_chain.add(chain_str)
                    added_2hop = True
                    owner = _attribute_caller(h2_cls)
                    if owner == "app":
                        owner = _attribute_caller(h1_cls)
                    stage = _classify_stage(h2_cls, h2_m, app_classes, prov_classes)
                    if stage == "runtime_feature":
                        stage = _classify_stage(h1_cls, h1_m, app_classes, prov_classes)
                    item = {
                        "chain": chain_str,
                        "hops": 2,
                        "api": sink_api,
                        "label": label,
                        "info": info,
                        "rules": list(rules),
                        "suggested": suggested,
                        "owner": owner,
                        "stage": stage,
                        "dex": dex_name,
                    }
                    if params:
                        item["params"] = list(params)
                    chains.append(item)
                if not added_2hop:
                    chain_str = f"{h1_cls}.{h1_m} → {sink_api}"
                    if chain_str not in seen_chain and len(chains) < _MAX_CALL_CHAINS:
                        seen_chain.add(chain_str)
                        item = {
                            "chain": chain_str,
                            "hops": 1,
                            "api": sink_api,
                            "label": label,
                            "info": info,
                            "rules": list(rules),
                            "suggested": suggested,
                            "owner": _attribute_caller(h1_cls),
                            "stage": _classify_stage(h1_cls, h1_m, app_classes, prov_classes),
                            "dex": dex_name,
                        }
                        if params:
                            item["params"] = list(params)
                        chains.append(item)
            else:
                chain_str = f"{h1_cls}.{h1_m} → {sink_api}"
                if chain_str in seen_chain or len(chains) >= _MAX_CALL_CHAINS:
                    continue
                seen_chain.add(chain_str)
                item = {
                    "chain": chain_str,
                    "hops": 1,
                    "api": sink_api,
                    "label": label,
                    "info": info,
                    "rules": list(rules),
                    "suggested": suggested,
                    "owner": _attribute_caller(h1_cls),
                    "stage": _classify_stage(h1_cls, h1_m, app_classes, prov_classes),
                    "dex": dex_name,
                }
                if params:
                    item["params"] = list(params)
                chains.append(item)

    # 敏感静态字段读取线索（如 Build.SERIAL / MediaStore 相册 URI）
    for midx, flist in method_fields.items():
        c_cls, c_m = reader.get_method(midx)
        if not c_cls or not c_m or _is_support_wrapper(c_cls):
            continue
        for fc, fn in flist:
            label, info, rules, suggested = _SENSITIVE_FIELDS[(fc, fn)]
            chain_str = f"{c_cls}.{c_m} → {_short_cls(fc)}.{fn}"
            if chain_str in seen_chain or len(chains) >= _MAX_CALL_CHAINS:
                continue
            seen_chain.add(chain_str)
            chains.append({
                "chain": chain_str,
                "hops": 1,
                "api": f"{_short_cls(fc)}.{fn}",
                "label": label,
                "info": info,
                "rules": list(rules),
                "suggested": suggested,
                "owner": _attribute_caller(c_cls),
                "stage": _classify_stage(c_cls, c_m, app_classes, prov_classes),
                "dex": dex_name,
            })

    def _gate_alt_matched(alt_cls: str, alt_m: str) -> bool:
        if alt_m == "<subclass>":
            return alt_cls in seen_superclasses
        if alt_m in reflected_gate_methods:
            return True
        if (alt_cls, alt_m) in all_called_pairs:
            return True
        pfx = alt_cls.rsplit(".", 2)[0]
        return any(c.startswith(pfx) for c in called_by_method.get(alt_m, ()))

    # 记录本 dex 命中的合规前置方法/控制器子类，供 multi-dex 合并核查避免跨 dex 误报
    gate_methods_seen_set: Set[str] = set()
    for _sid, _sname, _trigs, req_groups, _rules, _sug in _SDK_GATES_ANDROID:
        for req_label, alts in req_groups:
            if any(_gate_alt_matched(ac, am) for ac, am in alts):
                gate_methods_seen_set.add(f"{_sid}:{req_label}")
    if truncated:
        gate_methods_seen_set.update(scan_raw_dex_gate_methods(data))
    gate_methods_seen: List[str] = sorted(gate_methods_seen_set)

    # 5) 国内 SDK 合规前置门禁检查（定位隐私接口、友盟 preInit、极光/Mob/穿山甲/优量汇/快手/百度统计）
    sdk_gates: List[Dict[str, Any]] = []
    for sdk_id, sdk_name, triggers, req_groups, rules, miss_sug in _SDK_GATES_ANDROID:
        if not (all_called_pairs & triggers):
            continue
        present = []
        missing = []
        for req_label, _alts in req_groups:
            if f"{sdk_id}:{req_label}" in gate_methods_seen_set:
                present.append(req_label)
            else:
                missing.append(req_label)
        status = "missing" if missing else "present"
        eff_sug = ("需实测" if (status == "missing" and truncated) else (miss_sug if status == "missing" else "需实测"))
        detail = (
            f"调用了 {sdk_name} 核心接口，但未检出合规前置/控制接口：{'、'.join(missing)}"
            + ("（注：超大规模多 DEX 触发扫描预算上限，未完整遍历的分包可能包含前置调用，需动态核实）" if truncated else "")
            if missing else
            f"调用了 {sdk_name} 并检出合规前置/控制接口：{'、'.join(present)}（需动态核实调用时机先于初始化）"
        )
        sdk_gates.append({
            "sdkId": sdk_id,
            "sdkName": sdk_name,
            "required": [lbl for lbl, _ in req_groups],
            "present": present,
            "missing": missing,
            "status": status,
            "suggested": eff_sug,
            "rules": list(rules),
            "detail": detail,
        })

    # 6) Application.onCreate 与 ContentProvider.onCreate 启动期敏感初始化风险
    early_init_risks: List[Dict[str, Any]] = []
    seen_early: Set[str] = set()
    for ch in chains:
        c_str = str(ch.get("chain") or "")
        if any(tok in c_str for tok in _SAFE_PREINIT_TOKENS):
            continue
        head = c_str.split(" → ", 1)[0]
        if "." not in head:
            continue
        h_cls, h_m = head.rsplit(".", 1)
        if h_m not in _EARLY_INIT_METHODS or c_str in seen_early:
            continue
        if h_cls in prov_classes:
            seen_early.add(c_str)
            early_init_risks.append({
                "entry": head,
                "chain": c_str,
                "api": ch.get("api") or "",
                "label": ch.get("label") or "",
                "owner": ch.get("owner") or "app",
                "rules": ["5.2.1.7", "5.2.1.4"],
                "suggested": "需实测",
                "detail": f"ContentProvider 启动期（{head}，早于 Application.onCreate 与隐私弹窗）可达敏感/SDK 初始化：{ch.get('label') or ch.get('api')}",
            })
        elif h_cls in app_classes:
            seen_early.add(c_str)
            early_init_risks.append({
                "entry": head,
                "chain": c_str,
                "api": ch.get("api") or "",
                "label": ch.get("label") or "",
                "owner": ch.get("owner") or "app",
                "rules": ["5.2.1.7", "5.2.1.4"],
                "suggested": "需实测",
                "detail": f"自定义 Application 启动期（{head}）可达敏感/SDK 初始化：{ch.get('label') or ch.get('api')}",
            })

    return {
        "callChains": chains,
        "schedulingCalls": scheduling_hits,
        "sdkComplianceGates": sdk_gates,
        "gateMethodsSeen": sorted(set(gate_methods_seen)),
        "earlyInitRisks": early_init_risks[:20],
        "flutterChannels": sorted(flutter_channels),
        "methodsScanned": methods_scanned,
        "truncated": truncated,
        "endpoints": eps,
        "error": "",
    }


def merge_dex_graph_results(results: List[Tuple[str, Dict[str, Any]]], *, truncated: bool = False, extra_gate_methods: Optional[Set[str]] = None) -> Dict[str, Any]:
    """合并多个 DEX 的 analyze_dex_bytes 结果，并执行跨 DEX 门禁收敛。"""
    all_chains: List[Dict[str, Any]] = []
    seen_chains: Set[str] = set()
    all_sched: List[Dict[str, str]] = []
    seen_sched: Set[Tuple[str, str]] = set()
    all_gates: Dict[str, Dict[str, Any]] = {}
    all_gate_methods: Set[str] = set(extra_gate_methods or ())
    all_early: List[Dict[str, Any]] = []
    seen_early: Set[str] = set()
    all_flutter: Set[str] = set()
    ep_parts: List[Dict[str, Any]] = []
    scanned_dex: List[str] = []
    methods_scanned = 0
    is_trunc = bool(truncated)

    for dex_name, res in results:
        if not isinstance(res, dict) or res.get("error"):
            continue
        scanned_dex.append(dex_name)
        methods_scanned += int(res.get("methodsScanned") or 0)
        if res.get("truncated"):
            is_trunc = True
        for ch in res.get("callChains") or []:
            cs = ch.get("chain") or ""
            if cs and cs not in seen_chains and len(all_chains) < _MAX_CALL_CHAINS:
                seen_chains.add(cs)
                all_chains.append(ch)
        for sc in res.get("schedulingCalls") or []:
            key = (sc.get("api") or "", sc.get("caller") or "")
            if key not in seen_sched and len(all_sched) < _MAX_SCHEDULING:
                seen_sched.add(key)
                all_sched.append(sc)
        all_gate_methods.update(res.get("gateMethodsSeen") or [])
        for g in res.get("sdkComplianceGates") or []:
            sid = g.get("sdkId") or ""
            if sid not in all_gates:
                all_gates[sid] = dict(g)
        for er in res.get("earlyInitRisks") or []:
            ec = er.get("chain") or ""
            if ec and ec not in seen_early and len(all_early) < 20:
                seen_early.add(ec)
                all_early.append(er)
        all_flutter.update(res.get("flutterChannels") or [])
        if res.get("endpoints"):
            ep_parts.append(res["endpoints"])

    # 按跨 dex 汇总的 gateMethodsSeen 重新收敛门禁状态，杜绝 split-dex 误报
    for sdk_id, sdk_name, _trigs, req_groups, _rules, miss_sug in _SDK_GATES_ANDROID:
        g = all_gates.get(sdk_id)
        if not g:
            continue
        present = []
        missing = []
        for req_label, _alts in req_groups:
            if f"{sdk_id}:{req_label}" in all_gate_methods:
                present.append(req_label)
            else:
                missing.append(req_label)
        g["present"] = present
        g["missing"] = missing
        g["status"] = "missing" if missing else "present"
        g["suggested"] = ("需实测" if (missing and is_trunc) else (miss_sug if missing else "需实测"))
        g["detail"] = (
            f"调用了 {sdk_name} 核心接口，但未检出合规前置/控制接口：{'、'.join(missing)}"
            + ("（注：超大规模多 DEX 触发扫描预算上限，未完整遍历的分包可能包含前置调用，需动态核实）" if is_trunc else "")
            if missing else
            f"调用了 {sdk_name} 并检出合规前置/控制接口：{'、'.join(present)}（需动态核实调用时机先于初始化）"
        )

    return {
        "callChains": all_chains,
        "schedulingCalls": all_sched,
        "sdkComplianceGates": list(all_gates.values()),
        "earlyInitRisks": all_early,
        "flutterChannels": sorted(all_flutter),
        "scannedDex": scanned_dex,
        "methodsScanned": methods_scanned,
        "truncated": is_trunc,
        "endpoints": endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }


def analyze_apk_dex_graph(zf: zipfile.ZipFile, *, max_dex_bytes: int = 128 * 1024 * 1024,
                          max_total_bytes: int = 260 * 1024 * 1024,
                          app_class: str = "",
                          provider_classes: Optional[Set[str]] = None) -> Dict[str, Any]:
    """扫描 APK 内全部 DEX 文件并聚合调用链、合规门禁、启动期风险、自启动调度点与网络端点。"""
    from .dex import dex_sort_key

    results: List[Tuple[str, Dict[str, Any]]] = []
    extra_gate_methods: Set[str] = set()
    truncated = False
    total_read = 0

    try:
        infos = sorted(
            (i for i in zf.infolist() if safe_name(i.filename) and i.filename.lower().endswith(".dex")),
            key=lambda i: dex_sort_key(i.filename),
        )
    except ZIP_ERRORS:
        infos = []

    for info in infos:
        if info.file_size > max_dex_bytes or total_read >= max_total_bytes:
            truncated = True
            if 0 < info.file_size <= 24 * 1024 * 1024:
                try:
                    with zf.open(info) as fh:
                        extra_gate_methods.update(scan_raw_dex_gate_methods(fh.read(24 * 1024 * 1024)))
                except ZIP_ERRORS:
                    pass
            continue
        try:
            with zf.open(info) as fh:
                raw = fh.read(min(max_dex_bytes + 1, max_total_bytes - total_read + 1))
        except ZIP_ERRORS:
            continue
        if len(raw) > max_dex_bytes or total_read + len(raw) > max_total_bytes:
            truncated = True
            extra_gate_methods.update(scan_raw_dex_gate_methods(raw))
            continue
        total_read += len(raw)
        res = analyze_dex_bytes(raw, dex_name=info.filename, app_class=app_class, provider_classes=provider_classes)
        results.append((info.filename, res))

    return merge_dex_graph_results(results, truncated=truncated, extra_gate_methods=extra_gate_methods)


def extract_autostart_signals(manifest_dict: Optional[Dict[str, Any]], scheduling_calls: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """合并 Manifest 权限/广播接收器与 DEX 后台调度 API，生成自启动/关联启动线索。"""
    m = manifest_dict if isinstance(manifest_dict, dict) else {}
    perms = [str(p) for p in (m.get("permissions") or []) if isinstance(p, str) and p in _AUTOSTART_PERMS]
    receivers: List[Dict[str, Any]] = []
    for comp in m.get("components") or []:
        if not isinstance(comp, dict):
            continue
        if comp.get("kind") not in ("receiver", "service"):
            continue
        matched_actions = [
            str(act) for act in (comp.get("intentActions") or [])
            if isinstance(act, str) and any(tok in act.upper() for tok in _AUTOSTART_ACTION_TOKENS)
        ]
        if matched_actions:
            receivers.append({
                "kind": comp.get("kind") or "receiver",
                "name": str(comp.get("name") or "?"),
                "exported": comp.get("exported"),
                "actions": matched_actions[:6],
            })
    sched = list(scheduling_calls or [])[:_MAX_SCHEDULING]
    return {
        "hasSignals": bool(perms or receivers or sched),
        "permissions": sorted(set(perms)),
        "components": receivers[:20],
        "schedulingCalls": sched,
    }


__all__ = ["analyze_dex_bytes", "analyze_apk_dex_graph", "merge_dex_graph_results", "extract_autostart_signals", "scan_raw_dex_gate_methods"]
