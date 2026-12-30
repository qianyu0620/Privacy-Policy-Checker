"""WXAPKG 解包 —— 微信小程序/小游戏/插件包（含分包）的只读解析。

wxapkg 是微信自定义的归档格式，全部字段**大端**：

    firstMark       uint8    恒 0xBE
    info1           uint32   未知/校验
    indexInfoLength uint32   索引区长度（含本字段之后到文件列表结束）
    bodyInfoLength  uint32   数据区长度
    lastMark        uint8    恒 0xED
    fileCount       uint32
    fileInfos       fileCount × {
                        nameLen uint32
                        name    nameLen 字节 UTF-8
                        offset  uint32   （相对文件起点）
                        size    uint32
                    }

安全边界：全程只读内存 bytes，不解压到磁盘、不执行 JS、条目路径做穿越校验。
"""
from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from . import endpoints as endpoints_mod

WXAPKG_MAGIC = b"\xbe"
WXAPKG_TAIL = 0xED
V1MMWX_MAGIC = b"V1MMWX"
_V1MMWX_IV = b"the iv: 16 bytes"
_V1MMWX_SALT = b"saltiest"
_V1MMWX_AES_LEN = 1024

_WXID_RE = re.compile(r"(?<![A-Za-z0-9])(wx[0-9a-fA-F]{16})(?![A-Za-z0-9])")
_PLUGIN_DEFINE_RE = re.compile(r"""definePlugin\(\s*['"]plugin://(wx[0-9a-fA-F]{16})['"]""")


def extract_wxid_from_hint(*hints: str) -> str:
    """从路径或文件名中从深到浅提取合法微信小程序 AppID（wx + 16 位十六进制）。"""
    for hint in hints:
        s = str(hint or "").strip()
        if not s:
            continue
        segs = [x for x in s.replace("\\", "/").split("/") if x]
        for seg in reversed(segs):
            m = _WXID_RE.search(seg)
            if m:
                return m.group(1).lower()
        m = _WXID_RE.search(s)
        if m:
            return m.group(1).lower()
    return ""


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


def decrypt_v1mmwx(raw: bytes, wxid: str) -> bytes:
    """离线解密 PC/macOS 微信 V1MMWX 加密小程序包（纯标准库 PBKDF2-HMAC-SHA1 + AES-256-CBC + XOR）。

    真实桌面端微信把明文前 1023 字节 + 1 字节 PKCS#7 填充 (0x01) 组成 1024 字节做 AES-256-CBC，
    从第 1023 字节起的明文做单字节 XOR；同时兼容未填充 1024 字节的合成测试包。
    """
    if not isinstance(raw, (bytes, bytearray)) or raw[:6] != V1MMWX_MAGIC:
        raise ValueError("不是 V1MMWX 加密包")
    app_id = str(wxid or "").strip()
    if not app_id:
        raise ValueError("缺少小程序 AppID（wxid）")
    if len(raw) < 6 + _V1MMWX_AES_LEN:
        raise ValueError("V1MMWX 加密包长度不足，已截断")
    from ._aes import aes256_cbc_decrypt_raw
    dk = hashlib.pbkdf2_hmac("sha1", app_id.encode("utf-8"), _V1MMWX_SALT, 1000, 32)
    header_plain = aes256_cbc_decrypt_raw(bytes(raw[6:6 + _V1MMWX_AES_LEN]), dk, _V1MMWX_IV)
    xor_key = ord(app_id[-2]) if len(app_id) >= 2 else 0x66
    xor_table = bytes(i ^ xor_key for i in range(256))
    rest_plain = bytes(raw[6 + _V1MMWX_AES_LEN:]).translate(xor_table)

    # 通过 wxapkg 标准头长度不变量精确区分 1023 字节真实微信包与 1024 字节无填充包
    if len(header_plain) >= 14 and header_plain[0] == 0xBE and header_plain[13] == WXAPKG_TAIL:
        try:
            _info1, idx_len, body_len = struct.unpack_from(">III", header_plain, 1)
            expected_total = 14 + idx_len + body_len
            if expected_total == _V1MMWX_AES_LEN + len(rest_plain):
                return header_plain + rest_plain
            if expected_total == (_V1MMWX_AES_LEN - 1) + len(rest_plain) or header_plain[-1] == 1:
                return header_plain[:_V1MMWX_AES_LEN - 1] + rest_plain
        except struct.error:
            pass

    pad = header_plain[-1] if header_plain else 0
    if 1 <= pad <= 16 and all(b == pad for b in header_plain[-pad:]):
        return header_plain[:-pad] + rest_plain
    return header_plain + rest_plain


# 单条目上限与文件数上限
MAX_ENTRY = 30 * 1024 * 1024
MAX_FILES = 60000
_MAX_JS_SCAN_BYTES = 48 * 1024 * 1024
_MAX_JS_SCAN_FILES = 2000

# 值得优先扫描的核心打包 JS
_PRIORITY_JS_BASENAMES = frozenset({
    "app-service.js", "appservice.js", "common.app.js", "webview.app.js",
    "page-frame.js", "pageframe.js", "app-wxss.js", "plugin.js",
    "game.js", "workers.js",
})

INTERESTING_EXT = (".js", ".json", ".wxml", ".wxss", ".html", ".ts", ".wxs")

# 小程序隐私相关 API → 它拿到的个人信息（用于静态能力清单）
_API_PATTERNS: List[Tuple[str, str, str]] = [
    ("wx.getLocation", "位置信息", "获取当前地理位置"),
    ("wx.chooseLocation", "位置信息", "选择位置"),
    ("wx.getFuzzyLocation", "位置信息", "模糊定位"),
    ("wx.startLocationUpdate", "位置信息（后台）", "持续获取位置"),
    ("wx.onLocationChange", "位置信息（持续）", "监听位置变化"),
    ("wx.getUserProfile", "微信头像昵称", "获取用户信息"),
    ("wx.getUserInfo", "微信头像昵称", "获取用户信息（旧接口）"),
    ("wx.login", "微信账号标识 code", "登录凭证"),
    ("wx.getPhoneNumber", "手机号", "获取手机号（button open-type）"),
    ("getPhoneNumber", "手机号", "获取手机号"),
    ("wx.getClipboardData", "剪贴板", "读取剪贴板"),
    ("wx.setClipboardData", "剪贴板", "写入剪贴板"),
    ("wx.chooseImage", "相册/拍摄", "选择图片"),
    ("wx.chooseMedia", "相册/拍摄/录像", "选择图片或视频"),
    ("wx.chooseVideo", "相册/录像", "选择视频"),
    ("wx.saveImageToPhotosAlbum", "相册（写入）", "保存图片到相册"),
    ("wx.saveVideoToPhotosAlbum", "相册（写入）", "保存视频到相册"),
    ("wx.chooseMessageFile", "存储文件", "从微信会话选择文件"),
    ("wx.getRecorderManager", "录音", "录音"),
    ("wx.startRecord", "录音", "录音（旧接口）"),
    ("wx.createCameraContext", "拍摄", "调用相机"),
    ("wx.scanCode", "拍摄/扫码", "扫码"),
    ("wx.getSystemInfo", "设备信息", "获取系统信息"),
    ("wx.getSystemInfoSync", "设备信息", "获取系统信息"),
    ("wx.getSystemInfoAsync", "设备信息", "异步获取系统信息"),
    ("wx.getWindowInfo", "设备信息", "获取窗口与屏幕参数"),
    ("wx.getAppAuthorizeSetting", "授权状态", "读取系统权限授权状态"),
    ("wx.getAccountInfoSync", "应用信息", "获取小程序账号与环境信息"),
    ("wx.getNetworkType", "网络信息", "网络类型"),
    ("wx.getBatteryInfo", "设备信息", "电量信息"),
    ("wx.getConnectedWifi", "网络信息（WiFi）", "获取 WiFi 信息"),
    ("wx.startWifi", "网络信息（WiFi）", "初始化 WiFi 模块"),
    ("wx.getWifiList", "网络信息（WiFi）", "获取附近 WiFi 列表"),
    ("wx.connectWifi", "网络信息（WiFi）", "连接指定 WiFi"),
    ("wx.getBeacons", "位置/蓝牙", "iBeacon"),
    ("wx.openBluetoothAdapter", "蓝牙", "初始化蓝牙适配器"),
    ("wx.startBluetoothDevicesDiscovery", "蓝牙", "蓝牙设备发现"),
    ("wx.getBluetoothDevices", "蓝牙", "蓝牙设备列表"),
    ("wx.createBLEConnection", "蓝牙", "连接低功耗蓝牙设备"),
    ("wx.getConnectedBluetoothDevices", "蓝牙", "获取已连接蓝牙设备"),
    ("wx.addPhoneContact", "通讯录（写入）", "添加手机联系人"),
    ("wx.chooseContact", "通讯录", "选择联系人"),
    ("wx.getWeRunData", "运动数据", "微信运动步数"),
    ("wx.getSetting", "授权状态", "查询授权"),
    ("wx.openSetting", "授权状态", "打开授权设置"),
    ("wx.requestSubscribeMessage", "订阅消息", "订阅消息授权"),
    ("wx.request", "网络请求", "发起请求"),
    ("wx.downloadFile", "文件下载", "下载远程文件"),
    ("wx.connectSocket", "网络请求", "建立 WebSocket 长连接"),
    ("wx.uploadFile", "文件上传", "上传文件"),
    ("wx.getStorageSync", "本地存储", "读取本地缓存"),
    ("wx.getFileSystemManager", "存储文件", "文件系统访问"),
    # --- 微信隐私协议接口（2023.9 起隐私类接口必须先经用户同意）---
    ("wx.getPrivacySetting", "隐私授权状态", "读取隐私协议授权状态"),
    ("wx.onNeedPrivacyAuthorization", "隐私授权弹窗", "监听需要隐私授权的事件"),
    ("wx.requirePrivacyAuthorize", "隐私授权弹窗", "主动请求隐私授权"),
    ("wx.openPrivacyContract", "隐私政策入口", "打开微信隐私保护指引"),
    # --- 其他敏感能力 ---
    ("wx.choosePoi", "位置信息", "选择地点"),
    ("wx.chooseAddress", "收货地址", "读取微信收货地址"),
    ("wx.chooseInvoice", "发票信息", "选择微信电子发票"),
    ("wx.chooseInvoiceTitle", "发票抬头", "读取发票抬头（含单位/税号）"),
    ("wx.chooseLicensePlate", "车牌信息", "选择/输入车牌号"),
    ("wx.startLocationUpdateBackground", "位置信息（后台）", "后台持续定位"),
    ("wx.addPhoneCalendar", "日历（写入）", "写入系统日历"),
    ("wx.addPhoneRepeatCalendar", "日历（写入）", "写入重复日历事件"),
    # --- 支付宝小程序（.wxa 也走本解析器）---
    ("my.getLocation", "位置信息", "获取当前地理位置"),
    ("my.getAuthCode", "支付宝账号标识", "登录授权凭证"),
    ("my.getPhoneNumber", "手机号", "获取手机号"),
    ("my.choosePhoneContact", "通讯录", "选择联系人"),
    ("my.getClipboard", "剪贴板", "读取剪贴板"),
    ("my.setClipboard", "剪贴板", "写入剪贴板"),
    ("my.chooseImage", "相册/拍摄", "选择图片"),
    ("my.scan", "拍摄/扫码", "扫码"),
    ("my.getSystemInfo", "设备信息", "获取系统信息"),
    ("my.startBluetoothDevicesDiscovery", "蓝牙", "蓝牙设备发现"),
    ("my.addPhoneContact", "通讯录（写入）", "添加手机联系人"),
    # --- 传感器 / 摇一摇广告 ---
    ("wx.onAccelerometerChange", "传感器（加速度）", "监听加速度计（摇一摇/广告交互）"),
    ("wx.startAccelerometer", "传感器（加速度）", "启动加速度计"),
    ("wx.onGyroscopeChange", "传感器（陀螺仪）", "监听陀螺仪（摇一摇/扭一扭）"),
    ("wx.startGyroscope", "传感器（陀螺仪）", "启动陀螺仪"),
    ("wx.onCompassChange", "传感器（罗盘）", "监听罗盘方向"),
    ("wx.onDeviceMotionChange", "传感器（姿态）", "监听设备姿态变化"),
    ("my.onAccelerometerChange", "传感器（加速度）", "监听加速度计"),
    ("my.onGyroChange", "传感器（陀螺仪）", "监听陀螺仪"),
    # --- 人脸 / 生物识别核身 ---
    ("wx.startFacialRecognitionVerify", "生物识别（人脸）", "人脸实人核身"),
    ("wx.startFacialRecognitionVerifyAndUploadVideo", "生物识别（人脸）", "人脸核身并上传视频"),
    ("wx.startSoterAuthentication", "生物识别", "指纹/人脸本地生物认证"),
    ("wx.checkIsSupportSoterAuthentication", "生物识别", "查询设备生物认证能力"),
    ("wx.createVKSession", "AR/视觉感知", "创建视觉/人脸跟踪会话"),
    ("wx.initFaceDetect", "生物识别（人脸）", "初始化人脸检测"),
    ("wx.faceDetect", "生物识别（人脸）", "执行人脸关键点检测"),
    # --- 支付 / 跳转 / 客服 / 截屏 / 设备与网络 ---
    ("wx.requestPayment", "支付交易", "发起微信支付"),
    ("wx.requestOrderPayment", "支付交易", "发起订单支付"),
    ("wx.requestPluginPayment", "支付交易", "发起插件支付"),
    ("wx.requestMerchantTransfer", "支付交易", "发起商家转账确认"),
    ("wx.navigateToMiniProgram", "关联跳转", "跳转第三方小程序"),
    ("wx.openEmbeddedMiniProgram", "关联跳转", "打开半屏小程序"),
    ("wx.openCustomerServiceChat", "在线客服", "拉起企业微信客服会话"),
    ("wx.openChannelsActivity", "关联跳转", "跳转视频号内容"),
    ("wx.openChannelsLive", "关联跳转", "打开视频号直播"),
    ("wx.onUserCaptureScreen", "行为监听", "监听用户截屏事件"),
    ("wx.setVisualEffectOnCapture", "截屏保护", "设置截屏/录屏防窥效果"),
    ("wx.getDeviceInfo", "设备信息", "读取设备品牌/型号/系统版本"),
    ("wx.getAppBaseInfo", "应用信息", "读取宿主基础信息"),
    ("wx.getNFCAdapter", "NFC 硬件", "访问 NFC 适配器"),
    ("wx.getHCEState", "NFC 硬件", "查询 NFC HCE 模拟卡状态"),
    ("wx.startHCE", "NFC 硬件", "启动 NFC HCE 服务"),
    ("wx.getLocalIPAddress", "网络信息（IP）", "获取局域网 IP 地址"),
    ("my.tradePay", "支付交易", "发起支付宝交易"),
    ("my.navigateToMiniProgram", "关联跳转", "跳转其他小程序"),
    # --- 云开发 / 统计分析 / 实时日志 ---
    ("wx.cloud.callFunction", "云函数调用", "调用微信云开发云函数"),
    ("wx.cloud.uploadFile", "云存储上传", "上传文件至微信云存储"),
    ("wx.cloud.database", "云数据库", "读写微信云开发数据库"),
    ("wx.reportAnalytics", "行为埋点", "上报自定义分析事件"),
    ("wx.reportEvent", "行为埋点", "上报微信分析事件"),
    ("wx.getRealtimeLogManager", "日志上报", "获取实时日志管理器"),
    # --- 国内小程序 SDK 封装 ---
    ("AMapWX", "位置信息（高德 SDK）", "调用高德小程序定位/地图 SDK"),
    ("QQMapWX", "位置信息（腾讯 SDK）", "调用腾讯位置服务小程序 SDK"),
    ("BMapWX", "位置信息（百度 SDK）", "调用百度地图小程序 SDK"),
    ("wx.uma", "行为埋点（友盟 SDK）", "调用友盟+小程序统计 SDK"),
]

# 高辨识度微信方法名：即使经 uni-app/Taro/Webpack 压缩为 e.xxx() 也可靠识别
_UNAMBIGUOUS_WX_METHODS = frozenset({
    "getFuzzyLocation", "chooseLocation", "choosePoi",
    "startLocationUpdate", "startLocationUpdateBackground",
    "getUserProfile", "getRealtimePhoneNumber", "chooseAvatar",
    "getClipboardData", "setClipboardData", "chooseMedia",
    "saveImageToPhotosAlbum", "saveVideoToPhotosAlbum", "chooseMessageFile",
    "getRecorderManager", "createCameraContext", "getConnectedWifi", "getWifiList",
    "startBluetoothDevicesDiscovery", "openBluetoothAdapter", "createBLEConnection",
    "getConnectedBluetoothDevices", "addPhoneContact", "chooseContact",
    "getWeRunData", "chooseAddress", "chooseInvoice", "chooseInvoiceTitle",
    "chooseLicensePlate", "addPhoneCalendar", "addPhoneRepeatCalendar",
    "startFacialRecognitionVerify", "startFacialRecognitionVerifyAndUploadVideo",
    "startSoterAuthentication", "checkIsSupportSoterAuthentication",
    "onAccelerometerChange", "startAccelerometer", "onGyroscopeChange", "startGyroscope",
    "onCompassChange", "onDeviceMotionChange", "onUserCaptureScreen",
    "setVisualEffectOnCapture", "getPrivacySetting", "onNeedPrivacyAuthorization",
    "requirePrivacyAuthorize", "openPrivacyContract", "requestOrderPayment",
    "requestPluginPayment", "requestMerchantTransfer", "navigateToMiniProgram",
    "openEmbeddedMiniProgram", "openCustomerServiceChat", "openChannelsActivity",
    "openChannelsLive", "getNFCAdapter", "getHCEState", "startHCE",
    "getLocalIPAddress", "createVKSession", "initFaceDetect",
    "getDeviceInfo", "getAppBaseInfo", "getAppAuthorizeSetting",
    "getAccountInfoSync", "getWindowInfo", "getSystemInfoAsync",
    "reportAnalytics", "getRealtimeLogManager",
})

# 短方法名：仅在直接 wx./uni./Taro./括号 调用，或带 options 对象 `{` 签名，或跨端框架包内识别
_SHORT_WX_METHODS = frozenset({
    "getLocation", "getUserInfo", "chooseImage", "chooseVideo", "scanCode",
    "startWifi", "connectWifi", "startRecord", "requestPayment",
    "getSystemInfo", "getSystemInfoSync", "faceDetect",
})

# 公开常见的官方/商业微信小程序插件（仅公开服务商信息，不含私有业务）
_KNOWN_WX_PLUGINS: Dict[str, Tuple[str, str]] = {
    "wx76a9a06e5b4e693e": ("腾讯位置服务选点插件", "地图定位"),
    "wx50b5593e81dd937a": ("腾讯位置服务路线规划插件", "地图定位"),
    "wx6aaf93c4435fa1c1": ("腾讯位置服务地铁图插件", "地图定位"),
    "wxa75efa648b60994b": ("腾讯视频插件", "音视频"),
    "wx069ba97219f66d99": ("微信同声传译插件", "语音识别"),
    "wx3e17776051baf153": ("腾讯云智能语音插件", "语音识别"),
    "wx2b03c6e691cd7370": ("微信小程序直播组件", "直播"),
    "wxf3f436ba9bd4be7b": ("微信支付发券插件", "支付营销"),
    "wxae5e29812005203f": ("网易七鱼客服插件", "在线客服"),
    "wx4ee21ba011b1f4e7": ("金山文档插件", "文档办公"),
    "wx1fe8d9a3cb067a75": ("验证码安全插件", "风控安全"),
    "wxb7c8f9ea9ceb4663": ("验证码安全插件", "风控安全"),
}

# 会把个人信息直接送到第三方的写法
_THIRD_PARTY_SIGNS = [
    ("umeng", "友盟统计"),
    ("jpush", "极光推送"),
    ("getui", "个推"),
    ("bugly", "腾讯 Bugly"),
    ("sensorsdata", "神策数据"),
    ("growingio", "GrowingIO"),
    ("gdt", "腾讯广点通"),
    ("bytedance", "字节跳动 SDK"),
    ("openadsdk", "穿山甲"),
    ("alipay", "支付宝"),
    ("tencent.com", "腾讯服务"),
    ("qcloud", "腾讯云"),
    ("aliyuncs", "阿里云"),
    ("amap", "高德地图"),
    ("baidu", "百度"),
    # 金融与主流小程序常见的中台/监控/客服/统计 SDK
    ("mpaas", "蚂蚁 mPaaS"),
    ("volcengine", "火山引擎"),
    ("anythink", "TopOn 聚合广告"),
    ("tradplus", "TradPlus 聚合广告"),
    ("inmobi", "InMobi 广告"),
    ("amap-wx", "高德地图小程序 SDK"),
    ("qqmap-wx-jssdk", "腾讯位置服务小程序 SDK"),
    ("bmap-wx", "百度地图小程序 SDK"),
    ("umtrack-wx", "友盟+小程序统计 SDK"),
    ("ald-stat", "阿拉丁小程序统计"),
    ("thinkingdata", "数数科技小程序 SDK"),
    ("shumei", "数美风控"),
    ("tongdun", "同盾风控"),
    ("sentry.io", "Sentry 异常监控"),
    ("sentry-miniapp", "Sentry 小程序监控"),
    ("_sentrypack_", "Sentry 异常监控分包"),
    ("necaptcha", "网易易盾验证码"),
    ("c.dun.163.com", "网易易盾风控"),
    ("netease.im", "网易云信 IM"),
    ("nim-web-sdk", "网易云信 IM SDK"),
    ("qiyukf", "网易七鱼在线客服"),
    ("cos-wx-sdk", "腾讯云对象存储 COS SDK"),
    ("tim-wx", "腾讯云即时通信 TIM SDK"),
    ("trtc-wx", "腾讯云实时音视频 TRTC SDK"),
    ("sr-sdk-wxapp", "腾讯有数统计 SDK"),
    ("zhls.qq.com", "腾讯有数统计"),
    ("mtj-wx-sdk", "百度统计小程序 SDK"),
    ("zhugeio", "诸葛 IO 统计 SDK"),
    ("tdweapp", "TalkingData 小程序统计"),
    ("meiqia", "美洽在线客服"),
    ("sobot", "智齿在线客服"),
    ("easemob", "环信即时通讯"),
    ("rongcloud", "融云即时通讯"),
]

# WXML open-type 敏感能力定义：(open_type_name, api_label, info_type, desc)
_WXML_OPEN_TYPES: List[Tuple[str, str, str, str]] = [
    ("getPhoneNumber", "open-type:getPhoneNumber", "手机号", "按钮获取加密手机号凭证"),
    ("getRealtimePhoneNumber", "open-type:getRealtimePhoneNumber", "手机号", "按钮实时验证获取手机号"),
    ("chooseAvatar", "open-type:chooseAvatar", "微信头像", "按钮选择用户头像"),
    ("contact", "open-type:contact", "在线客服", "按钮打开客服会话"),
    ("launchApp", "open-type:launchApp", "关联跳转", "按钮拉起外部原生 App"),
]

_WXML_SENSITIVE_TAGS = ("web-view", "camera", "live-pusher", "live-player", "ad", "ad-custom", "voip-room")
_WXML_TAG_RES = [
    (
        tag,
        re.compile(r"<" + re.escape(tag) + r"(?:[\s>/])|_n\(\s*['\"]" + re.escape(tag) + r"['\"]\s*\)"),
    )
    for tag in _WXML_SENSITIVE_TAGS
]
_OPEN_TYPE_PATTERNS = [
    (
        ot,
        api_lbl,
        info_t,
        desc,
        re.compile(
            r"(?:open-type|openType)['\"]?\s*[,:=]\s*['\"]" + re.escape(ot) + r"['\"]"
            r"|bind" + re.escape(ot.lower()),
            re.I,
        ),
    )
    for ot, api_lbl, info_t, desc in _WXML_OPEN_TYPES
]

# 隐私政策 / 协议类页面（用于判断「App 内能否找到政策」）
_POLICY_HINT = re.compile(r"隐私|协议|条款|privacy|agreement|policy", re.I)

_PRINTABLE = set(range(0x20, 0x7F))

# 微信 app.json requiredPrivateInfos 官方允许且仅适用于这 8 个位置/地址类接口
_WX_REQUIRED_PRIVATE_INFOS = frozenset({
    "getFuzzyLocation", "getLocation", "onLocationChange",
    "startLocationUpdate", "startLocationUpdateBackground",
    "chooseLocation", "choosePoi", "chooseAddress",
})

_PRIVACY_APIS = (
    "wx.getPrivacySetting",
    "wx.onNeedPrivacyAuthorization",
    "wx.requirePrivacyAuthorize",
    "wx.openPrivacyContract",
)


@dataclass
class WxFile:
    name: str
    offset: int
    size: int
    data: bytes = field(default=b"", repr=False)
    _text_cache: Optional[str] = field(default=None, init=False, repr=False)

    @property
    def text(self) -> str:
        if self._text_cache is None:
            try:
                self._text_cache = self.data.decode("utf-8", "replace")
            except Exception:
                self._text_cache = ""
        return self._text_cache


@dataclass
class WxPackage:
    files: List[WxFile] = field(default_factory=list)
    header: str = ""
    variant: str = "standard"
    encrypted: bool = False
    error: str = ""

    def names(self) -> List[str]:
        return [f.name for f in self.files]

    def by_suffix(self, *suffixes: str) -> List[WxFile]:
        return [f for f in self.files if f.name.endswith(suffixes)]

    def get(self, name: str) -> Optional[WxFile]:
        for f in self.files:
            if f.name == name:
                return f
        return None


def _safe(name: str) -> bool:
    if not name or "\x00" in name:
        return False
    normal = name.replace("\\", "/")
    if normal.startswith("/") or ".." in normal.split("/"):
        return False
    if re.match(r"^[A-Za-z]:", normal):
        return False
    return True


def _printable_ratio(blob: bytes) -> float:
    if not blob:
        return 0.0
    sample = blob[:4096]
    for trim in (0, 1, 2, 3):
        cut = sample[:len(sample) - trim] if trim else sample
        if not cut:
            break
        try:
            txt = cut.decode("utf-8")
            ok_chars = sum(1 for ch in txt if ch.isprintable() or ch in "\t\n\r")
            return ok_chars / max(1, len(txt))
        except UnicodeDecodeError:
            continue
    ok = sum(1 for b in sample if b in _PRINTABLE or b in (0x09, 0x0A, 0x0D))
    return ok / len(sample)


def _normalize_wx_name(name: str) -> str:
    """规范化 wxapkg 包内路径：去掉归档根前导 '/'，并继续拦截穿越/盘符/NUL。"""
    if not name or "\x00" in name:
        return ""
    normal = name.replace("\\", "/").lstrip("/")
    return normal if _safe(normal) else ""


def _parse_one(raw: bytes, variant: str) -> Optional[WxPackage]:
    """按指定变体解析，结构不对返回 None。"""
    header_len = {"standard": 14, "no_magic": 13, "extra4": 18}[variant]
    if len(raw) < header_len + 4:
        return None
    if variant == "standard":
        if raw[0] != 0xBE:
            return None
        base = 1
    elif variant == "no_magic":
        base = 0
    else:
        base = 4
        if raw[base] != 0xBE:
            return None
        base += 1

    try:
        _info1, _index_len, _body_len = struct.unpack_from(">III", raw, base)
        mark = raw[base + 12]
        if mark != WXAPKG_TAIL:
            return None
        count = struct.unpack_from(">I", raw, base + 13)[0]
    except (struct.error, IndexError):
        return None
    if count < 0 or count > MAX_FILES:
        return None

    MAX_TOTAL_EXTRACTED = 200 * 1024 * 1024
    total_extracted = 0
    pkg = WxPackage(header=raw[:header_len].hex(), variant=variant)
    pos = base + 17
    for _ in range(count):
        if pos + 4 > len(raw):
            pkg.error = "file table truncated"
            return pkg
        (name_len,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        if name_len <= 0 or name_len > 4096 or pos + name_len + 8 > len(raw):
            pkg.error = "bad file entry at %d" % pos
            return pkg
        name = raw[pos:pos + name_len].decode("utf-8", "replace")
        pos += name_len
        offset, size = struct.unpack_from(">II", raw, pos)
        pos += 8
        clean_name = _normalize_wx_name(name)
        if not clean_name:
            continue
        if size > MAX_ENTRY or offset + size > len(raw):
            continue
        if total_extracted + size > MAX_TOTAL_EXTRACTED:
            pkg.error = "extracted size limit exceeded"
            return pkg
        total_extracted += size
        pkg.files.append(WxFile(name=clean_name, offset=offset, size=size,
                                data=raw[offset:offset + size]))
    return pkg


def _sorted_js_files(pkg: WxPackage) -> List[WxFile]:
    """优先扫描核心打包 JS，防止分包或大量页面文件挤占扫描配额。"""
    def _rank(wf: WxFile) -> Tuple[int, str]:
        low = wf.name.lower()
        base = low.rsplit("/", 1)[-1]
        if base in _PRIORITY_JS_BASENAMES:
            return (0, low)
        if low.endswith("/app-service.js") or low.endswith("/page-frame.js"):
            return (1, low)
        return (2, low)
    return sorted(pkg.by_suffix(".js"), key=_rank)


def _collect_js_blob(pkg: WxPackage) -> str:
    parts: List[str] = []
    used = 0
    for f in _sorted_js_files(pkg)[:_MAX_JS_SCAN_FILES]:
        if used >= _MAX_JS_SCAN_BYTES:
            break
        t = f.text
        rem = _MAX_JS_SCAN_BYTES - used
        if len(t) > rem:
            t = t[:rem]
        parts.append(t)
        used += len(t)
    return "\n".join(parts)


_FRAMEWORK_BYTES_MAP = (
    (b"__uniconfig", "DCloud uni-app"),
    (b"@dcloudio", "DCloud uni-app"),
    (b"uni-app", "DCloud uni-app"),
    (b"@tarojs", "Taro"),
    (b"__taroappconfig", "Taro"),
    (b"mpvue", "mpvue"),
    (b"wepy", "WePY"),
    (b"kbone", "kbone"),
    (b"wx.cloud", "微信云开发 CloudBase"),
)
_THIRD_PARTY_BYTES_LIST = [(sign.encode("ascii"), sign, name) for sign, name in _THIRD_PARTY_SIGNS]
_WXML_PRECHECK_BYTES = (
    b"open-type", b"openType", b"opentype", b"bindget", b"bindchoose",
    b"bindcontact", b"bindlaunch", b"agreePrivacy", b"agreeprivacy",
    b"<web-view", b"<camera", b"<live-", b"<ad", b"<voip-", b"_n(",
)


def _detect_miniapp_frameworks_bytes(pkg: WxPackage, app_cfg: dict) -> List[str]:
    found: List[str] = []
    seen = set()
    budget = 4 * 1024 * 1024
    for f in _sorted_js_files(pkg)[:_MAX_JS_SCAN_FILES]:
        if budget <= 0 or not f.data:
            break
        low = f.data[:budget].lower()
        budget -= len(low)
        for kb, label in _FRAMEWORK_BYTES_MAP:
            if label not in seen and kb in low:
                seen.add(label)
                found.append(label)
    if str(app_cfg.get("renderer") or "").lower() == "skyline" and "微信 Skyline" not in seen:
        found.append("微信 Skyline")
    return found


def _scan_third_party_bytes(pkg: WxPackage) -> List[dict]:
    counts: Dict[str, int] = {}
    budget = _MAX_JS_SCAN_BYTES
    for f in _sorted_js_files(pkg)[:_MAX_JS_SCAN_FILES]:
        if budget <= 0 or not f.data:
            break
        low = f.data[:budget].lower()
        budget -= len(low)
        for sb, sign, _name in _THIRD_PARTY_BYTES_LIST:
            n = low.count(sb)
            if n:
                counts[sign] = counts.get(sign, 0) + n
    return [
        {"signature": sign, "name": name, "count": counts[sign]}
        for sign, name in _THIRD_PARTY_SIGNS
        if counts.get(sign)
    ]


def _detect_miniapp_frameworks(pkg: WxPackage, app_cfg: dict, js_blob: str = "") -> List[str]:
    if not js_blob:
        return _detect_miniapp_frameworks_bytes(pkg, app_cfg)
    found: List[str] = []
    low = js_blob.lower()
    if "__uniconfig" in low or "@dcloudio" in low or "uni-app" in low:
        found.append("DCloud uni-app")
    if "@tarojs" in low or "__taroappconfig" in low:
        found.append("Taro")
    if "mpvue" in low:
        found.append("mpvue")
    if "wepy" in low:
        found.append("WePY")
    if "kbone" in low:
        found.append("kbone")
    renderer = str(app_cfg.get("renderer") or "").lower()
    if renderer == "skyline":
        found.append("微信 Skyline")
    if "wx.cloud" in low:
        found.append("微信云开发 CloudBase")
    return found


def _detect_package_role_and_plugin(pkg: WxPackage, app_cfg: dict, js_blob: str = "") -> Tuple[str, dict, str]:
    """区分主小程序 / 小程序插件 / 小游戏，并提取插件元信息与内部 AppID。"""
    has_app_cfg = bool(app_cfg and (app_cfg.get("pages") or app_cfg.get("entryPagePath") or app_cfg.get("subPackages")))
    plugin_file = pkg.get("plugin.json")
    if plugin_file is None:
        for cand in pkg.files:
            if cand.name.endswith("/plugin.json"):
                plugin_file = cand
                break
    plugin_cfg: dict = {}
    if plugin_file is not None:
        try:
            obj = json.loads(plugin_file.text)
            if isinstance(obj, dict):
                plugin_cfg = {
                    "pages": obj.get("pages") if isinstance(obj.get("pages"), (dict, list)) else {},
                    "renderer": obj.get("renderer") if isinstance(obj.get("renderer"), (str, dict)) else "",
                    "componentFramework": obj.get("componentFramework") if isinstance(obj.get("componentFramework"), (str, dict)) else "",
                    "allExtendedComponents": bool(obj.get("allExtendedComponents")),
                }
        except Exception:
            plugin_cfg = {}

    inferred_id = str(app_cfg.get("appId") or "") if isinstance(app_cfg, dict) else ""
    if not inferred_id:
        sample_js = js_blob[:500000] if js_blob else _collect_js_blob(pkg)[:500000]
        m = _PLUGIN_DEFINE_RE.search(sample_js)
        if m:
            inferred_id = m.group(1).lower()

    if (plugin_file is not None or (inferred_id and "definePlugin(" in (js_blob[:500000] if js_blob else ""))) and not has_app_cfg:
        return "plugin", plugin_cfg, inferred_id
    if pkg.get("game.json") is not None or pkg.get("game.js") is not None:
        return "minigame", plugin_cfg, inferred_id
    return "miniapp", plugin_cfg, inferred_id


def _scan_wxml_capabilities(pkg: WxPackage) -> Tuple[List[dict], List[str], bool]:
    """扫描 WXML / 编译后 HTML / page-frame.js 中的 open-type 能力与敏感组件标签。"""
    targets = [
        f for f in pkg.files
        if f.name.endswith((".wxml", ".html"))
        or f.name.lower().rsplit("/", 1)[-1] in ("page-frame.js", "pageframe.js", "app-wxss.js", "webview.app.js", "app-service.js", "appservice.js")
    ][:1200]
    ot_counts: Dict[str, Tuple[str, str, int]] = {}
    comp_hits: Set[str] = set()
    has_agree = False
    budget = 24 * 1024 * 1024
    for wf in targets:
        if budget <= 0 or wf.size <= 0:
            continue
        raw_b = wf.data
        if len(raw_b) > budget:
            raw_b = raw_b[:budget]
        budget -= len(raw_b)
        # C 级 bytes 预筛：跳过不含任何 WXML 敏感能力的数 MB 静态页脚本
        if raw_b and not any(tok in raw_b for tok in _WXML_PRECHECK_BYTES):
            continue
        low_b = raw_b.lower()
        txt = wf.text
        if len(txt) > len(raw_b):
            txt = txt[:len(raw_b)]
        if not has_agree and b"agreeprivacyauthorization" in low_b:
            has_agree = True
        if b"open-type" in low_b or b"opentype" in low_b or b"bind" in low_b:
            for ot, api_lbl, info_t, desc, pat in _OPEN_TYPE_PATTERNS:
                if ot.lower().encode("ascii") not in low_b:
                    continue
                hits = len(pat.findall(txt))
                if hits:
                    if api_lbl in ot_counts:
                        ot_counts[api_lbl] = (info_t, desc, ot_counts[api_lbl][2] + hits)
                    else:
                        ot_counts[api_lbl] = (info_t, desc, hits)
        if b"<" in raw_b or b"_n(" in raw_b:
            for tag, tpat in _WXML_TAG_RES:
                if tag not in comp_hits and tag.encode("ascii") in low_b and tpat.search(txt):
                    comp_hits.add(tag)

    ot_caps = [
        {"api": api_lbl, "infoType": info_t, "desc": desc, "count": cnt, "declared": None}
        for api_lbl, (info_t, desc, cnt) in sorted(ot_counts.items())
    ]
    return ot_caps, sorted(comp_hits), has_agree


def _read_app_config(pkg: WxPackage) -> dict:
    """读 app-config.json / app.json：页面、分包、插件、后台模式、权限描述与 __usePrivacyCheck__。"""
    f = pkg.get("app-config.json") or pkg.get("app.json")
    if f is None:
        for cand in pkg.files:
            if cand.name.endswith("/app-config.json") or cand.name.endswith("/app.json"):
                f = cand
                break
    if f is None:
        return {}
    try:
        cfg = json.loads(f.text)
    except Exception:
        return {"_parseError": True}
    if not isinstance(cfg, dict):
        return {"_parseError": True}

    pages = cfg.get("pages")
    perm = cfg.get("permission")
    perm_dict = perm if isinstance(perm, dict) else {}
    perm_descs: List[dict] = []
    for scope, meta in perm_dict.items():
        desc = ""
        if isinstance(meta, dict):
            desc = str(meta.get("desc") or "").strip()
        elif isinstance(meta, str):
            desc = meta.strip()
        perm_descs.append({
            "scope": str(scope),
            "desc": desc,
            "vague": len(desc) < 4,
        })

    req_priv = cfg.get("requiredPrivateInfos")
    plugins = cfg.get("plugins")
    plugins_detail: List[dict] = []
    if isinstance(plugins, dict):
        for alias, meta in plugins.items():
            provider = ""
            ver = ""
            if isinstance(meta, dict):
                provider = str(meta.get("provider") or "").strip().lower()
                ver = str(meta.get("version") or "").strip()
            known = _KNOWN_WX_PLUGINS.get(provider)
            plugins_detail.append({
                "alias": str(alias),
                "provider": provider,
                "version": ver,
                "name": known[0] if known else "",
                "category": known[1] if known else "",
            })

    sub_raw = cfg.get("subPackages") if isinstance(cfg.get("subPackages"), list) else cfg.get("subpackages")
    use_priv = cfg.get("__usePrivacyCheck__")
    emb_list = cfg.get("embeddedAppIdList")
    nav_list = cfg.get("navigateToMiniProgramAppIdList")
    bg_modes = cfg.get("requiredBackgroundModes")
    renderer_raw = cfg.get("renderer")
    if isinstance(renderer_raw, dict):
        renderer_val = str(renderer_raw.get("default") or "")
    else:
        renderer_val = str(renderer_raw or "") if isinstance(renderer_raw, str) else ""
    cf_raw = cfg.get("componentFramework")
    if isinstance(cf_raw, dict):
        cf_val = str(cf_raw.get("default") or "")
    else:
        cf_val = str(cf_raw or "") if isinstance(cf_raw, str) else ""

    raw_app_id = ""
    for k in ("appId", "appid", "extAppid"):
        if isinstance(cfg.get(k), str) and _WXID_RE.match(cfg[k].strip()):
            raw_app_id = cfg[k].strip().lower()
            break
    if not raw_app_id and isinstance(cfg.get("accountInfo"), dict):
        ai_id = cfg["accountInfo"].get("appId")
        if isinstance(ai_id, str) and _WXID_RE.match(ai_id.strip()):
            raw_app_id = ai_id.strip().lower()

    out = {
        "pages": pages if isinstance(pages, list) else [],
        "entryPagePath": cfg.get("entryPagePath") if isinstance(cfg.get("entryPagePath"), str) else "",
        "tabBar": bool(cfg.get("tabBar")),
        "window": cfg.get("window") if isinstance(cfg.get("window"), dict) else {},
        "networkTimeout": cfg.get("networkTimeout") if isinstance(cfg.get("networkTimeout"), dict) else {},
        "permission": perm_dict,
        "permissionDescs": perm_descs,
        "requiredPrivateInfos": req_priv if isinstance(req_priv, list) else [],
        "plugins": list(plugins.keys()) if isinstance(plugins, dict) else [],
        "pluginsDetail": plugins_detail,
        "embeddedAppIdList": [str(x) for x in emb_list if isinstance(x, str) and x] if isinstance(emb_list, list) else [],
        "navigateToMiniProgramAppIdList": [str(x) for x in nav_list if isinstance(x, str) and x] if isinstance(nav_list, list) else [],
        "requiredBackgroundModes": [str(x) for x in bg_modes if isinstance(x, str) and x] if isinstance(bg_modes, list) else [],
        "renderer": renderer_val,
        "componentFramework": cf_val,
        "usePrivacyCheck": use_priv if isinstance(use_priv, bool) else None,
        "subPackages": [],
    }
    if raw_app_id:
        out["appId"] = raw_app_id
    if isinstance(sub_raw, list):
        for sub in sub_raw:
            if isinstance(sub, dict):
                sp = sub.get("pages")
                out["subPackages"].append({
                    "root": sub.get("root") if isinstance(sub.get("root"), str) else "",
                    "name": sub.get("name") if isinstance(sub.get("name"), str) else "",
                    "pages": sp if isinstance(sp, list) else [],
                })
    return out


_IDENT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$")
_DEFINE_MOD_RE = re.compile(r"""define\(\s*['"]([^'"]{2,180}\.js)['"]\s*,""")
_LIFECYCLE_RE = re.compile(r"(?<![A-Za-z0-9_$])(onLaunch|onLoad|onShow|onReady|created|attached|ready)(?![A-Za-z0-9_$])\s*(?::\s*function|\(|=)")
_CONSENT_GATE_RE = re.compile(
    r"(getPrivacySetting|requirePrivacyAuthorize|onNeedPrivacyAuthorization|agreePrivacy|privacyAgreed|hasAgree|isPrivacyAgreed)",
    re.I,
)
_SINK_RE = re.compile(
    r"(wx\.request|uploadFile|cloud\.callFunction|setStorageSync|setStorage|reportAnalytics|reportEvent|\.request\s*\()"
)
_LOC_TYPE_RE = re.compile(r"""type\s*:\s*['"]([A-Za-z0-9_-]{3,16})['"]""")
_HIGH_ACC_RE = re.compile(r"isHighAccuracy\s*:\s*(?:true|!0)", re.I)
_ALTITUDE_RE = re.compile(r"altitude\s*:\s*(?:true|!0)", re.I)
_PROFILE_DESC_RE = re.compile(r"""desc\s*:\s*['"]([^'"]{1,80})['"]""")
_JUMP_APPID_RE = re.compile(r"""(?:navigateToMiniProgram|openEmbeddedMiniProgram)\s*\(\s*\{[^}]{0,280}?appId\s*:\s*['"](wx[0-9a-fA-F]{16})['"]""")
_EXTRA_DATA_RE = re.compile(r"extraData\s*:\s*\{([^}]{0,240})\}")
_EXTRA_SENS_KEY_RE = re.compile(r"(phone|mobile|openid|unionid|token|session|idcard|certno|user_?id)", re.I)
_TMPL_ID_RE = re.compile(r"""['"][A-Za-z0-9_-]{25,60}['"]""")
_FORCED_SETTING_RE = re.compile(
    r"fail\s*:\s*(?:function\s*\([^)]*\)|[A-Za-z0-9_$,()\s]{0,24}=>)\s*\{[^}]{0,420}?(?:openSetting|showCancel\s*:\s*(?:!1|false))"
)
_STORAGE_CALL_RE = re.compile(r"""setStorage(?:Sync)?\s*\(\s*(?:\{\s*key\s*:\s*)?['"]([A-Za-z0-9_.:-]{2,48})['"]""")
_SENS_STORAGE_HIGH = ("session_key", "sessionkey", "password", "passwd", "paypwd", "idcard", "certno", "bankcard")
_SENS_STORAGE_MED = ("unionid", "openid", "phone", "mobile", "location")
_BRACKET_PREFIX_RE = re.compile(r"(?:wx|uni|Taro)\[\s*['\"]$")
_MY_BRACKET_PREFIX_RE = re.compile(r"my\[\s*['\"]$")

_SDK_MODULE_HINTS: List[Tuple[str, str]] = [
    ("sensorsdata", "神策数据"),
    ("qqmap", "腾讯位置服务"),
    ("amap", "高德地图"),
    ("bmap", "百度地图"),
    ("umtrack", "友盟统计"),
    ("umeng", "友盟统计"),
    ("ald-stat", "阿拉丁统计"),
    ("sentry", "Sentry 监控"),
    ("thinkingdata", "数数科技"),
    ("growingio", "GrowingIO"),
    ("zhuge", "诸葛 IO"),
    ("tim-wx", "腾讯云 TIM"),
    ("cos-wx", "腾讯云 COS"),
    ("trtc", "腾讯云 TRTC"),
    ("qiyukf", "网易七鱼客服"),
    ("necaptcha", "网易易盾"),
    ("shumei", "数美风控"),
    ("tongdun", "同盾风控"),
    ("tdweapp", "TalkingData"),
    ("mtj-wx", "百度统计"),
]

_VAGUE_PROFILE_DESCS = frozenset({
    "用于登录", "获取信息", "授权登录", "用户信息", "登录", "获取昵称", "完善信息", "完善资料", "用于展示",
})

_POLLING_SENSITIVE_APIS = frozenset({
    "wx.getLocation", "wx.getFuzzyLocation", "wx.onLocationChange",
    "wx.getClipboardData", "wx.getConnectedWifi", "wx.getWifiList",
    "wx.startBluetoothDevicesDiscovery", "wx.getBluetoothDevices",
    "wx.onAccelerometerChange", "wx.onGyroscopeChange", "wx.onDeviceMotionChange",
})

_MINIAPP_API_DEFAULT_RULES: Dict[str, List[str]] = {
    "wx.getLocation": ["5.7.7.1", "5.3.2.2"],
    "wx.getFuzzyLocation": ["5.7.7.1"],
    "wx.chooseLocation": ["5.7.7.1"],
    "wx.choosePoi": ["5.7.7.1"],
    "wx.startLocationUpdate": ["5.7.7.1", "5.3.2.2"],
    "wx.startLocationUpdateBackground": ["5.7.7.1", "5.3.2.2"],
    "wx.onLocationChange": ["5.7.7.1", "5.3.2.2"],
    "wx.getPhoneNumber": ["5.1.3.1"],
    "getPhoneNumber": ["5.1.3.1"],
    "wx.getUserProfile": ["5.1.3.1"],
    "wx.getUserInfo": ["5.1.3.1"],
    "wx.getClipboardData": ["5.5.1.8"],
    "wx.setClipboardData": ["5.5.1.8"],
    "wx.chooseImage": ["5.7.11.1"],
    "wx.chooseMedia": ["5.7.11.1", "5.7.9.1"],
    "wx.chooseVideo": ["5.7.11.1", "5.7.9.1"],
    "wx.saveImageToPhotosAlbum": ["5.7.11.1"],
    "wx.saveVideoToPhotosAlbum": ["5.7.11.1"],
    "wx.chooseMessageFile": ["5.7.12.1"],
    "wx.createCameraContext": ["5.7.9.1"],
    "wx.scanCode": ["5.7.9.1"],
    "wx.getRecorderManager": ["5.7.9.1"],
    "wx.startRecord": ["5.7.9.1"],
    "wx.addPhoneContact": ["5.7.6.1"],
    "wx.chooseContact": ["5.7.6.1"],
    "wx.addPhoneCalendar": ["5.7.1.1"],
    "wx.addPhoneRepeatCalendar": ["5.7.1.1"],
    "wx.onAccelerometerChange": ["5.7.10.1"],
    "wx.startAccelerometer": ["5.7.10.1"],
    "wx.onGyroscopeChange": ["5.7.10.1"],
    "wx.startGyroscope": ["5.7.10.1"],
    "wx.startFacialRecognitionVerify": ["5.7.8.1", "5.2.2.1"],
    "wx.startFacialRecognitionVerifyAndUploadVideo": ["5.7.8.1", "5.2.2.1"],
    "wx.startSoterAuthentication": ["5.7.8.1", "5.2.2.1"],
    "wx.initFaceDetect": ["5.7.8.1", "5.2.2.1"],
    "wx.navigateToMiniProgram": ["5.5.3.1"],
    "wx.openEmbeddedMiniProgram": ["5.5.3.1"],
    "wx.openCustomerServiceChat": ["5.1.3.1"],
    "wx.getConnectedWifi": ["5.7.3.1"],
    "wx.getWifiList": ["5.7.3.1"],
    "wx.startBluetoothDevicesDiscovery": ["5.7.3.1"],
    "wx.getDeviceInfo": ["5.7.3.1"],
    "wx.getSystemInfo": ["5.7.3.1"],
    "wx.getSystemInfoSync": ["5.7.3.1"],
}

_MINIAPP_INFRA_SKIP = frozenset({
    "wx.request", "wx.uploadFile", "wx.downloadFile", "wx.connectSocket",
    "wx.getStorageSync", "wx.getFileSystemManager", "wx.getNetworkType",
    "wx.getSetting", "wx.openSetting", "wx.getAccountInfoSync",
    "wx.getAppAuthorizeSetting", "wx.getWindowInfo", "wx.openPrivacyContract",
    "wx.getPrivacySetting", "wx.onNeedPrivacyAuthorization", "wx.requirePrivacyAuthorize",
})

# 预计算 API 查找表：(api, info, desc, search_tok, mode)
# mode: "exact" | "wx" | "my"
_COMPILED_API_SPECS: List[Tuple[str, str, str, str, str]] = []
for _api, _info, _desc in _API_PATTERNS:
    if _api == "getPhoneNumber":
        _COMPILED_API_SPECS.append((_api, _info, _desc, _api, "exact_no_dot"))
    elif _api.startswith("wx.") and "." not in _api[3:]:
        _COMPILED_API_SPECS.append((_api, _info, _desc, _api[3:], "wx"))
    elif _api.startswith("my."):
        _COMPILED_API_SPECS.append((_api, _info, _desc, _api[3:], "my"))
    else:
        _COMPILED_API_SPECS.append((_api, _info, _desc, _api, "exact"))


def _index_virtual_modules(txt: str) -> Tuple[List[int], List[str]]:
    offsets: List[int] = []
    names: List[str] = []
    if "define(" not in txt:
        return offsets, names
    for m in _DEFINE_MOD_RE.finditer(txt):
        offsets.append(m.start())
        names.append(m.group(1))
    return offsets, names


def _resolve_module_name(offsets: List[int], names: List[str], idx: int, fallback: str) -> str:
    if not offsets:
        return fallback
    pos = bisect.bisect_right(offsets, idx) - 1
    return names[pos] if pos >= 0 else fallback


def _classify_module_owner(mod_path: str) -> Tuple[str, str]:
    low = (mod_path or "").lower()
    for hint, label in _SDK_MODULE_HINTS:
        if hint in low:
            return ("sdk", label)
    if "miniprogram_npm/" in low or "node_modules/" in low:
        parts = low.replace("\\", "/").split("/")
        for key in ("miniprogram_npm", "node_modules"):
            if key in parts:
                i = parts.index(key)
                if i + 1 < len(parts):
                    pkg = parts[i + 1]
                    if pkg.startswith("@") and i + 2 < len(parts):
                        pkg = pkg + "/" + parts[i + 2]
                    return ("npm", pkg)
    return ("app", mod_path)


def _extract_arg_hints(api: str, tok: str, win_post: str) -> Tuple[List[str], str]:
    hints: List[str] = []
    vague_desc = ""
    head = win_post[:220]
    if tok in ("getLocation", "getFuzzyLocation", "startLocationUpdate", "startLocationUpdateBackground"):
        mt = _LOC_TYPE_RE.search(head[:140])
        if mt:
            hints.append("type=" + mt.group(1))
        if _HIGH_ACC_RE.search(head):
            hints.append("高精度GPS")
        if _ALTITUDE_RE.search(head):
            hints.append("海拔高度")
    elif tok in ("chooseImage", "chooseMedia", "chooseVideo"):
        if "camera" in head[:180]:
            hints.append("相机拍摄")
        if "album" in head[:180]:
            hints.append("相册选择")
        if tok == "chooseMedia" and "video" in head[:180]:
            hints.append("视频录制/选择")
    elif tok == "getUserProfile":
        md = _PROFILE_DESC_RE.search(head[:220])
        if md:
            dtxt = md.group(1).strip()
            hints.append("用途:" + dtxt)
            if len(dtxt) < 5 or dtxt in _VAGUE_PROFILE_DESCS:
                vague_desc = dtxt
    elif tok == "requestSubscribeMessage":
        tids = _TMPL_ID_RE.findall(head[:240])
        if tids:
            hints.append("模板数=%d" % len(tids))
    return hints, vague_desc


def _match_api_at(txt: str, n_len: int, idx: int, tok: str, mode: str, has_cross_fw: bool) -> bool:
    t_len = len(tok)
    end = idx + t_len
    if end < n_len and txt[end] in _IDENT_CHARS:
        return False
    if mode == "exact_no_dot":
        if idx > 0 and (txt[idx - 1] in _IDENT_CHARS or txt[idx - 1] == "."):
            return False
        return True
    if idx > 0 and txt[idx - 1] in _IDENT_CHARS:
        return False
    if mode == "exact":
        return True

    pre = txt[max(0, idx - 24):idx]
    if mode == "wx":
        if pre.endswith(("wx.", "uni.", "Taro.")):
            return True
        if pre.endswith(("'", '"')) and _BRACKET_PREFIX_RE.search(pre):
            return True
        if pre.endswith(".") and len(pre) >= 2 and pre[-2] in _IDENT_CHARS:
            post = txt[end:min(n_len, end + 16)].lstrip()
            if post.startswith("("):
                if tok in _UNAMBIGUOUS_WX_METHODS:
                    return True
                if tok in _SHORT_WX_METHODS and (has_cross_fw or post.startswith("({")):
                    return True
        return False
    if mode == "my":
        if pre.endswith("my."):
            return True
        if pre.endswith(("'", '"')) and _MY_BRACKET_PREFIX_RE.search(pre):
            return True
        return False
    return False


def _analyze_invocations(
    pkg: WxPackage,
    *,
    blob: str = "",
    app_cfg: Optional[dict] = None,
    frameworks: Optional[List[str]] = None,
) -> Tuple[List[dict], dict, List[dict]]:
    """高速 C 级子串预过滤扫描 + 虚拟模块归属 + 调用时机/参数语义/数据流向分析。"""
    cfg = app_cfg if app_cfg is not None else _read_app_config(pkg)
    has_cross_fw = bool(frameworks and any(
        fw in ("DCloud uni-app", "Taro", "mpvue", "WePY") for fw in frameworks
    ))
    entry_raw = str(cfg.get("entryPagePath") or "").strip().lstrip("/")
    pages_list = cfg.get("pages") if isinstance(cfg.get("pages"), list) else []
    first_page = str(pages_list[0]).strip().lstrip("/") if pages_list else ""
    entry_stems = {
        re.sub(r"\.(?:js|wxml|html)$", "", s)
        for s in (entry_raw, first_page, "app")
        if s
    }

    # 若外部测试直接传了 blob 字符串，封装成单虚拟文件复用同一套逻辑
    if blob and not pkg.files:
        files_to_scan = [WxFile(name="app-service.js", offset=0, size=len(blob), data=b"")]
        files_to_scan[0]._text_cache = blob
    else:
        files_to_scan = _sorted_js_files(pkg)[:_MAX_JS_SCAN_FILES]

    cap_stats: Dict[str, dict] = {}
    early_ungated: List[dict] = []
    early_seen: Set[Tuple[str, str, str]] = set()
    polling_calls: List[dict] = []
    polling_seen: Set[Tuple[str, str]] = set()
    forced_setting: List[dict] = []
    forced_seen: Set[str] = set()
    sens_storage: Dict[str, dict] = {}
    js_jumps: Dict[str, dict] = {}
    vague_prompts: List[dict] = []
    vague_seen: Set[Tuple[str, str]] = set()
    call_chains: List[dict] = []
    chain_seen: Set[str] = set()

    budget = _MAX_JS_SCAN_BYTES
    for wf in files_to_scan:
        if budget <= 0:
            break
        txt = wf.text
        if not txt:
            continue
        if len(txt) > budget:
            txt = txt[:budget]
        budget -= len(txt)
        n_len = len(txt)
        mod_offsets, mod_names = _index_virtual_modules(txt)

        # 行为风险 A：fail -> openSetting / showCancel:false 强索权
        if ("openSetting" in txt or "showCancel" in txt) and len(forced_setting) < 12:
            for fm in _FORCED_SETTING_RE.finditer(txt):
                mod_name = _resolve_module_name(mod_offsets, mod_names, fm.start(), wf.name)
                if mod_name in forced_seen:
                    continue
                ctx_pre = txt[max(0, fm.start() - 260):fm.start()]
                if any(k in ctx_pre for k in (
                    "authorize", "getLocation", "getFuzzyLocation", "chooseLocation",
                    "saveImageToPhotosAlbum", "saveVideoToPhotosAlbum", "getRecorderManager",
                    "createCameraContext", "addPhoneContact", "addPhoneCalendar", "startBluetoothDevicesDiscovery",
                )):
                    forced_seen.add(mod_name)
                    forced_setting.append({
                        "module": mod_name,
                        "pattern": "openSetting" if "openSetting" in fm.group(0) else "showCancel:false",
                    })
                    if len(forced_setting) >= 12:
                        break

        # 行为风险 B：敏感凭据/个人信息写入本地 setStorage
        if "setStorage" in txt and len(sens_storage) < 20:
            for sm in _STORAGE_CALL_RE.finditer(txt):
                kraw = sm.group(1)
                lowk = kraw.lower()
                level = ""
                cat = ""
                for kw in _SENS_STORAGE_HIGH:
                    if kw in lowk:
                        level, cat = "high", kw
                        break
                if not level:
                    for kw in _SENS_STORAGE_MED:
                        if kw in lowk:
                            level, cat = "medium", kw
                            break
                if not level:
                    continue
                mod_name = _resolve_module_name(mod_offsets, mod_names, sm.start(), wf.name)
                skey = f"{cat}:{kraw}"
                if skey not in sens_storage:
                    sens_storage[skey] = {
                        "key": kraw,
                        "category": cat,
                        "severity": level,
                        "module": mod_name,
                    }

        # 行为风险 C：JS 代码硬编码跳转第三方小程序（含 extraData 字段检查）
        if ("navigateToMiniProgram" in txt or "openEmbeddedMiniProgram" in txt) and len(js_jumps) < 25:
            for jm in _JUMP_APPID_RE.finditer(txt):
                target_id = jm.group(1).lower()
                if target_id in js_jumps:
                    continue
                mod_name = _resolve_module_name(mod_offsets, mod_names, jm.start(), wf.name)
                tail = txt[jm.end():min(n_len, jm.end() + 260)]
                edm = _EXTRA_DATA_RE.search(tail)
                sens_keys = sorted({m.group(1).lower() for m in _EXTRA_SENS_KEY_RE.finditer(edm.group(1))}) if edm else []
                js_jumps[target_id] = {
                    "appId": target_id,
                    "module": mod_name,
                    "hasExtraData": bool(edm),
                    "sensitiveExtraKeys": sens_keys[:6],
                }

        # 高速 C 级子串预过滤扫描 + 调用点上下文提取（比 Python 多分支 alternation re 快 2~9x）
        for api, info, desc, tok, mode in _COMPILED_API_SPECS:
            if tok not in txt:
                continue
            t_len = len(tok)
            pos = 0
            file_hits = 0
            detailed_sites = 0
            rec = cap_stats.get(api)
            while True:
                idx = txt.find(tok, pos)
                if idx < 0:
                    break
                pos = idx + t_len
                if not _match_api_at(txt, n_len, idx, tok, mode, has_cross_fw):
                    continue
                file_hits += 1
                if rec is None:
                    rec = {
                        "api": api, "infoType": info, "desc": desc,
                        "count": 0, "declared": _declared(api, pkg, cfg),
                        "_locs": [], "_loc_set": set(),
                        "_owners": set(), "_hooks": set(),
                        "_args": set(), "_sinks": set(),
                        "_ungated": 0, "_polling": 0,
                    }
                    cap_stats[api] = rec
                if detailed_sites >= 24 or len(rec["_locs"]) >= 12 and api in _MINIAPP_INFRA_SKIP:
                    continue
                detailed_sites += 1

                mod_name = _resolve_module_name(mod_offsets, mod_names, idx, wf.name)
                owner_kind, owner_lbl = _classify_module_owner(mod_name)
                if mod_name not in rec["_loc_set"] and len(rec["_locs"]) < 6:
                    rec["_loc_set"].add(mod_name)
                    rec["_locs"].append(mod_name)
                rec["_owners"].add("SDK:" + owner_lbl if owner_kind == "sdk" else ("NPM:" + owner_lbl if owner_kind == "npm" else "app"))

                if api in _MINIAPP_INFRA_SKIP:
                    continue

                win_pre = txt[max(0, idx - 320):idx]
                win_post = txt[pos:min(n_len, pos + 360)]
                mod_stem = re.sub(r"\.js$", "", mod_name.lstrip("/"))
                is_app_root = mod_stem == "app" or "App({" in win_pre[-220:]
                is_entry = is_app_root or (mod_stem in entry_stems)

                hooks_found = _LIFECYCLE_RE.findall(win_pre[-240:])
                hook_label = ""
                if hooks_found:
                    last_hk = hooks_found[-1]
                    hook_label = ("App." + last_hk) if (is_app_root and last_hk in ("onLaunch", "onShow")) else last_hk
                    rec["_hooks"].add(hook_label)

                has_gate = bool(_CONSENT_GATE_RE.search(win_pre) or _CONSENT_GATE_RE.search(win_post[:120]))
                in_polling = "setInterval" in win_pre[-220:]
                if in_polling:
                    rec["_polling"] += 1
                    if api in _POLLING_SENSITIVE_APIS and (mod_name, api) not in polling_seen and len(polling_calls) < 12:
                        polling_seen.add((mod_name, api))
                        polling_calls.append({"api": api, "module": mod_name, "infoType": info})

                if hook_label and is_entry and not has_gate:
                    rec["_ungated"] += 1
                    ek = (mod_name, hook_label, api)
                    if ek not in early_seen and len(early_ungated) < 18:
                        early_seen.add(ek)
                        early_ungated.append({
                            "api": api, "module": mod_name, "hook": hook_label,
                            "owner": ("SDK:" + owner_lbl if owner_kind == "sdk" else "app"),
                            "infoType": info,
                        })

                arg_hints, vague_desc = _extract_arg_hints(api, tok, win_post)
                for ah in arg_hints:
                    rec["_args"].add(ah)
                if vague_desc and (mod_name, vague_desc) not in vague_seen and len(vague_prompts) < 10:
                    vague_seen.add((mod_name, vague_desc))
                    vague_prompts.append({"api": api, "module": mod_name, "desc": vague_desc})

                sinks_found: List[str] = []
                for sm_k in _SINK_RE.findall(win_post[:300]):
                    norm_s = "wx.request" if sm_k == ".request(" else sm_k
                    if norm_s not in sinks_found:
                        sinks_found.append(norm_s)
                    rec["_sinks"].add(norm_s)

                # 生成可供 Word/Excel/AI 复用的结构化调用链
                if (hook_label or arg_hints or sinks_found or owner_kind == "sdk") and len(call_chains) < 35:
                    sig_arg = ("(" + ", ".join(arg_hints[:2]) + ")") if arg_hints else ""
                    hook_part = (" @" + hook_label) if hook_label else ""
                    sink_part = (" -> " + "/".join(sinks_found[:2])) if sinks_found else ""
                    chain_str = f"{mod_name}{hook_part} -> {api}{sig_arg}{sink_part}"
                    if chain_str not in chain_seen:
                        chain_seen.add(chain_str)
                        call_chains.append({
                            "owner": ("SDK:" + owner_lbl if owner_kind == "sdk" else ("NPM:" + owner_lbl if owner_kind == "npm" else "app")),
                            "chain": chain_str,
                            "api": api,
                            "label": desc,
                            "info": info,
                            "rules": list(_MINIAPP_API_DEFAULT_RULES.get(api, ["5.1.3.6"])),
                        })

            if file_hits and rec is not None:
                rec["count"] += file_hits

    capabilities: List[dict] = []
    for rec in cap_stats.values():
        item: dict = {
            "api": rec["api"],
            "infoType": rec["infoType"],
            "desc": rec["desc"],
            "count": rec["count"],
            "declared": rec["declared"],
        }
        if rec["_locs"]:
            item["locations"] = rec["_locs"]
        if rec["_owners"]:
            item["owners"] = sorted(rec["_owners"])[:5]
        if rec["_hooks"]:
            item["lifecycleHooks"] = sorted(rec["_hooks"])[:6]
        if rec["_args"]:
            item["argHints"] = sorted(rec["_args"])[:6]
        if rec["_sinks"]:
            item["dataSinks"] = sorted(rec["_sinks"])[:5]
        if rec["_ungated"]:
            item["ungatedEarly"] = rec["_ungated"]
        if rec["_polling"]:
            item["inPolling"] = rec["_polling"]
        capabilities.append(item)
    capabilities.sort(key=lambda c: -c.get("count", 0))

    risks = {
        "earlyUngatedCalls": early_ungated,
        "pollingCalls": polling_calls,
        "forcedOpenSetting": forced_setting,
        "sensitiveStorageKeys": list(sens_storage.values()),
        "jsJumpTargets": list(js_jumps.values()),
        "vagueAuthPrompts": vague_prompts,
    }
    return capabilities, risks, call_chains


def _scan_apis(pkg: WxPackage, blob: str = "", app_cfg: Optional[dict] = None,
               frameworks: Optional[List[str]] = None) -> List[dict]:
    """兼容旧调用签名：返回增强后的隐私 API 能力清单。"""
    caps, _risks, _chains = _analyze_invocations(
        pkg, blob=blob, app_cfg=app_cfg, frameworks=frameworks,
    )
    return caps


def _declared(api: str, pkg: WxPackage, cfg: Optional[dict] = None) -> Optional[bool]:
    if not api.startswith("wx."):
        return None
    short = api[3:]
    if short not in _WX_REQUIRED_PRIVATE_INFOS:
        return None
    if cfg is None:
        cfg = _read_app_config(pkg)
    if not cfg or cfg.get("_parseError"):
        return None
    req = {str(x) for x in (cfg.get("requiredPrivateInfos") or [])}
    return short in req


def _scan_third_party(pkg: WxPackage, blob: str = "") -> List[dict]:
    low = blob.lower() if blob else _collect_js_blob(pkg).lower()
    if not low:
        return []
    out = []
    for sign, name in _THIRD_PARTY_SIGNS:
        n = low.count(sign)
        if n:
            out.append({"signature": sign, "name": name, "count": n})
    return out


def _scan_privacy_config(pkg: WxPackage, cfg: dict, caps: List[dict], extra_agree: bool = False) -> dict:
    """核查微信小程序隐私弹窗合规配置（__usePrivacyCheck__、privacy.json、同意按钮与隐私 API）。"""
    has_privacy_json = any(
        f.name == "privacy.json" or f.name.endswith("/privacy.json")
        for f in pkg.files
    )
    if not has_privacy_json:
        ext_f = pkg.get("ext.json")
        if ext_f is not None:
            try:
                ext_obj = json.loads(ext_f.text)
                if isinstance(ext_obj, dict) and any("privacy" in str(k).lower() for k in ext_obj):
                    has_privacy_json = True
            except Exception:
                pass
    has_agree = bool(extra_agree)
    if not has_agree:
        for f in pkg.by_suffix(".wxml", ".html", ".js", ".wxs")[:800]:
            txt = f.text.lower()
            if "agreeprivacyauthorization" in txt or "bindagreeprivacyauthorization" in txt:
                has_agree = True
                break
    found_apis = sorted({
        str(c.get("api"))
        for c in (caps or [])
        if str(c.get("api") or "") in _PRIVACY_APIS
    })
    return {
        "usePrivacyCheck": cfg.get("usePrivacyCheck") if isinstance(cfg, dict) else None,
        "hasPrivacyJson": has_privacy_json,
        "hasAgreeButton": has_agree,
        "privacyApis": found_apis,
    }


def _scan_endpoints(pkg: WxPackage) -> dict:
    texts = [f.text for f in pkg.by_suffix(".js", ".json")[:800] if f.size]
    return endpoints_mod.extract_endpoints(texts)


def _scan_policy_pages(pkg: WxPackage) -> List[str]:
    hits = []
    for f in pkg.files:
        if not f.name.endswith((".wxml", ".html", ".js", ".json")):
            continue
        if _POLICY_HINT.search(f.name):
            hits.append(f.name)
            continue
        if f.size and _POLICY_HINT.search(f.text[:2000]):
            hits.append(f.name)
        if len(hits) >= 40:
            break
    return hits


def parse_wxapkg(data, wxid: str = "") -> dict:
    """解析一个 wxapkg（支持标准/变体头部、PC/Mac V1MMWX 离线解密、编译后 WXML 与插件识别）。"""
    from .limits import MAX_FILE_SIZE, check_size
    if hasattr(data, "read"):
        raw = data.read(MAX_FILE_SIZE + 1)
    else:
        raw = bytes(data or b"")
    orig_size = len(raw)
    check_size(orig_size)

    decrypted = False
    encryption_type = ""
    used_wxid = str(wxid or "").strip()
    if raw[:6] == V1MMWX_MAGIC:
        encryption_type = "V1MMWX"
        if not used_wxid:
            return {
                "format": "wxapkg",
                "size": orig_size,
                "appSize": _human_size(orig_size),
                "files": [],
                "fileCount": 0,
                "header": raw[:16].hex(),
                "variant": "v1mmwx",
                "encrypted": True,
                "decrypted": False,
                "encryptionType": "V1MMWX",
                "error": "检测到 PC/macOS 微信 V1MMWX 加密小程序包，请填写小程序 AppID（wx...）后重新离线解密解析",
            }
        try:
            raw = decrypt_v1mmwx(raw, used_wxid)
            decrypted = True
        except Exception as exc:
            return {
                "format": "wxapkg",
                "size": orig_size,
                "appSize": _human_size(orig_size),
                "files": [],
                "fileCount": 0,
                "header": raw[:16].hex(),
                "variant": "v1mmwx",
                "encrypted": True,
                "decrypted": False,
                "encryptionType": "V1MMWX",
                "error": "V1MMWX 离线解密失败：%s" % str(exc)[:160],
            }

    pkg: Optional[WxPackage] = None
    for variant in ("standard", "extra4", "no_magic"):
        pkg = _parse_one(raw, variant)
        if pkg is not None and not pkg.error:
            break
        if pkg is not None and pkg.error:
            break
    if pkg is None:
        if decrypted:
            return {
                "format": "wxapkg",
                "size": orig_size,
                "appSize": _human_size(orig_size),
                "files": [],
                "fileCount": 0,
                "header": raw[:16].hex(),
                "variant": "v1mmwx",
                "encrypted": True,
                "decrypted": False,
                "encryptionType": "V1MMWX",
                "error": "V1MMWX 解密后包头校验失败，请确认小程序 AppID（%s）是否与该包匹配" % used_wxid[:32],
            }
        return {
            "format": "wxapkg",
            "size": orig_size,
            "appSize": _human_size(orig_size),
            "files": [],
            "header": raw[:16].hex(),
            "error": "unrecognised wxapkg layout",
            "variant": "",
        }

    js_like = [f for f in pkg.files if f.name.endswith((".js", ".json", ".wxml", ".html"))]
    ratio = 0.0
    if js_like:
        ratio = sum(_printable_ratio(f.data) for f in js_like[:20]) / min(len(js_like), 20)
    pkg.encrypted = bool(js_like) and ratio < 0.55

    app_cfg = _read_app_config(pkg)
    mini_fws = _detect_miniapp_frameworks_bytes(pkg, app_cfg)
    # 仅在需要探测插件 definePlugin 时截取少量 JS 头部，不再拷贝拼接 48MB js_blob
    sample_js = ""
    for _jf in _sorted_js_files(pkg)[:3]:
        sample_js += _jf.text[:200000]
        if len(sample_js) >= 500000:
            break
    role, plugin_cfg, inferred_id = _detect_package_role_and_plugin(pkg, app_cfg, sample_js)
    caps, mini_risks, call_chains = _analyze_invocations(pkg, app_cfg=app_cfg, frameworks=mini_fws)
    ot_caps, wxml_comps, ot_has_agree = _scan_wxml_capabilities(pkg)
    if ot_caps:
        existing_apis = {c.get("api") for c in caps}
        for oc in ot_caps:
            if oc["api"] not in existing_apis:
                caps.append(oc)
    eps = _scan_endpoints(pkg)
    try:
        from .policy_scan import _Acc as _PolAcc, finalize_policy_acc as _fin_pol
        _pacc = _PolAcc()
        _pscanned = []
        _pbudget = 24 * 1024 * 1024
        for _pf in pkg.files:
            if _pbudget <= 0:
                break
            if not _pf.name.endswith((".js", ".json", ".wxml", ".html", ".txt", ".wxs")):
                continue
            _pscanned.append(_pf.name)
            _pb = _pf.data[:_pbudget]
            _pbudget -= len(_pb)
            _pacc.feed(_pb)
            _pacc.feed(b"\n")
        _pacc.flush()
        policy_entry = _fin_pol(_pacc, scanned=_pscanned, skipped="")
    except Exception as exc:
        policy_entry = {"hasEntry": False, "error": str(exc)[:200]}

    out: Dict[str, Any] = {
        "format": "wxapkg",
        "size": orig_size,
        "appSize": _human_size(orig_size),
        "header": pkg.header,
        "variant": pkg.variant,
        "encrypted": pkg.encrypted,
        "decrypted": decrypted,
        "encryptionType": encryption_type,
        "error": pkg.error,
        "packageRole": role,
        "fileCount": len(pkg.files),
        "files": [{"name": f.name, "size": f.size} for f in pkg.files[:2000]],
        "appConfig": app_cfg,
        "privacyConfig": _scan_privacy_config(pkg, app_cfg, caps, extra_agree=ot_has_agree),
        "capabilities": caps,
        "miniappRisks": mini_risks,
        "callChains": call_chains,
        "wxmlComponents": wxml_comps,
        "miniappFrameworks": mini_fws,
        "thirdParty": _scan_third_party_bytes(pkg),
        "policyPages": _scan_policy_pages(pkg),
        "policyEntry": policy_entry,
        "endpoints": eps,
    }
    if plugin_cfg:
        out["pluginConfig"] = plugin_cfg
    final_app_id = (used_wxid.lower() if decrypted and used_wxid else "") or inferred_id
    if final_app_id:
        out["appId"] = final_app_id

    try:
        from . import judge as _judge_mod
        from .features import detect_packer_and_frameworks, extract_business_features
        detected_sdks = _judge_mod._detect_sdks(out, "miniapp")  # noqa: SLF001
        out["packer"] = detect_packer_and_frameworks(out, "miniapp", detected_sdks=detected_sdks)
        out["features"] = extract_business_features(out, "miniapp", detected_sdks=detected_sdks)
    except Exception:
        out["packer"] = {"packed": False, "packers": [], "frameworks": list(mini_fws), "crossPlatformApis": [], "warning": ""}
        out["features"] = []
    return out


def parse_multi(packages: Sequence[bytes], wxid: str = "", part_names: Optional[Sequence[str]] = None) -> dict:
    """主包 + 分包一起解析，完整合并配置、能力、组件、框架、插件、隐私配置与网络端点。"""
    parts = [parse_wxapkg(p, wxid=wxid) for p in packages]
    if not parts:
        return {"format": "wxapkg", "files": [], "parts": 0}
    if len(parts) == 1:
        res = parts[0]
        res["parts"] = 1
        if part_names:
            res["partNames"] = [str(part_names[0])]
        return res

    caps: Dict[str, dict] = {}
    third: Dict[str, dict] = {}
    pages: List[str] = []
    files: List[dict] = []
    wxml_comps: Set[str] = set()
    mini_fws: Set[str] = set()
    priv_apis: Set[str] = set()
    has_priv_json = False
    has_agree = False
    ep_parts: List[dict] = []
    total_size = 0
    any_decrypted = False
    enc_type = ""
    errors: List[str] = []
    roles: Set[str] = set()
    app_id = ""
    has_policy_entry = False
    policy_entry_sample: Optional[dict] = None
    plugin_cfg: dict = {}
    m_early: List[dict] = []
    m_early_seen: Set[Tuple[str, str, str]] = set()
    m_poll: List[dict] = []
    m_poll_seen: Set[Tuple[str, str]] = set()
    m_forced: List[dict] = []
    m_forced_seen: Set[str] = set()
    m_storage: Dict[str, dict] = {}
    m_jumps: Dict[str, dict] = {}
    m_vague: List[dict] = []
    m_vague_seen: Set[Tuple[str, str]] = set()
    m_chains: List[dict] = []
    m_chains_seen: Set[str] = set()

    for p in parts:
        total_size += int(p.get("size") or 0)
        if p.get("decrypted"):
            any_decrypted = True
        if not enc_type and p.get("encryptionType"):
            enc_type = str(p["encryptionType"])
        if p.get("error"):
            errors.append(str(p["error"]))
        if p.get("packageRole"):
            roles.add(str(p["packageRole"]))
        if not app_id and p.get("appId"):
            app_id = str(p["appId"])
        if not plugin_cfg and isinstance(p.get("pluginConfig"), dict):
            plugin_cfg = p["pluginConfig"]
        pe = p.get("policyEntry")
        if isinstance(pe, dict):
            if pe.get("hasEntry"):
                has_policy_entry = True
                if policy_entry_sample is None or not policy_entry_sample.get("hasEntry"):
                    policy_entry_sample = pe
            elif policy_entry_sample is None:
                policy_entry_sample = pe

        files.extend(p.get("files") or [])
        for c in p.get("capabilities") or []:
            key = c.get("api", "")
            if key in caps:
                dst = caps[key]
                dst["count"] += c.get("count", 0)
                for fld, lim in (("locations", 6), ("owners", 5), ("lifecycleHooks", 6), ("argHints", 6), ("dataSinks", 5)):
                    vals = list(dst.get(fld) or [])
                    for v in (c.get(fld) or []):
                        if v not in vals and len(vals) < lim:
                            vals.append(v)
                    if vals:
                        dst[fld] = vals
                if c.get("ungatedEarly"):
                    dst["ungatedEarly"] = int(dst.get("ungatedEarly") or 0) + int(c["ungatedEarly"])
                if c.get("inPolling"):
                    dst["inPolling"] = int(dst.get("inPolling") or 0) + int(c["inPolling"])
            else:
                caps[key] = dict(c)
        pr = p.get("miniappRisks")
        if isinstance(pr, dict):
            for it in pr.get("earlyUngatedCalls") or []:
                ek = (str(it.get("module")), str(it.get("hook")), str(it.get("api")))
                if ek not in m_early_seen and len(m_early) < 25:
                    m_early_seen.add(ek)
                    m_early.append(dict(it))
            for it in pr.get("pollingCalls") or []:
                pk = (str(it.get("module")), str(it.get("api")))
                if pk not in m_poll_seen and len(m_poll) < 16:
                    m_poll_seen.add(pk)
                    m_poll.append(dict(it))
            for it in pr.get("forcedOpenSetting") or []:
                fk = str(it.get("module"))
                if fk not in m_forced_seen and len(m_forced) < 16:
                    m_forced_seen.add(fk)
                    m_forced.append(dict(it))
            for it in pr.get("sensitiveStorageKeys") or []:
                sk = f"{it.get('category')}:{it.get('key')}"
                if sk not in m_storage and len(m_storage) < 25:
                    m_storage[sk] = dict(it)
            for it in pr.get("jsJumpTargets") or []:
                jk = str(it.get("appId") or "")
                if jk and jk not in m_jumps and len(m_jumps) < 30:
                    m_jumps[jk] = dict(it)
            for it in pr.get("vagueAuthPrompts") or []:
                vk = (str(it.get("module")), str(it.get("desc")))
                if vk not in m_vague_seen and len(m_vague) < 12:
                    m_vague_seen.add(vk)
                    m_vague.append(dict(it))
        for ch in p.get("callChains") or []:
            cs = str(ch.get("chain") or "")
            if cs and cs not in m_chains_seen and len(m_chains) < 40:
                m_chains_seen.add(cs)
                m_chains.append(dict(ch))
        for t in p.get("thirdParty") or []:
            key = t.get("signature", "")
            if key in third:
                third[key]["count"] += t.get("count", 0)
            else:
                third[key] = dict(t)
        pages.extend(p.get("policyPages") or [])
        wxml_comps.update(str(x) for x in (p.get("wxmlComponents") or []) if x)
        mini_fws.update(str(x) for x in (p.get("miniappFrameworks") or []) if x)
        pc = p.get("privacyConfig")
        if isinstance(pc, dict):
            has_priv_json = has_priv_json or bool(pc.get("hasPrivacyJson"))
            has_agree = has_agree or bool(pc.get("hasAgreeButton"))
            priv_apis.update(str(a) for a in (pc.get("privacyApis") or []) if a)
        if isinstance(p.get("endpoints"), dict):
            ep_parts.append(p["endpoints"])

    merged_cfg = (
        next(
            (p.get("appConfig") for p in parts
             if isinstance(p.get("appConfig"), dict) and p["appConfig"] and not p["appConfig"].get("_parseError")),
            None,
        )
        or (parts[0].get("appConfig") or {})
    )
    merged_caps = sorted(caps.values(), key=lambda c: -c.get("count", 0))
    dummy_pkg = WxPackage()
    for c in merged_caps:
        if c.get("api"):
            c["declared"] = _declared(c["api"], dummy_pkg, merged_cfg)
    merged_priv = {
        "usePrivacyCheck": merged_cfg.get("usePrivacyCheck") if isinstance(merged_cfg, dict) else None,
        "hasPrivacyJson": has_priv_json,
        "hasAgreeButton": has_agree,
        "privacyApis": sorted(priv_apis),
    }

    if "miniapp" in roles:
        final_role = "miniapp"
    elif "minigame" in roles:
        final_role = "minigame"
    elif "plugin" in roles:
        final_role = "plugin"
    else:
        final_role = "miniapp"

    ok_parts = sum(1 for p in parts if not p.get("error"))
    out: Dict[str, Any] = {
        "format": "wxapkg",
        "size": total_size,
        "appSize": _human_size(total_size),
        "parts": len(parts),
        "partsOk": ok_parts,
        "encrypted": any(p.get("encrypted") for p in parts) and ok_parts == 0,
        "decrypted": any_decrypted,
        "encryptionType": enc_type,
        "error": errors[0] if (ok_parts == 0 and errors) else "",
        "partErrors": errors,
        "packageRole": final_role,
        "fileCount": len(files),
        "files": files[:2000],
        "appConfig": merged_cfg,
        "capabilities": merged_caps,
        "miniappRisks": {
            "earlyUngatedCalls": m_early,
            "pollingCalls": m_poll,
            "forcedOpenSetting": m_forced,
            "sensitiveStorageKeys": list(m_storage.values()),
            "jsJumpTargets": list(m_jumps.values()),
            "vagueAuthPrompts": m_vague,
        },
        "callChains": m_chains,
        "wxmlComponents": sorted(wxml_comps),
        "miniappFrameworks": sorted(mini_fws),
        "thirdParty": sorted(third.values(), key=lambda c: -c.get("count", 0)),
        "policyPages": sorted(set(pages)),
        "privacyConfig": merged_priv,
        "policyEntry": policy_entry_sample or {"hasEntry": has_policy_entry},
        "endpoints": endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }
    if part_names:
        out["partNames"] = [str(x) for x in part_names]
    if plugin_cfg:
        out["pluginConfig"] = plugin_cfg
    if app_id:
        out["appId"] = app_id

    try:
        from . import judge as _judge_mod
        from .features import detect_packer_and_frameworks, extract_business_features
        detected_sdks = _judge_mod._detect_sdks(out, "miniapp")  # noqa: SLF001
        out["packer"] = detect_packer_and_frameworks(out, "miniapp", detected_sdks=detected_sdks)
        out["features"] = extract_business_features(out, "miniapp", detected_sdks=detected_sdks)
    except Exception:
        out["packer"] = {"packed": False, "packers": [], "frameworks": sorted(mini_fws), "crossPlatformApis": [], "warning": ""}
        out["features"] = []
    return out


__all__ = [
    "parse_wxapkg", "parse_multi", "decrypt_v1mmwx", "extract_wxid_from_hint",
    "WxPackage", "WxFile", "_API_PATTERNS", "_THIRD_PARTY_SIGNS",
]
