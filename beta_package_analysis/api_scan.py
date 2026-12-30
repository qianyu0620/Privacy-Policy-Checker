"""包内敏感 API 引用痕迹扫描。

为什么需要这一层
----------------
只看 Manifest 的权限声明，只能回答「App 声称能拿什么」。而 `getDeviceId`、
`getInstalledPackages`、`getPrimaryClip` 这些方法名如果出现在包里的字符串
常量池中，说明**代码里确实有调用它的地方**——这比权限声明强得多：
很多 App 会申请一堆权限但从不调用，也有很多不申请权限却通过反射/系统服务绕过。

它仍然不等于「真的采集了」。字符串常量存在只证明「这个名称被引用过」，
不证明执行路径可达、不证明运行时被触发、更不证明采到的数据被上传。
所以本模块只产「需实测」级别的线索，不产结论。

匹配口径
--------
DEX 的字符串常量池与类名池共用同一片 string data 段，方法名以 MUTF-8 明文
存放，所以直接在字节流上搜 ASCII 片段即可，不必解析 string_ids（那要处理
混淆、多 dex、奇偶版本，成本高且收益为零）。

误报控制
--------
表中的 marker 全部是**专指的方法名或类名**，不放 `getIdentifier`、`load`、
`query` 这类泛词——泛词会命中半个包，等于给每份报告加一堆噪音。
`getDeviceId` 这种如果被混淆改名就搜不到，那就搜不到——宁可漏报，不制造冤案。
"""
from __future__ import annotations

import zipfile
from typing import Dict, Iterable, List, Optional

from .limits import ZIP_ERRORS
from .safety import safe_name

# (marker, 人话标签, 涉及的信息, 规则号, 方向)
# 方向只有两种：需实测（多数）/ 倾向不符合（本身即违规形态，如隐藏 API 绕过）。
MARKERS: List[tuple] = [
    # --- 设备标识（5.7.3.1）---
    ("getDeviceId", "读取 IMEI/MEID", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getImei", "读取 IMEI", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getMeid", "读取 MEID", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getSubscriberId", "读取 IMSI", "SIM 卡用户标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getSimSerialNumber", "读取 ICCID", "SIM 卡序列号", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getLine1Number", "读取本机号码", "手机号", ["5.7.3.1"], "需实测"),
    ("getMacAddress", "读取 WiFi MAC", "设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getBSSID", "读取 WiFi BSSID", "所在 WiFi 的唯一标识（可定位）", ["5.7.7.1", "5.7.3.1"], "需实测"),
    ("getSSID", "读取 WiFi 名称", "所在 WiFi 名称（可定位）", ["5.7.7.1"], "需实测"),
    ("getOAID", "读取 OAID", "可重置的设备标识（合规首选）", ["5.8.7.1"], "需实测"),
    ("getAdvertisingId", "读取广告标识", "广告标识（可重置）", ["5.8.7.1"], "需实测"),
    ("ANDROID_ID", "读取 ANDROID_ID", "设备标识", ["5.7.3.1"], "需实测"),
    # --- 应用列表（5.7.2.1）---
    ("getInstalledPackages", "读取已安装应用列表", "设备上的应用清单", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("getInstalledApplications", "读取已安装应用列表", "设备上的应用清单", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("getRunningAppProcesses", "读取运行中进程", "正在运行的应用", ["5.7.2.1"], "需实测"),
    ("getRunningTasks", "读取运行中任务", "正在运行的界面", ["5.7.2.1"], "需实测"),
    ("queryUsageStats", "读取应用使用时长", "各应用使用行为", ["5.7.2.1", "5.2.1.4"], "需实测"),
    # --- 剪贴板与存储（5.5.1.8）---
    ("getPrimaryClip", "读取剪贴板", "剪贴板内容（常含口令/卡号）", ["5.5.1.8", "5.5.1.3"], "需实测"),
    ("setPrimaryClip", "写入剪贴板", "可修改剪贴板内容", ["5.5.1.8"], "需实测"),
    # --- 联系人与短信（5.7.6.1 / 5.7.4.1）---
    ("ContactsContract", "查询联系人", "通讯录", ["5.7.6.1", "5.3.1.1"], "需实测"),
    ("content://com.android.contacts", "查询联系人", "通讯录", ["5.7.6.1"], "需实测"),
    ("SmsManager", "发送短信", "短信能力", ["5.7.4.1"], "需实测"),
    ("sendTextMessage", "发送短信", "短信能力与资费", ["5.7.4.1"], "需实测"),
    ("content://sms", "读取短信库", "全部短信（含验证码/银行通知）", ["5.7.4.1"], "需实测"),
    ("CallLog", "读取通话记录", "通话记录", ["5.7.5.1"], "需实测"),
    # --- 位置（5.7.7.1）---
    ("getLastKnownLocation", "读取最后位置", "经纬度", ["5.7.7.1", "5.3.3.2"], "需实测"),
    ("requestLocationUpdates", "持续请求定位", "持续位置轨迹", ["5.7.7.1", "5.3.2.1", "5.3.2.2"], "需实测"),
    ("getCellLocation", "读取基站定位", "基站位置", ["5.7.7.1"], "需实测"),
    ("getAllCellInfo", "读取全部基站", "基站列表（可精准定位）", ["5.7.7.1", "5.2.1.4"], "需实测"),
    # --- 相册/文件/日历/传感器（5.7.11.1 等）---
    ("CalendarContract", "访问日历", "日程与参与人", ["5.7.1.1"], "需实测"),
    # --- 生物识别/相机/录音（5.7.8.1 / 5.7.9.1）---
    ("BiometricPrompt", "使用生物识别", "指纹/人脸", ["5.7.8.1"], "需实测"),
    ("FaceID", "使用人脸识别", "人脸特征", ["5.7.8.1"], "需实测"),
    ("MediaRecorder", "录音", "音频", ["5.7.9.1"], "需实测"),
    # --- 账号（5.7.3.1）---
    ("AccountManager", "读取设备账号", "已登录账号列表", ["5.7.3.1", "5.2.1.4"], "需实测"),
    # --- WebView 桥（5.5.1.3 / 5.8.6.1）---
    ("addJavascriptInterface", "注册 JS 桥", "WebView 与原生互调，可被注入页面读取个人信息",
     ["5.8.6.1", "5.5.1.3"], "需实测"),
    # --- 动态加载/热更新（5.5.2.4）---
    ("DexClassLoader", "动态加载代码", "运行时可下发新代码（热更新/插件化）", ["5.5.2.4"], "需实测"),
    ("InMemoryDexClassLoader", "内存动态加载", "运行时下发代码且不落盘", ["5.5.2.4"], "需实测"),
    # --- 后台与自启动（5.3.3.2 / 5.4.6.1）---
    ("startForegroundService", "前台服务常驻", "支撑后台持续采集", ["5.3.3.2"], "需实测"),
    ("setExactAndAllowWhileIdle", "精确定时唤醒", "支撑定时静默采集", ["5.3.3.2"], "需实测"),
    # --- 第三方跳转（5.5.3.1）---
    ("getLaunchIntentForPackage", "拉起其他应用", "可跳转第三方 App", ["5.5.3.1", "5.5.1.4"], "需实测"),
    # --- 设备标识补充（camille 开源 hook 库同款接口；全部为专指名，不收泛词）---
    ("getSerial", "Build.getSerial 读序列号", "设备硬件序列号", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("getHardwareAddress", "读取网卡 MAC", "设备唯一标识（绕过权限的 MAC 读取路径）", ["5.7.3.1"], "需实测"),
    ("MsaIdInterface", "移动安全联盟 MSA 标识框架", "OAID/VAID/AAID（合规首选标识）", ["5.8.7.1"], "需实测"),
    ("IdProviderImpl", "小米标识提供方", "UDID/OAID/VAID/AAID", ["5.8.7.1", "5.7.3.1"], "需实测"),
    ("IDeviceIdService", "三星设备标识服务", "设备标识", ["5.7.3.1"], "需实测"),
    # --- 基站/定位补充 ---
    ("requestCellInfoUpdate", "主动请求基站信息", "基站位置（可定位）", ["5.7.7.1"], "需实测"),
    ("getNeighboringCellInfo", "读取邻区基站", "邻区基站列表（旧定位路径）", ["5.7.7.1"], "需实测"),
    ("requestSingleUpdate", "单次定位请求", "经纬度", ["5.7.7.1"], "需实测"),
    ("getLastLocation", "读取融合定位缓存", "经纬度（FusedLocationProvider）", ["5.7.7.1"], "需实测"),
    # --- 剪贴板补充 ---
    ("getClipboardText", "系统服务读剪贴板", "剪贴板内容（IClipboard 系统服务路径）", ["5.5.1.8", "5.5.1.3"], "需实测"),
    ("addPrimaryClipChangedListener", "监听剪贴板变化", "持续监听剪贴板内容", ["5.5.1.8", "5.5.1.3"], "需实测"),
    # --- 应用列表补充 ---
    ("getInstalledPackagesAsUser", "跨用户读应用列表", "设备上的应用清单", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("getInstallerPackageName", "读取安装来源", "应用安装渠道信息", ["5.7.2.1"], "需实测"),
    ("PhoneStateListener", "监听通话状态", "通话状态/来电号码", ["5.7.5.1"], "需实测"),
    # --- WiFi 与蓝牙扫描 ---
    ("getScanResults", "读取 WiFi 扫描结果", "周边 AP 列表（可定位）", ["5.7.7.1", "5.2.1.4"], "需实测"),
    ("getConfiguredNetworks", "读取已保存 WiFi 列表", "历史连接过的 WiFi（可推断位置）", ["5.7.7.1"], "需实测"),
    ("startDiscovery", "扫描蓝牙设备", "周边蓝牙设备清单（可定位）", ["5.7.7.1", "5.2.1.4"], "需实测"),
    # --- 相机/相册/屏幕 ---
    ("takePicture", "拍照", "拍摄画面", ["5.7.9.1"], "需实测"),
    ("openCamera", "打开相机（Camera2）", "拍摄画面", ["5.7.9.1"], "需实测"),
    ("MediaStore$Images", "遍历相册", "相册图片清单", ["5.7.11.1"], "需实测"),
    ("MediaProjection", "屏幕捕获", "屏幕内容", ["5.5.1.3", "5.7.9.1"], "需实测"),
    # --- 无障碍/账号/私有绕过 ---
    ("AccessibilityService", "使用无障碍服务", "可读取屏幕内容/模拟点击", ["5.8.6.1", "5.5.1.3"], "需实测"),
    ("getAccountsByType", "按类型读取账号", "设备上已登录的账号", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("HiddenApiBypass", "隐藏 API 绕过库", "绕过系统对私有接口的限制", ["5.8.6.1"], "倾向不符合"),
    # --- 传感器 / 摇一摇广告核心信号（国内监管重点）---
    ("getDefaultSensor", "获取设备传感器", "加速度计/陀螺仪等传感器（常见于摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("SensorEventListener", "注册传感器监听", "加速度计/陀螺仪实时数据（摇一摇/扭一扭）", ["5.7.10.1"], "需实测"),
    # --- 国内主流地图/定位 SDK 封装入口 ---
    ("AMapLocationClient", "高德定位 SDK 入口", "位置信息（含基站/WiFi/GPS 融合定位）", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("AMapLocationClientOption", "高德定位参数配置", "位置信息", ["5.7.7.1"], "需实测"),
    ("BDAbstractLocationListener", "百度定位回调入口", "位置信息（含基站/WiFi/GPS 融合定位）", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("TencentLocationManager", "腾讯定位 SDK 入口", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("FusedLocationProviderClient", "HMS/GMS 融合定位", "位置信息", ["5.7.7.1"], "需实测"),
    # --- 国内 OAID / 设备指纹 / 风控 SDK ---
    ("MdidSdkHelper", "MSA 移动安全联盟 OAID", "OAID/VAID/AAID 设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("AdvertisingIdClient", "广告标识客户端（HMS/GMS）", "OAID/GAID 广告标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("IdentifierManager", "vivo 设备标识管理", "OAID/VAID/AAID", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("UTDevice", "阿里 UTDevice 设备标识", "UTDID 设备标识", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("SmAntiFraud", "数美反欺诈设备指纹", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("FMAgent", "同盾设备指纹入口", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("DXRisk", "顶象风控设备指纹", "设备指纹与风控特征", ["5.7.3.1", "5.8.7.1"], "需实测"),
    # --- 运营商及聚合「本机号码一键登录」---
    ("AuthnHelper", "中国移动一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("UniAccountHelper", "中国联通一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("CtAuth", "中国电信天翼一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("PhoneNumberAuthHelper", "阿里云号码认证一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("Lcn/jiguang/verifysdk/api/JVerificationInterface;", "极光认证一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("GYManager", "个验一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("OneKeyLoginManager", "创蓝闪验一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("SecVerify", "Mob 秒验一键登录", "手机号与运营商网络信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    # --- 国内统计/推送/广告/支付/社交/实人认证 ---
    ("UMConfigure", "友盟 SDK 初始化入口", "设备标识与埋点统计", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("SensorsDataAPI", "神策数据埋点入口", "设备标识与行为埋点", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("JPushInterface", "极光推送入口", "设备标识/推送 token/后台保活", ["5.2.4.3", "5.4.6.1"], "需实测"),
    ("XGPushManager", "腾讯信鸽推送入口", "设备标识/推送 token", ["5.2.4.3", "5.4.6.1"], "需实测"),
    ("TTAdSdk", "穿山甲广告 SDK 入口", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("GDTAdSdk", "优量汇广告 SDK 入口", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("KsAdSDK", "快手广告 SDK 入口", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("ATSDK", "TopOn 聚合广告入口", "广告归因/设备标识/定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("isWXAppInstalled", "探测微信是否安装", "应用安装状态探测", ["5.7.2.1"], "需实测"),
    ("PayTask", "支付宝支付调起", "支付交易与账号信息", ["5.7.13.1"], "需实测"),
    ("UPPayAssistEx", "银联云闪付调起", "支付交易信息", ["5.7.13.1"], "需实测"),
    ("WbCloudFaceVerifySdk", "腾讯云慧眼人脸核身", "人脸生物特征与活体视频", ["5.7.8.1", "5.2.2.1"], "需实测"),
    ("ZIMFacade", "阿里云实人认证入口", "人脸生物特征与活体视频", ["5.7.8.1", "5.2.2.1"], "需实测"),
    # --- 跨端框架敏感通道（Flutter / DCloud uni-app）---
    ("amap_flutter_location", "Flutter 高德定位插件通道", "位置信息（跨端）", ["5.7.7.1"], "需实测"),
    ("flutter.baseflow.com/geolocator", "Flutter Geolocator 定位通道", "位置信息（跨端）", ["5.7.7.1"], "需实测"),
    ("dev.fluttercommunity.plus/device_info", "Flutter 设备信息插件通道", "设备信息（跨端）", ["5.7.3.1"], "需实测"),
    ("jpush_flutter", "Flutter 极光推送插件通道", "推送 token/设备信息（跨端）", ["5.2.4.3"], "需实测"),
    ("fluwx", "Flutter 微信开放平台通道", "微信登录/分享/支付（跨端）", ["5.7.2.1", "5.1.3.3"], "需实测"),
    ("io.dcloud.feature.geolocation", "uni-app 定位原生插件", "位置信息（跨端）", ["5.7.7.1"], "需实测"),
    ("io.dcloud.feature.oauth", "uni-app 授权登录插件", "第三方账号/一键登录（跨端）", ["5.1.3.3"], "需实测"),
    ("io.dcloud.feature.payment", "uni-app 支付原生插件", "支付交易信息（跨端）", ["5.7.13.1"], "需实测"),
    # --- 隐蔽绕过与底层硬件指纹（Camille / PrivacySentry 对抗清单）---
    ("MediaDrm", "读取 MediaDrm 硬件 ID", "Widevine 硬件永久设备唯一标识", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("queryIntentActivities", "批量查询桌面应用/意图", "已安装应用列表可见性探测", ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("queryIntentServices", "查询其他应用服务", "已安装应用服务探测", ["5.7.2.1"], "需实测"),
    ("SystemProperties", "读取底层系统属性", "绕过标准接口读取硬件/序列号属性", ["5.7.3.1"], "需实测"),
    ("ZXManager", "卓信 ID（ZXID）入口", "设备标识与安全风控", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("pm list packages", "Shell 命令枚举应用列表", "绕过系统权限直接获取已安装应用清单", ["5.7.2.1", "5.8.6.1"], "需实测"),
    ("/sys/class/net/wlan0/address", "直读 wlan0 硬件 MAC", "绕过 Android 6+ 限制读取真实 MAC 地址", ["5.7.3.1", "5.8.6.1"], "需实测"),
    ("/proc/net/arp", "读取 ARP 缓存表", "局域网邻居硬件 MAC 地址", ["5.7.3.1"], "需实测"),
]

# ---------------------------------------------------------------------------
# iOS：Objective-C 选择器 / 类名口径
# ---------------------------------------------------------------------------
# 与 Android 的关键差别：iOS 的隐私约束是「必须在 Info.plist 写用途说明」，
# 所以权限名单本身不是重点（没有 UsageDescription 时调 API 会直接崩），
# 重点是**有没有绕过系统弹窗的采集路径**：IDFV 之类的设备标识、私有 API、
# 关联域跳转、WebView 注入。这里的 marker 就按这个口径挑。
IOS_MARKERS: List[tuple] = [
    # --- 设备标识（5.7.3.1 / 5.8.7.1）---
    ("identifierForVendor", "读取 IDFV", "设备供应商标识（同厂商应用间可关联）",
     ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("advertisingIdentifier", "读取 IDFA", "广告标识（需 ATT 授权）", ["5.8.7.1"], "需实测"),
    ("isAdvertisingTrackingEnabled", "查询 ATT 授权状态", "广告跟踪授权状态",
     ["5.8.7.1"], "需实测"),
    ("ASIdentifierManager", "使用广告标识管理器", "IDFA 能力", ["5.8.7.1"], "需实测"),
    ("deviceToken", "获取推送设备令牌", "APNs 设备令牌（可作标识）",
     ["5.7.3.1", "5.2.4.3"], "需实测"),
    # --- 应用列表（5.7.2.1）---
    ("canOpenURL", "探测已安装应用", "通过 URL Scheme 判断装了哪些 App",
     ["5.7.2.1", "5.3.1.1"], "需实测"),
    ("LSApplicationWorkspace", "枚举已安装应用", "完整应用清单（私有 API）",
     ["5.7.2.1", "5.8.6.1"], "倾向不符合"),
    ("allInstalledApplications", "枚举已安装应用", "完整应用清单（私有 API）",
     ["5.7.2.1", "5.8.6.1"], "倾向不符合"),
    # --- 剪贴板（5.5.1.8）---
    ("generalPasteboard", "访问剪贴板", "剪贴板内容", ["5.5.1.8", "5.5.1.3"], "需实测"),
    ("UIPasteboard", "使用剪贴板", "剪贴板内容", ["5.5.1.8"], "需实测"),
    # --- 联系人与通讯（5.7.6.1 / 5.7.4.1）---
    ("CNContactStore", "读取通讯录", "联系人", ["5.7.6.1", "5.3.1.1"], "需实测"),
    ("ABAddressBook", "读取通讯录（旧接口）", "联系人", ["5.7.6.1"], "需实测"),
    ("MFMessageComposeViewController", "调用短信界面", "短信发送", ["5.7.4.1"], "需实测"),
    ("CTCallCenter", "监听通话状态", "来电与通话状态", ["5.7.5.1"], "需实测"),
    ("CXCallObserver", "监听通话状态", "来电与通话状态", ["5.7.5.1"], "需实测"),
    # --- 定位（5.7.7.1）---
    ("CLLocationManager", "使用定位", "经纬度与轨迹", ["5.7.7.1"], "需实测"),
    ("startMonitoringSignificantLocationChanges", "显著位置变化监听", "后台持续位置",
     ["5.7.7.1", "5.3.3.2"], "需实测"),
    ("startMonitoringForRegion", "地理围栏监听", "进出区域行为（可推断行踪）",
     ["5.7.7.1", "5.3.3.2"], "需实测"),
    # --- 相册/媒体（5.7.11.1）---
    ("PHPhotoLibrary", "访问相册", "相册图片与视频", ["5.7.11.1"], "需实测"),
    ("PHAsset", "枚举相册资源", "相册图片与视频", ["5.7.11.1"], "需实测"),
    ("MPMediaLibrary", "访问音乐库", "本地音乐与播放记录", ["5.7.12.1"], "需实测"),
    # --- 相机/麦克风/生物识别（5.7.9.1 / 5.7.8.1）---
    ("AVCaptureDevice", "使用相机/麦克风", "拍摄画面与音频", ["5.7.9.1"], "需实测"),
    ("LAContext", "调用生物识别", "指纹/人脸", ["5.7.8.1"], "需实测"),
    # --- 粘贴/截图/界面监听（5.5.1.3）---
    ("UIScreen.capturedDidChangeNotification", "监听屏幕录制状态", "屏幕录制状态",
     ["5.5.1.3"], "需实测"),
    ("UIApplicationUserDidTakeScreenshotNotification", "监听截屏", "截屏行为",
     ["5.5.1.3"], "需实测"),
    # --- WebView 注入（5.5.1.3 / 5.8.6.1）---
    ("WKUserContentController", "向 WebView 注入脚本", "可读取页面内个人信息",
     ["5.8.6.1", "5.5.1.3"], "需实测"),
    ("addUserScript", "向 WebView 注入脚本", "可读取页面内个人信息",
     ["5.8.6.1"], "需实测"),
    ("evaluateJavaScript", "WebView 执行脚本", "可读取页面内个人信息",
     ["5.5.1.3"], "需实测"),
    # --- 动态加载（5.5.2.4）---
    ("dlopen", "运行时动态加载", "可下发并执行新代码", ["5.5.2.4"], "需实测"),
    ("NSClassFromString", "运行时动态取类", "可绕过静态检测调用私有能力",
     ["5.8.6.1"], "需实测"),
    ("dlsym", "运行时动态取符号", "可绕过静态检测调用私有能力",
     ["5.8.6.1"], "需实测"),
    # --- 设备指纹 / Required Reason API（iOS 17 隐私清单的核查对象）---
    ("host_identifier", "读取主机标识", "设备指纹（sysctl 路径）", ["5.7.3.1"], "需实测"),
    ("kern.hostname", "读取内核主机名", "设备指纹", ["5.7.3.1"], "需实测"),
    ("mach_absolute_time", "读取系统启动时间", "Required Reason API：系统启动时间",
     ["5.7.3.1"], "需实测"),
    ("sysctlbyname", "读取系统信息", "设备型号等硬件指纹", ["5.7.3.1"], "需实测"),
    ("MobileGestalt", "读取设备型号信息", "私有框架（可获序列号/型号）", ["5.7.3.1", "5.8.6.1"], "需实测"),
    # --- 运营商/网络信息 ---
    ("CTTelephonyNetworkInfo", "读取运营商信息", "SIM 卡运营商/国家码", ["5.7.3.1", "5.2.1.4"], "需实测"),
    ("CNCopyCurrentNetworkInfo", "读取当前 WiFi", "SSID/BSSID（可定位）", ["5.7.7.1", "5.7.3.1"], "需实测"),
    # --- 定位/日历/录音补充 ---
    ("startUpdatingLocation", "持续定位", "持续位置轨迹", ["5.7.7.1", "5.3.3.2"], "需实测"),
    ("EKEventStore", "访问日历", "日程与参与人", ["5.7.1.1"], "需实测"),
    ("AVAudioRecorder", "录音", "音频", ["5.7.9.1"], "需实测"),
    ("ALAsset", "访问相册（旧接口）", "相册图片与视频", ["5.7.11.1"], "需实测"),
    # --- 传感器 / 摇一摇广告（iOS）---
    ("CMMotionManager", "运动传感器管理器", "加速度计/陀螺仪（常见于摇一摇广告）", ["5.7.10.1"], "需实测"),
    ("startAccelerometerUpdates", "读取加速度计", "加速度传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测"),
    ("startGyroUpdates", "读取陀螺仪", "陀螺仪传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测"),
    ("startDeviceMotionUpdates", "读取设备姿态运动", "复合运动传感器（摇一摇/扭一扭）", ["5.7.10.1"], "需实测"),
    # --- 国内主流 iOS SDK 封装入口（含 CocoaPods 静态库）---
    ("AMapLocationManager", "高德 iOS 定位入口", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("BMKLocationManager", "百度 iOS 定位入口", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("TencentLBSLocationManager", "腾讯 iOS 定位入口", "位置信息", ["5.7.7.1", "5.5.2.3"], "需实测"),
    ("UMConfigure", "友盟 iOS 初始化入口", "设备标识与埋点统计", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("JPUSHService", "极光推送 iOS 入口", "推送令牌与设备标识", ["5.2.4.3"], "需实测"),
    ("GeTuiSdk", "个推 iOS 入口", "推送令牌与设备标识", ["5.2.4.3"], "需实测"),
    ("SensorsAnalyticsSDK", "神策 iOS 埋点入口", "行为埋点与设备标识", ["5.2.1.4", "5.7.3.1"], "需实测"),
    ("BUAdSDKManager", "穿山甲 iOS 广告入口", "广告归因与定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("GDTSDKConfig", "优量汇 iOS 广告入口", "广告归因与定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("KSAdSDKManager", "快手 iOS 广告入口", "广告归因与定向推荐", ["5.2.4.1", "5.8.7.1"], "需实测"),
    ("WXApi", "微信 iOS OpenSDK 入口", "登录/分享/支付", ["5.1.3.3"], "需实测"),
    ("isWXAppInstalled", "探测微信是否安装", "通过 Scheme 探测已安装应用", ["5.7.2.1"], "需实测"),
    ("AlipaySDK", "支付宝 iOS SDK 入口", "支付交易", ["5.7.13.1"], "需实测"),
    ("SmAntiFraud", "数美 iOS 设备指纹", "设备指纹与风控", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("FMDeviceManager", "同盾 iOS 设备指纹", "设备指纹与风控", ["5.7.3.1", "5.8.7.1"], "需实测"),
    ("UASDKLogin", "中国移动 iOS 一键登录", "手机号与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("TXCommonHandler", "阿里云号码认证 iOS 一键登录", "手机号与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("JVERIFICATIONService", "极光认证 iOS 一键登录", "手机号与运营商信息", ["5.7.3.1", "5.1.3.1"], "需实测"),
    ("WBFaceVerifyCustomerService", "腾讯云慧眼 iOS 人脸核身", "人脸生物特征与活体视频", ["5.7.8.1", "5.2.2.1"], "需实测"),
    # --- v2.9 真实 IPA 语料补强 ---
    ("NEPacketTunnelProvider", "VPN 网络隧道扩展", "全局网络流量接管与代理", ["5.8.6.1", "5.1.3.1"], "需实测"),
    ("NETunnelProviderManager", "配置系统 VPN/隧道", "全局网络流量接管", ["5.8.6.1", "5.1.3.1"], "需实测"),
    ("requestAlwaysAuthorization", "申请前后台始终定位授权", "后台持续位置信息", ["5.7.7.1", "5.3.3.2"], "需实测"),
    ("allowsBackgroundLocationUpdates", "启用后台持续定位更新", "后台持续位置轨迹", ["5.7.7.1", "5.3.3.2"], "需实测"),
    ("ASAuthorizationAppleIDProvider", "Sign in with Apple 登录", "Apple 账号标识/邮箱", ["5.1.3.1", "5.1.3.3"], "需实测"),
    ("UNUserNotificationCenter", "注册/管理推送通知", "通知授权与推送令牌", ["5.2.4.3"], "需实测"),
    ("WKWebView", "内嵌 WKWebView 网页", "内嵌 H5 与 Cookie/JS 交互", ["5.5.1.3", "5.8.6.1"], "需实测"),
    ("NWPathMonitor", "监听网络路径变化", "网络状态与连接类型", ["5.7.3.1"], "需实测"),
]

# 只扫这些扩展名的条目：Mach-O 主二进制没有扩展名，所以要靠「不在已知
# 资源类型里」反向收，见 _is_ios_binary。
_IOS_TEXT_EXT = (".plist", ".json", ".xml", ".js", ".html", ".strings", ".nib")
_IOS_SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".ttf", ".otf",
                 ".woff", ".woff2", ".mp3", ".mp4", ".m4a", ".caf", ".aac",
                 ".zip", ".car", ".metallib", ".p12", ".mobileprovision")


def _is_bundle_executable(name: str) -> bool:
    """识别 Xcode bundle 主二进制（兼容名称含点号，如 Payload/My.App.app/My.App）。"""
    norm = name.replace("\\", "/").rstrip("/")
    parts = norm.rsplit("/", 2)
    if len(parts) < 2:
        return False
    parent, base = parts[-2], parts[-1]
    parent_low = parent.lower()
    for sfx in (".app", ".appex", ".framework"):
        if parent_low.endswith(sfx) and len(parent) > len(sfx) and base == parent[:-len(sfx)]:
            return True
    return False


def _is_ios_binary(name: str) -> bool:
    """判断条目是否是值得扫的二进制。

    IPA 里主二进制没有扩展名（就是 CFBundleExecutable 的名字），
    且 Target 名可能含点号（如 My.App），所以先认 bundle 主二进制，
    再排除明确是图片/字体/音视频的资源。
    """
    low = name.lower()
    if low.endswith("/"):
        return False
    if low.endswith(_IOS_SKIP_EXT):
        return False
    if _is_bundle_executable(name):
        return True
    if low.endswith(_IOS_TEXT_EXT):
        return True
    # 没有扩展名，或 .dylib：按二进制处理
    base = low.rsplit("/", 1)[-1]
    return "." not in base or low.endswith(".dylib")


def scan_ios_zip(zf: zipfile.ZipFile, max_bytes: int = 96 * 1024 * 1024) -> Dict[str, object]:
    """扫 IPA 内的 iOS 敏感 API 引用痕迹。"""
    try:
        infos = [i for i in zf.infolist() if safe_name(i.filename) and _is_ios_binary(i.filename)]
    except ZIP_ERRORS as exc:
        return {"hits": [], "scanned": [], "error": str(exc)[:120]}

    acc = Acc(markers=IOS_MARKERS)
    scanned: List[str] = []
    budget = max_bytes
    for info in infos:
        if budget <= 0:
            break
        try:
            with zf.open(info) as f:
                scanned.append(info.filename)
                while budget > 0:
                    b = f.read(min(_CHUNK, budget))
                    if not b:
                        break
                    budget -= len(b)
                    acc.feed(b)
        except ZIP_ERRORS:
            pass
        acc.flush()
    acc.flush()
    return {"hits": acc.result(), "scanned": scanned,
            "truncated": budget <= 0, "error": ""}


_CHUNK = 8 * 1024 * 1024
_OVERLAP = 256
_COMPACT_MIN_BYTES = 32 * 1024

# 按 markers tuple 缓存预编译字节串与 ASCII 紧凑正则
_COMPILED_MARKERS: Dict[tuple, tuple] = {}


def _compile_markers(markers):
    import re
    key = tuple(m[0] for m in markers)
    hit = _COMPILED_MARKERS.get(key)
    if hit is not None:
        return hit
    encoded = []
    min_len = 10**9
    max_len = 0
    all_ascii = bool(markers)
    for m in markers:
        ms = m[0]
        mb = ms.encode("ascii", "replace")
        ml = len(mb)
        encoded.append((ms, mb, ml))
        if ml < min_len:
            min_len = ml
        if ml > max_len:
            max_len = ml
        if all_ascii and (ml < 4 or not all(0x20 <= b <= 0x7E for b in mb)):
            all_ascii = False
    if not markers:
        min_len = 4
        max_len = 0
    ascii_re = re.compile(rb"[ -~]{%d,}" % max(4, min_len)) if all_ascii else None
    val = (encoded, min_len, max_len, all_ascii, ascii_re)
    _COMPILED_MARKERS[key] = val
    return val


class Acc:
    """跨块累加，保留尾部防 marker 被切在块边界；对大块采用 C 正则 ASCII 紧凑 + 零拷贝 C bytes.count 加速。"""

    def __init__(self, max_hits: int = 200, markers=None):
        self.hits: Dict[str, int] = {}
        self.max_hits = max_hits
        self.markers = markers if markers is not None else MARKERS
        encoded, _min_len, max_len, all_ascii, ascii_re = _compile_markers(self.markers)
        self._encoded = encoded
        self._all_ascii = all_ascii
        self._ascii_re = ascii_re
        self._overlap = max(_OVERLAP, max_len)
        self._carry = b""

    def _find_safe_cut(self, data: bytes) -> int:
        """在尾部查找非可打印 ASCII 分隔字节位置，保证两侧绝对不存在跨界 marker。"""
        n = len(data)
        # 优先在最后 4KB 找 '\x00'（DEX/Mach-O/ABC 字符串池天然以 NUL 结尾）
        cut = data.rfind(b"\x00", max(0, n - 4096))
        if cut > 0:
            return cut
        # 次选倒扫最多 512 字节找任意非可打印 ASCII 字节
        stop = max(0, n - 512)
        for idx in range(n - 1, stop - 1, -1):
            b = data[idx]
            if b < 0x20 or b > 0x7E:
                return idx
        return -1

    def feed(self, buf: bytes) -> None:
        if not buf:
            return
        data = self._carry + buf if self._carry else buf
        if len(data) <= self._overlap:
            self._carry = data
            return
        if self._all_ascii and len(data) >= _COMPACT_MIN_BYTES:
            cut = self._find_safe_cut(data)
            if cut > 0:
                self._count_compacted(data[:cut])
                self._carry = data[cut + 1:]
                return
        limit = len(data) - self._overlap
        self._count_exact(data, limit=limit)
        self._carry = data[limit:]

    def flush(self) -> None:
        """扫掉最后残留的 carry。"""
        if self._carry:
            if self._all_ascii and len(self._carry) >= _COMPACT_MIN_BYTES:
                self._count_compacted(self._carry)
            else:
                self._count_exact(self._carry, limit=None)
            self._carry = b""

    def _count_compacted(self, blob: bytes) -> None:
        runs = self._ascii_re.findall(blob)
        if not runs:
            return
        compacted = b"\x00".join(runs)
        hits = self.hits
        for marker, mb, _ml in self._encoded:
            n = compacted.count(mb)
            if n:
                hits[marker] = hits.get(marker, 0) + n

    def _count_exact(self, data: bytes, limit: Optional[int] = None) -> None:
        hits = self.hits
        if limit is None:
            for marker, mb, _ml in self._encoded:
                n = data.count(mb)
                if n:
                    hits[marker] = hits.get(marker, 0) + n
        else:
            for marker, mb, ml in self._encoded:
                n = data.count(mb, 0, limit + ml - 1)
                if n:
                    hits[marker] = hits.get(marker, 0) + n

    def _count(self, data: bytes, limit: Optional[int] = None) -> None:
        self._count_exact(data, limit=limit)

    def result(self) -> List[Dict[str, object]]:
        out: List[Dict[str, object]] = []
        for marker, label, info, rules, suggested in self.markers:
            n = self.hits.get(marker)
            if not n:
                continue
            out.append({
                "marker": marker, "label": label, "info": info,
                "count": n, "rules": list(rules), "suggested": suggested,
            })
        return out


def scan_chunks(chunks: Iterable[bytes]) -> List[Dict[str, object]]:
    acc = Acc()
    for c in chunks:
        acc.feed(c)
    acc.flush()
    return acc.result()


# 只在 dex 里扫：这些是 Java/Kotlin 方法名，原生库里的字符串是符号名，不是这些。
_DEX_SUFFIX = (".dex",)


def scan_zip(zf: zipfile.ZipFile, max_bytes: int = 128 * 1024 * 1024) -> Dict[str, object]:
    """扫 APK 内所有 dex 的 API 引用痕迹。"""
    from .dex import dex_sort_key, dex_string_data_span

    try:
        infos = sorted(
            (i for i in zf.infolist()
             if safe_name(i.filename) and i.filename.lower().endswith(_DEX_SUFFIX)),
            key=lambda i: dex_sort_key(i.filename),
        )
    except ZIP_ERRORS as exc:
        return {"hits": [], "scanned": [], "error": str(exc)[:120]}

    acc = Acc()
    scanned: List[str] = []
    budget = max_bytes
    for info in infos:
        if budget <= 0:
            break
        try:
            with zf.open(info) as f:
                scanned.append(info.filename)
                if 0 < info.file_size <= min(budget, max_bytes):
                    raw_dex = f.read(budget)
                    span = dex_string_data_span(raw_dex)
                    blob = raw_dex[span[0]:span[1]] if span is not None else raw_dex
                    budget -= len(blob)
                    acc.feed(blob)
                else:
                    while budget > 0:
                        b = f.read(min(_CHUNK, budget))
                        if not b:
                            break
                        budget -= len(b)
                        acc.feed(b)
        except ZIP_ERRORS:
            # 加固壳/加密 dex 读不出来，跳过并如实反映在 scanned 里
            pass
        acc.flush()
    acc.flush()
    return {"hits": acc.result(), "scanned": scanned,
            "truncated": budget <= 0, "error": ""}


__all__ = ["MARKERS", "IOS_MARKERS", "Acc", "scan_chunks", "scan_zip",
           "scan_ios_zip"]
