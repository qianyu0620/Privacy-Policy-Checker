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
    ("BODY_SENSORS", "读取体征数据", "心率/血氧等", ["5.7.10.1", "5.7.8.1"], "需实测"),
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
    """扫 IPA 内的 iOS 敏感 API 引用痕迹。

    Mach-O 的字符串常量是明文 ASCII，ObjC 选择器名也以明文存放，所以直接
    在字节流上搜即可；不解析符号表——那要处理 fat binary、加密段与
    符号剥离，成本高而收益为零（剥了符号选择器名还在）。
    """
    try:
        infos = [i for i in zf.infolist() if _is_ios_binary(i.filename)]
    except (zipfile.BadZipFile, OSError) as exc:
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
                while True:
                    b = f.read(_CHUNK)
                    if not b:
                        break
                    budget -= len(b)
                    acc.feed(b)
                    if budget <= 0:
                        break
        except (zipfile.BadZipFile, OSError, RuntimeError):
            pass
        acc.flush()
    acc.flush()
    return {"hits": acc.result(), "scanned": scanned,
            "truncated": budget <= 0, "error": ""}


_CHUNK = 8 * 1024 * 1024
_OVERLAP = 256


class Acc:
    """跨块累加，保留尾部防 marker 被切在块边界。"""

    def __init__(self, max_hits: int = 200, markers=None):
        self.hits: Dict[str, int] = {}
        self.max_hits = max_hits
        self.markers = markers if markers is not None else MARKERS
        self._carry = b""

    def feed(self, buf: bytes) -> None:
        if not buf:
            return
        data = self._carry + buf if self._carry else buf
        # 尾部 _OVERLAP 字节留到下一块作为重叠窗口，防止 marker 被切在块边界。
        if len(data) <= _OVERLAP:
            self._carry = data
            return
        limit = len(data) - _OVERLAP
        self._count(data, limit=limit)
        self._carry = data[limit:]

    def flush(self) -> None:
        """扫掉最后残留的 carry。

        少了这一步，**每个文件的最后 _OVERLAP 字节永远不会被扫描**：
        单文件短于 256 字节时看似正常，但只要前面还有别的条目，
        最后那条的尾部就被悄悄吞掉——IPA 里主二进制排在 Info.plist 之后就正好中招。
        """
        if self._carry:
            self._count(self._carry, limit=None)
            self._carry = b""

    def _count(self, data: bytes, limit: Optional[int] = None) -> None:
        for marker, *_ in self.markers:
            b = marker.encode("ascii", "replace")
            scan = data if limit is None else data[:limit + len(b) - 1]
            n = scan.count(b)
            if n:
                self.hits[marker] = self.hits.get(marker, 0) + n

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


def scan_zip(zf: zipfile.ZipFile, max_bytes: int = 80 * 1024 * 1024) -> Dict[str, object]:
    """扫 APK 内所有 dex 的 API 引用痕迹。"""
    try:
        infos = [i for i in zf.infolist()
                 if i.filename.lower().endswith(_DEX_SUFFIX)]
    except (zipfile.BadZipFile, OSError) as exc:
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
                while True:
                    b = f.read(_CHUNK)
                    if not b:
                        break
                    budget -= len(b)
                    acc.feed(b)
                    if budget <= 0:
                        break
        except (zipfile.BadZipFile, OSError, RuntimeError):
            # 加固壳/加密 dex 读不出来，跳过并如实反映在 scanned 里
            pass
        acc.flush()
    acc.flush()
    return {"hits": acc.result(), "scanned": scanned,
            "truncated": budget <= 0, "error": ""}


__all__ = ["MARKERS", "IOS_MARKERS", "Acc", "scan_chunks", "scan_zip",
           "scan_ios_zip"]
