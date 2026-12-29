"""WXAPKG 解包 —— 微信小程序/小游戏包（含分包）的只读解析。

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

早期版本在这 5 个字段前面还有 / 没有 firstMark，所以这里不硬扣偏移，
而是先按标准偏移解析，失败再回退到「跳过 1 字节 / 跳过 4 字节」两种变体。

现实情况里还有两类麻烦，本模块都**如实标注、不假装成功**：
  1. 加密包：部分工具会把包体 XOR/RC4 加密，头部仍然像模像样，
     解出来的文件内容全是乱码 → 用可打印率判定并标 encrypted=True；
  2. 分包：主包 app-config.json 里声明 subPackages，每个分包是独立 .wxapkg，
     需要调用方把多个包一起传进来合并（本模块支持 receive 多个）。

安全边界：全程只读内存 bytes，不解压到磁盘、不执行 JS、条目路径做穿越校验。
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from . import endpoints as endpoints_mod

WXAPKG_MAGIC = b"\xbe"
WXAPKG_TAIL = 0xED
V1MMWX_MAGIC = b"V1MMWX"
_V1MMWX_IV = b"the iv: 16 bytes"
_V1MMWX_SALT = b"saltiest"
_V1MMWX_AES_LEN = 1024


def decrypt_v1mmwx(raw: bytes, wxid: str) -> bytes:
    """离线解密 PC 微信 V1MMWX 加密小程序包（纯标准库 PBKDF2-HMAC-SHA1 + AES-256-CBC + XOR）。"""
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
    return header_plain + rest_plain

# 单条目上限：小程序里有 20MB+ 的单文件（游戏资源），但不是我们关心的对象。
MAX_ENTRY = 30 * 1024 * 1024
MAX_FILES = 60000

# 值得单独看的文件（其余只统计）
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
    ("wx.getRecorderManager", "录音", "录音"),
    ("wx.startRecord", "录音", "录音（旧接口）"),
    ("wx.createCameraContext", "拍摄", "调用相机"),
    ("wx.scanCode", "拍摄/扫码", "扫码"),
    ("wx.getSystemInfo", "设备信息", "获取系统信息"),
    ("wx.getSystemInfoSync", "设备信息", "获取系统信息"),
    ("wx.getNetworkType", "网络信息", "网络类型"),
    ("wx.getBatteryInfo", "设备信息", "电量信息"),
    ("wx.getConnectedWifi", "网络信息（WiFi）", "获取 WiFi 信息"),
    ("wx.startWifi", "网络信息（WiFi）", "WiFi 列表"),
    ("wx.getBeacons", "位置/蓝牙", "iBeacon"),
    ("wx.startBluetoothDevicesDiscovery", "蓝牙", "蓝牙设备发现"),
    ("wx.getBluetoothDevices", "蓝牙", "蓝牙设备列表"),
    ("wx.addPhoneContact", "通讯录（写入）", "添加手机联系人"),
    ("wx.chooseContact", "通讯录", "选择联系人"),
    ("wx.getWeRunData", "运动数据", "微信运动步数"),
    ("wx.getSetting", "授权状态", "查询授权"),
    ("wx.openSetting", "授权状态", "打开授权设置"),
    ("wx.requestSubscribeMessage", "订阅消息", "订阅消息授权"),
    ("wx.request", "网络请求", "发起请求"),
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
    ("wx.chooseInvoiceTitle", "发票抬头", "读取发票抬头（含单位/税号）"),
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
    # --- 支付 / 跳转 / 设备与网络 ---
    ("wx.requestPayment", "支付交易", "发起微信支付"),
    ("wx.requestOrderPayment", "支付交易", "发起订单支付"),
    ("wx.navigateToMiniProgram", "关联跳转", "跳转第三方小程序"),
    ("wx.openEmbeddedMiniProgram", "关联跳转", "打开半屏小程序"),
    ("wx.onUserCaptureScreen", "行为监听", "监听用户截屏事件"),
    ("wx.getDeviceInfo", "设备信息", "读取设备品牌/型号/系统版本"),
    ("wx.getAppBaseInfo", "应用信息", "读取宿主基础信息"),
    ("wx.getNFCAdapter", "NFC 硬件", "访问 NFC 适配器"),
    ("wx.getLocalIPAddress", "网络信息（IP）", "获取局域网 IP 地址"),
    ("my.tradePay", "支付交易", "发起支付宝交易"),
    ("my.navigateToMiniProgram", "关联跳转", "跳转其他小程序"),
    # --- 国内小程序 SDK 封装 ---
    ("AMapWX", "位置信息（高德 SDK）", "调用高德小程序定位/地图 SDK"),
    ("QQMapWX", "位置信息（腾讯 SDK）", "调用腾讯位置服务小程序 SDK"),
    ("BMapWX", "位置信息（百度 SDK）", "调用百度地图小程序 SDK"),
    ("wx.uma", "行为埋点（友盟 SDK）", "调用友盟+小程序统计 SDK"),
]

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
    # 金融类小程序常见的中台/聚合广告 SDK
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
]

# 隐私政策 / 协议类页面（用于判断「App 内能否找到政策」）
_POLICY_HINT = re.compile(r"隐私|协议|条款|privacy|agreement|policy", re.I)

_PRINTABLE = set(range(0x20, 0x7F))


@dataclass
class WxFile:
    name: str
    offset: int
    size: int
    data: bytes = field(default=b"", repr=False)

    @property
    def text(self) -> str:
        try:
            return self.data.decode("utf-8", "replace")
        except Exception:
            return ""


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
    # 优先严格 UTF-8 解码：含大量中文提示文案的正常 JS 文件不应被误判为加密包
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
    base = 0
    if variant == "standard":
        if raw[0] != 0xBE:
            return None
        base = 1
    elif variant == "no_magic":
        base = 0
    else:  # extra4：前面多 4 字节
        base = 4
        if raw[base] != 0xBE:
            return None
        base += 1

    try:
        info1, index_len, body_len = struct.unpack_from(">III", raw, base)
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


def parse_wxapkg(data, wxid: str = "") -> dict:
    """解析一个 wxapkg（支持标准/变体头部与 PC 微信 V1MMWX 离线解密）。"""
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
                "size": len(raw),
                "files": [],
                "fileCount": 0,
                "header": raw[:16].hex(),
                "variant": "v1mmwx",
                "encrypted": True,
                "decrypted": False,
                "encryptionType": "V1MMWX",
                "error": "检测到 PC 微信 V1MMWX 加密小程序包，请填写小程序 AppID（wx...）后重新离线解密解析",
            }
        try:
            raw = decrypt_v1mmwx(raw, used_wxid)
            decrypted = True
        except Exception as exc:
            return {
                "format": "wxapkg",
                "size": len(raw),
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
                "files": [],
                "fileCount": 0,
                "header": raw[:16].hex(),
                "variant": "v1mmwx",
                "encrypted": True,
                "decrypted": False,
                "encryptionType": "V1MMWX",
                "error": "V1MMWX 解密后包头校验失败，请确认小程序 AppID（%s）是否与该包匹配" % used_wxid[:32],
            }
        # 头部像 wxapkg 但结构读不出来：如实返回，不伪造 files
        return {"format": "wxapkg", "size": orig_size, "files": [],
                "header": raw[:16].hex(), "error": "unrecognised wxapkg layout",
                "variant": ""}

    js_like = [f for f in pkg.files if f.name.endswith((".js", ".json", ".wxml"))]
    ratio = 0.0
    if js_like:
        ratio = sum(_printable_ratio(f.data) for f in js_like[:20]) / min(len(js_like), 20)
    pkg.encrypted = bool(js_like) and ratio < 0.55

    app_cfg = _read_app_config(pkg)
    caps = _scan_apis(pkg)
    eps = _scan_endpoints(pkg)
    try:
        from .policy_scan import scan_bytes as _scan_policy_bytes
        policy_entry = _scan_policy_bytes(raw)
    except Exception as exc:
        policy_entry = {"hasEntry": False, "error": str(exc)[:200]}
    out = {
        "format": "wxapkg",
        "size": orig_size,
        "header": pkg.header,
        "variant": pkg.variant,
        "encrypted": pkg.encrypted,
        "decrypted": decrypted,
        "encryptionType": encryption_type,
        "error": pkg.error,
        "fileCount": len(pkg.files),
        "files": [{"name": f.name, "size": f.size} for f in pkg.files[:2000]],
        "appConfig": app_cfg,
        "privacyConfig": _scan_privacy_config(pkg, app_cfg, caps),
        "capabilities": caps,
        "thirdParty": _scan_third_party(pkg),
        "policyPages": _scan_policy_pages(pkg),
        "policyEntry": policy_entry,
        "endpoints": eps,
    }
    if decrypted and used_wxid:
        out["appId"] = used_wxid
    try:
        from . import judge as _judge_mod
        from .features import detect_packer_and_frameworks, extract_business_features
        detected_sdks = _judge_mod._detect_sdks(out, "miniapp")  # noqa: SLF001
        out["packer"] = detect_packer_and_frameworks(out, "miniapp", detected_sdks=detected_sdks)
        out["features"] = extract_business_features(out, "miniapp", detected_sdks=detected_sdks)
    except Exception:
        out["packer"] = {"packed": False, "packers": [], "frameworks": [], "crossPlatformApis": [], "warning": ""}
        out["features"] = []
    return out


# ---------------------------------------------------------------------------
# 小程序语义层
# ---------------------------------------------------------------------------

def _read_app_config(pkg: WxPackage) -> dict:
    """读 app-config.json / app.json：页面、分包、tabBar、域名白名单与 __usePrivacyCheck__ 都在这里。"""
    f = pkg.get("app-config.json") or pkg.get("app.json")
    if f is None:
        for cand in pkg.files:
            if cand.name.endswith("app-config.json") or cand.name.endswith("/app.json"):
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
    req_priv = cfg.get("requiredPrivateInfos")
    plugins = cfg.get("plugins")
    sub_raw = cfg.get("subPackages") if isinstance(cfg.get("subPackages"), list) else cfg.get("subpackages")
    use_priv = cfg.get("__usePrivacyCheck__")
    out = {
        "pages": pages if isinstance(pages, list) else [],
        "entryPagePath": cfg.get("entryPagePath") if isinstance(cfg.get("entryPagePath"), str) else "",
        "tabBar": bool(cfg.get("tabBar")),
        "window": cfg.get("window") if isinstance(cfg.get("window"), dict) else {},
        "networkTimeout": cfg.get("networkTimeout") if isinstance(cfg.get("networkTimeout"), dict) else {},
        "permission": perm if isinstance(perm, dict) else {},
        "requiredPrivateInfos": req_priv if isinstance(req_priv, list) else [],
        "plugins": list(plugins.keys()) if isinstance(plugins, dict) else [],
        "usePrivacyCheck": use_priv if isinstance(use_priv, bool) else None,
        "subPackages": [],
    }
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


# 微信 app.json requiredPrivateInfos 官方允许且仅适用于这 8 个位置/地址类接口
_WX_REQUIRED_PRIVATE_INFOS = frozenset({
    "getFuzzyLocation", "getLocation", "onLocationChange",
    "startLocationUpdate", "startLocationUpdateBackground",
    "chooseLocation", "choosePoi", "chooseAddress",
})


_MAX_JS_SCAN_BYTES = 16 * 1024 * 1024


def _collect_js_blob(pkg: WxPackage) -> str:
    parts = []
    used = 0
    for f in pkg.by_suffix(".js")[:400]:
        if used >= _MAX_JS_SCAN_BYTES:
            break
        t = f.text
        rem = _MAX_JS_SCAN_BYTES - used
        if len(t) > rem:
            t = t[:rem]
        parts.append(t)
        used += len(t)
    return "\n".join(parts)


def _scan_apis(pkg: WxPackage) -> List[dict]:
    """扫 js 里用到的隐私相关 API（静态能力清单，不代表运行时一定调用）。"""
    blob = _collect_js_blob(pkg)
    if not blob:
        return []
    cfg = _read_app_config(pkg)
    found = []
    for api, info, desc in _API_PATTERNS:
        if api == "getPhoneNumber":
            pat = r"(?<![A-Za-z0-9_$.])getPhoneNumber(?![A-Za-z0-9_$])"
        else:
            pat = r"(?<![A-Za-z0-9_$])" + re.escape(api) + r"(?![A-Za-z0-9_$])"
        n = len(re.findall(pat, blob))
        if n > 0:
            found.append({"api": api, "infoType": info, "desc": desc,
                          "count": n, "declared": _declared(api, pkg, cfg)})
    return found


def _declared(api: str, pkg: WxPackage, cfg: Optional[dict] = None) -> Optional[bool]:
    """app-config.json 的 requiredPrivateInfos 是否声明了该接口。

    只有微信官方规定必须写入 requiredPrivateInfos 的 8 个位置/地址接口才做对照，
    其余接口（如 wx.request / wx.getStorageSync / wx.getPrivacySetting / my.*）返回 None。
    """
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


def _scan_third_party(pkg: WxPackage) -> List[dict]:
    blob = _collect_js_blob(pkg).lower()
    if not blob:
        return []
    out = []
    for sign, name in _THIRD_PARTY_SIGNS:
        n = blob.count(sign)
        if n:
            out.append({"signature": sign, "name": name, "count": n})
    return out


_PRIVACY_APIS = (
    "wx.getPrivacySetting",
    "wx.onNeedPrivacyAuthorization",
    "wx.requirePrivacyAuthorize",
    "wx.openPrivacyContract",
)


def _scan_privacy_config(pkg: WxPackage, cfg: dict, caps: List[dict]) -> dict:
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
    has_agree = False
    for f in pkg.by_suffix(".wxml", ".js", ".wxs")[:400]:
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
    texts = [f.text for f in pkg.by_suffix(".js", ".json")[:400] if f.size]
    return endpoints_mod.extract_endpoints(texts)


def _scan_policy_pages(pkg: WxPackage) -> List[str]:
    """找小程序里的隐私政策/协议页面（判断「App 内可找到政策」用）。"""
    hits = []
    for f in pkg.files:
        if not f.name.endswith((".wxml", ".js", ".json")):
            continue
        if _POLICY_HINT.search(f.name):
            hits.append(f.name)
            continue
        if f.size and _POLICY_HINT.search(f.text[:2000]):
            hits.append(f.name)
        if len(hits) >= 40:
            break
    return hits


def parse_multi(packages: Sequence[bytes], wxid: str = "") -> dict:
    """主包 + 分包一起解析，合并文件表、能力清单、隐私配置与网络端点。"""
    parts = [parse_wxapkg(p, wxid=wxid) for p in packages]
    if not parts:
        return {"format": "wxapkg", "files": [], "parts": 0}
    if len(parts) == 1:
        return parts[0]
    caps: Dict[str, dict] = {}
    third: Dict[str, dict] = {}
    pages: List[str] = []
    files: List[dict] = []
    priv_apis: set = set()
    has_priv_json = False
    has_agree = False
    ep_parts: List[dict] = []
    for p in parts:
        files.extend(p.get("files") or [])
        for c in p.get("capabilities") or []:
            key = c.get("api", "")
            if key in caps:
                caps[key]["count"] += c.get("count", 0)
            else:
                caps[key] = dict(c)
        for t in p.get("thirdParty") or []:
            key = t.get("signature", "")
            if key in third:
                third[key]["count"] += t.get("count", 0)
            else:
                third[key] = dict(t)
        pages.extend(p.get("policyPages") or [])
        pc = p.get("privacyConfig")
        if isinstance(pc, dict):
            has_priv_json = has_priv_json or bool(pc.get("hasPrivacyJson"))
            has_agree = has_agree or bool(pc.get("hasAgreeButton"))
            priv_apis.update(str(a) for a in (pc.get("privacyApis") or []) if a)
        if isinstance(p.get("endpoints"), dict):
            ep_parts.append(p["endpoints"])
    merged_cfg = next((p.get("appConfig") for p in parts if p.get("appConfig") and not p["appConfig"].get("_parseError")), None) or (parts[0].get("appConfig") or {})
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
    out = {
        "format": "wxapkg",
        "parts": len(parts),
        "encrypted": any(p.get("encrypted") for p in parts),
        "fileCount": len(files),
        "files": files[:2000],
        "appConfig": merged_cfg,
        "capabilities": merged_caps,
        "thirdParty": sorted(third.values(), key=lambda c: -c.get("count", 0)),
        "policyPages": sorted(set(pages)),
        "privacyConfig": merged_priv,
        "endpoints": endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }
    try:
        from . import judge as _judge_mod
        from .features import detect_packer_and_frameworks, extract_business_features
        detected_sdks = _judge_mod._detect_sdks(out, "miniapp")  # noqa: SLF001
        out["packer"] = detect_packer_and_frameworks(out, "miniapp", detected_sdks=detected_sdks)
        out["features"] = extract_business_features(out, "miniapp", detected_sdks=detected_sdks)
    except Exception:
        out["packer"] = {"packed": False, "packers": [], "frameworks": [], "crossPlatformApis": [], "warning": ""}
        out["features"] = []
    return out


__all__ = [
    "parse_wxapkg", "parse_multi", "WxPackage", "WxFile",
    "_API_PATTERNS", "_THIRD_PARTY_SIGNS",
]
