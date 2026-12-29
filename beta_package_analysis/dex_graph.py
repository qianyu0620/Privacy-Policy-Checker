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
]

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


def _walk_code_item(reader: _DexReader, code_off: int, budget_left: int) -> Tuple[List[int], List[int], List[int], int]:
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
    pc = 0
    while pc < insns_size:
        byte_off = insns_base + pc * 2
        unit0 = struct.unpack_from("<H", buf, byte_off)[0]
        op = unit0 & 0xFF
        # 变长伪指令 payload（packed-switch / sparse-switch / fill-array-data）
        if op == 0x00 and unit0 != 0x0000:
            if unit0 == 0x0100 and pc + 2 <= insns_size:
                sz = struct.unpack_from("<H", buf, byte_off + 2)[0]
                width = 4 + sz * 2
            elif unit0 == 0x0200 and pc + 2 <= insns_size:
                sz = struct.unpack_from("<H", buf, byte_off + 2)[0]
                width = 2 + sz * 4
            elif unit0 == 0x0300 and pc + 4 <= insns_size:
                elem_w = struct.unpack_from("<H", buf, byte_off + 2)[0]
                sz = struct.unpack_from("<I", buf, byte_off + 4)[0]
                width = 4 + (sz * elem_w + 1) // 2
            else:
                width = 1
        else:
            width = _OPCODE_WIDTHS[op]
        if width < 1 or pc + width > insns_size:
            break
        if op in _INVOKE_OPS and pc + 2 <= insns_size:
            callees.append(struct.unpack_from("<H", buf, byte_off + 2)[0])
        elif op in _FIELD_GET_OPS and pc + 2 <= insns_size:
            fields.append(struct.unpack_from("<H", buf, byte_off + 2)[0])
        elif op == 0x1A and pc + 2 <= insns_size:
            strings.append(struct.unpack_from("<H", buf, byte_off + 2)[0])
        elif op == 0x1B and pc + 3 <= insns_size:
            strings.append(struct.unpack_from("<I", buf, byte_off + 2)[0])
        pc += width
    return callees, fields, strings, pc


def analyze_dex_bytes(data: bytes, *, dex_name: str = "classes.dex",
                      max_code_units: int = _MAX_CODE_UNITS_PER_DEX) -> Dict[str, Any]:
    """解析单个 DEX 字节块，提取敏感 API 调用链、自启动调度点与网络端点。"""
    empty: Dict[str, Any] = {
        "callChains": [],
        "schedulingCalls": [],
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

    # 1) 扫描字符串池提取端点（有上限，防止超大 dex 耗时）
    ep_strings: List[str] = []
    str_cap = min(reader.string_ids_size, _MAX_STRING_SCAN)
    for idx in range(str_cap):
        s = reader.get_string(idx)
        if "http://" in s or "https://" in s:
            ep_strings.append(s)
    eps = endpoints_mod.extract_endpoints(ep_strings)

    # 2) 遍历 class_defs -> class_data_item -> methods -> code_item
    reverse_edges: Dict[int, List[int]] = defaultdict(list)
    method_strings: Dict[int, Set[str]] = {}
    method_fields: Dict[int, List[Tuple[str, str]]] = {}
    sensitive_callees: List[Tuple[int, Tuple[str, str, List[str], str], str]] = []
    scheduling_hits: List[Dict[str, str]] = []
    seen_sched: Set[Tuple[str, str]] = set()
    budget = max(0, int(max_code_units))
    methods_scanned = 0
    truncated = False

    def _skip_encoded_fields(pos: int, count: int) -> int:
        for _ in range(count):
            _, pos = _read_uleb128(reader.buf, pos)  # field_idx_diff
            _, pos = _read_uleb128(reader.buf, pos)  # access_flags
        return pos

    for ci in range(reader.class_defs_size):
        if budget <= 0:
            truncated = True
            break
        cls_off = reader.class_defs_off + ci * 32
        class_data_off = struct.unpack_from("<I", reader.buf, cls_off + 24)[0]
        if class_data_off == 0 or class_data_off >= reader.size:
            continue
        try:
            pos = class_data_off
            static_fields_sz, pos = _read_uleb128(reader.buf, pos)
            instance_fields_sz, pos = _read_uleb128(reader.buf, pos)
            direct_methods_sz, pos = _read_uleb128(reader.buf, pos)
            virtual_methods_sz, pos = _read_uleb128(reader.buf, pos)
            pos = _skip_encoded_fields(pos, static_fields_sz + instance_fields_sz)
            # DEX 规范：direct_methods 与 virtual_methods 的 method_idx_diff 各自从 0 累加
            for m_count in (direct_methods_sz, virtual_methods_sz):
                midx = 0
                for _ in range(m_count):
                    diff, pos = _read_uleb128(reader.buf, pos)
                    _access, pos = _read_uleb128(reader.buf, pos)
                    code_off, pos = _read_uleb128(reader.buf, pos)
                    midx += diff
                    if code_off == 0 or budget <= 0:
                        if budget <= 0:
                            truncated = True
                        continue
                    callees, fidxs, sidxs, used = _walk_code_item(reader, code_off, budget)
                    budget -= used
                    methods_scanned += 1
                    for callee in callees:
                        if len(reverse_edges[callee]) < 16:
                            reverse_edges[callee].append(midx)
                    if fidxs:
                        flist = []
                        for fi in fidxs:
                            fc, fn = reader.get_field(fi)
                            if (fc, fn) in _SENSITIVE_FIELDS:
                                flist.append((fc, fn))
                        if flist:
                            method_fields[midx] = flist
                    if sidxs:
                        interesting = set()
                        for si in sidxs:
                            sv = reader.get_string(si)
                            if sv in ("android_id", "content://sms", "content://com.android.contacts", "content://call_log"):
                                interesting.add(sv)
                        if interesting:
                            method_strings[midx] = interesting
        except (_DexParseError, struct.error):
            continue

    # 3) 识别所有被调用的敏感 sink（含 Settings$Secure.getString + android_id / ContentResolver.query + content://）
    seen_sinks: Set[int] = set()
    for callee_idx, callers in reverse_edges.items():
        if not callers:
            continue
        cls_name, m_name = reader.get_method(callee_idx)
        if not cls_name or not m_name:
            continue
        sched_api = _SCHEDULING_METHODS.get((cls_name, m_name))
        if sched_api:
            for caller_idx in callers[:4]:
                c_cls, c_m = reader.get_method(caller_idx)
                key = (sched_api, f"{c_cls}.{c_m}")
                if key not in seen_sched and len(scheduling_hits) < _MAX_SCHEDULING:
                    seen_sched.add(key)
                    scheduling_hits.append({
                        "api": sched_api,
                        "caller": f"{c_cls}.{c_m}",
                        "owner": _attribute_caller(c_cls),
                        "dex": dex_name,
                    })
        meta = _SENSITIVE_INDEX.get((cls_name, m_name))
        if meta and callee_idx not in seen_sinks:
            seen_sinks.add(callee_idx)
            sensitive_callees.append((callee_idx, meta, f"{_short_cls(cls_name)}.{m_name}"))
        elif cls_name in ("android.provider.Settings$Secure", "android.provider.Settings$System") and m_name == "getString":
            if any("android_id" in method_strings.get(c, ()) for c in callers):
                seen_sinks.add(callee_idx)
                sensitive_callees.append((
                    callee_idx,
                    ("读取 ANDROID_ID", "设备标识", ["5.7.3.1"], "需实测"),
                    f"{_short_cls(cls_name)}.getString(android_id)",
                ))
        elif cls_name == "android.content.ContentResolver" and m_name == "query":
            matched_uri = None
            for c in callers:
                for u in method_strings.get(c, ()):
                    if u.startswith("content://"):
                        matched_uri = u
                        break
                if matched_uri:
                    break
            if matched_uri == "content://sms":
                sensitive_callees.append((callee_idx, ("读取短信库", "短信内容", ["5.7.4.1"], "需实测"), "ContentResolver.query(sms)"))
            elif matched_uri == "content://com.android.contacts":
                sensitive_callees.append((callee_idx, ("查询联系人", "通讯录", ["5.7.6.1"], "需实测"), "ContentResolver.query(contacts)"))
            elif matched_uri == "content://call_log":
                sensitive_callees.append((callee_idx, ("读取通话记录", "通话记录", ["5.7.5.1"], "需实测"), "ContentResolver.query(call_log)"))

    # 4) 回溯 1~2 层调用链（优先保留 2 层调用链以揭示包装函数入口）
    chains: List[Dict[str, Any]] = []
    seen_chain: Set[str] = set()
    for sink_idx, (label, info, rules, suggested), sink_api in sensitive_callees:
        for hop1 in reverse_edges.get(sink_idx, [])[:8]:
            h1_cls, h1_m = reader.get_method(hop1)
            if not h1_cls or not h1_m:
                continue
            hop2_list = [h2 for h2 in reverse_edges.get(hop1, [])[:6] if h2 != hop1 and h2 != sink_idx]
            if hop2_list:
                for hop2 in hop2_list:
                    h2_cls, h2_m = reader.get_method(hop2)
                    if not h2_cls or not h2_m:
                        continue
                    chain_str = f"{h2_cls}.{h2_m} → {h1_cls}.{h1_m} → {sink_api}"
                    if chain_str in seen_chain or len(chains) >= _MAX_CALL_CHAINS:
                        continue
                    seen_chain.add(chain_str)
                    owner = _attribute_caller(h2_cls)
                    if owner == "app":
                        owner = _attribute_caller(h1_cls)
                    chains.append({
                        "chain": chain_str,
                        "hops": 2,
                        "api": sink_api,
                        "label": label,
                        "info": info,
                        "rules": list(rules),
                        "suggested": suggested,
                        "owner": owner,
                        "dex": dex_name,
                    })
            else:
                chain_str = f"{h1_cls}.{h1_m} → {sink_api}"
                if chain_str in seen_chain or len(chains) >= _MAX_CALL_CHAINS:
                    continue
                seen_chain.add(chain_str)
                chains.append({
                    "chain": chain_str,
                    "hops": 1,
                    "api": sink_api,
                    "label": label,
                    "info": info,
                    "rules": list(rules),
                    "suggested": suggested,
                    "owner": _attribute_caller(h1_cls),
                    "dex": dex_name,
                })

    # 敏感静态字段读取线索（如 Build.SERIAL / MediaStore 相册 URI）
    for midx, flist in method_fields.items():
        c_cls, c_m = reader.get_method(midx)
        if not c_cls or not c_m:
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
                "dex": dex_name,
            })

    return {
        "callChains": chains,
        "schedulingCalls": scheduling_hits,
        "methodsScanned": methods_scanned,
        "truncated": truncated,
        "endpoints": eps,
        "error": "",
    }


def analyze_apk_dex_graph(zf: zipfile.ZipFile, *, max_dex_bytes: int = 80 * 1024 * 1024,
                          max_total_bytes: int = 160 * 1024 * 1024) -> Dict[str, Any]:
    """扫描 APK 内全部 DEX 文件并聚合调用链、自启动调度点与网络端点。"""
    all_chains: List[Dict[str, Any]] = []
    seen_chains: Set[str] = set()
    all_sched: List[Dict[str, str]] = []
    seen_sched: Set[Tuple[str, str]] = set()
    ep_parts: List[Dict[str, Any]] = []
    scanned_dex: List[str] = []
    methods_scanned = 0
    truncated = False
    total_read = 0

    try:
        infos = [i for i in zf.infolist() if safe_name(i.filename) and i.filename.lower().endswith(".dex")]
    except ZIP_ERRORS:
        infos = []

    for info in infos:
        if info.file_size > max_dex_bytes or total_read >= max_total_bytes:
            truncated = True
            continue
        try:
            with zf.open(info) as fh:
                raw = fh.read(min(max_dex_bytes + 1, max_total_bytes - total_read + 1))
        except ZIP_ERRORS:
            continue
        if len(raw) > max_dex_bytes or total_read + len(raw) > max_total_bytes:
            truncated = True
            continue
        total_read += len(raw)
        res = analyze_dex_bytes(raw, dex_name=info.filename)
        if res.get("error"):
            continue
        scanned_dex.append(info.filename)
        methods_scanned += int(res.get("methodsScanned") or 0)
        if res.get("truncated"):
            truncated = True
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
        if res.get("endpoints"):
            ep_parts.append(res["endpoints"])

    return {
        "callChains": all_chains,
        "schedulingCalls": all_sched,
        "scannedDex": scanned_dex,
        "methodsScanned": methods_scanned,
        "truncated": truncated,
        "endpoints": endpoints_mod.merge_endpoints(*ep_parts) if ep_parts else {"urls": [], "httpsUrls": [], "httpUrls": [], "domains": []},
    }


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


__all__ = ["analyze_dex_bytes", "analyze_apk_dex_graph", "extract_autostart_signals"]
