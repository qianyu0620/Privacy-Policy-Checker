"""Android 二进制 XML（AXML）解析器 —— 只读、纯 stdlib。

APK 里的 AndroidManifest.xml 不是文本，而是 AXML：
一个 chunk 序列（字符串池 + 资源 id 表 + 一串 XML 节点），
字符串全部按「池索引」引用，属性值还可能被**资源 id**（如 0x0101021b）代替，
所以想拿到 android:name / android:permission 必须同时解析字符串池和资源映射。

本模块只做「把 AXML 变成一棵可遍历的轻量节点树」，
不执行任何代码、不联网、不做 zip 解压（调用方给 bytes）。
遇到任何结构异常一律抛 AxmlError，由上层降级成「无法解析」，
绝不让一个畸形清单把整次分析搞崩。

参考文档：Android 源码 frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h
（ResStringPool / ResXMLTree 的 chunk 布局）
"""
from __future__ import annotations

import struct
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

# ---------------------------------------------------------------------------
# chunk 类型
# ---------------------------------------------------------------------------
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

# Res_value 数据类型
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12

# 平台命名空间：只有 android: 命名空间的属性才是系统属性，
# 应用自定义属性（如 com.x.y:name）不能当 android:name 用。
ANDROID_NS = "http://schemas.android.com/apk/res/android"

# 常用的系统属性资源 id → 属性名。
# 资源映射表（RES_XML_RESOURCE_MAP）给出「属性在池里的下标 → 资源 id」，
# 这里的表把资源 id 翻译回可读名，避免只靠字符串池里那个空名字。
_ANDROID_ATTR_IDS = {
    0x01010000: "theme",
    0x01010001: "label",
    0x01010002: "icon",
    0x01010003: "name",
    0x01010006: "permission",
    0x01010007: "readPermission",
    0x01010008: "writePermission",
    0x01010009: "protectionLevel",
    0x0101000B: "sharedUserId",
    0x0101000E: "enabled",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010011: "process",
    0x01010012: "taskAffinity",
    0x01010013: "multiprocess",
    0x01010018: "authorities",
    0x01010019: "syncable",
    0x0101001A: "initOrder",
    0x0101001B: "grantUriPermissions",
    0x0101001D: "launchMode",
    0x0101001E: "screenOrientation",
    0x0101001F: "configChanges",
    0x01010024: "value",
    0x01010025: "resource",
    0x01010026: "mimeType",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x01010202: "targetActivity",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010271: "maxSdkVersion",
    0x01010280: "allowBackup",
    0x0101028E: "required",
    0x010102B7: "installLocation",
    0x010102D3: "hardwareAccelerated",
    0x0101035A: "largeHeap",
    0x010103AF: "supportsRtl",
    0x010104EA: "extractNativeLibs",
    0x010104EB: "fullBackupContent",
    0x010104EC: "usesCleartextTraffic",
    0x01010527: "networkSecurityConfig",
    0x0101052C: "roundIcon",
    0x01010572: "compileSdkVersion",
    0x01010573: "compileSdkVersionCodename",
    0x0101057A: "appComponentFactory",
    0x01010591: "isSplitRequired",
    0x01010599: "foregroundServiceType",
    0x01010603: "requestLegacyExternalStorage",
    0x01010614: "preserveLegacyExternalStorage",
    0x0101063E: "dataExtractionRules",
    0x01010644: "usesPermissionFlags",
    0x0101065B: "localeConfig",
}


class AxmlError(ValueError):
    """AXML 结构异常（截断、chunk 越界、池索引越界等）。"""


@dataclass
class AxmlAttr:
    ns: str
    name: str
    resource_id: int
    raw: str
    # 解析后的值：字符串 / 整数 / 布尔 / None（引用未解析）
    value: object = None
    type: int = TYPE_NULL
    data: int = 0

    def as_text(self) -> str:
        """归一成字符串，供关键词比对与报告展示。"""
        if self.raw:
            return self.raw
        v = self.value
        if isinstance(v, bool):
            return "true" if v else "false"
        if v is None:
            return ""
        return str(v)


@dataclass
class AxmlNode:
    tag: str
    ns: str = ""
    attrs: List[AxmlAttr] = field(default_factory=list)
    children: List["AxmlNode"] = field(default_factory=list)
    parent: Optional["AxmlNode"] = None
    text: str = ""

    # -- 属性读取 ---------------------------------------------------------
    def attr(self, name: str, ns: Optional[str] = ANDROID_NS) -> Optional[AxmlAttr]:
        """按属性名取（默认只在 android: 命名空间里找）。"""
        for a in self.attrs:
            if a.name != name:
                continue
            if ns is None or a.ns == ns:
                return a
        return None

    def value(self, name: str, default: str = "", ns: Optional[str] = ANDROID_NS) -> str:
        a = self.attr(name, ns)
        return a.as_text() if a is not None else default

    def ref_or_value(self, name: str, default: str = "", ns: Optional[str] = ANDROID_NS) -> str:
        a = self.attr(name, ns)
        if a is None:
            return default
        txt = a.as_text()
        if txt:
            return txt
        if a.type == TYPE_REFERENCE and a.data:
            return "@0x%08x" % a.data
        return default

    def flag(self, name: str, default: bool = False) -> bool:
        a = self.attr(name)
        if a is None:
            return default
        if isinstance(a.value, bool):
            return a.value
        if a.type == TYPE_INT_BOOLEAN and isinstance(a.value, int):
            return a.value != 0
        text = a.as_text().strip().lower()
        if text in ("true", "1"):
            return True
        if text in ("false", "0"):
            return False
        return default

    # -- 遍历 -------------------------------------------------------------
    def walk(self) -> Iterator["AxmlNode"]:
        stack = [self]
        while stack:
            cur = stack.pop()
            yield cur
            if cur.children:
                stack.extend(reversed(cur.children))

    def find_all(self, tag: str) -> List["AxmlNode"]:
        return [n for n in self.walk() if n.tag == tag]

    def find(self, tag: str) -> Optional["AxmlNode"]:
        for n in self.walk():
            if n.tag == tag:
                return n
        return None


# ---------------------------------------------------------------------------
# 底层读取
# ---------------------------------------------------------------------------

def _u16(buf: bytes, off: int) -> int:
    if off + 2 > len(buf):
        raise AxmlError("read u16 past end")
    return struct.unpack_from("<H", buf, off)[0]


def _u32(buf: bytes, off: int) -> int:
    if off + 4 > len(buf):
        raise AxmlError("read u32 past end")
    return struct.unpack_from("<I", buf, off)[0]


def _chunk_header(buf: bytes, off: int) -> Tuple[int, int, int]:
    """返回 (type, header_size, size)，并做越界校验。"""
    ctype = _u16(buf, off)
    hsize = _u16(buf, off + 2)
    size = _u32(buf, off + 4)
    if hsize < 8 or size < hsize:
        raise AxmlError("bad chunk header at %d" % off)
    if off + size > len(buf):
        raise AxmlError("chunk overruns buffer at %d" % off)
    return ctype, hsize, size


_MAX_STRING_POOL_COUNT = 2_000_000


class _StringPool:
    """ResStringPool：UTF-8 与 UTF-16 两种编码都要支持。

    真实 APK 里两种都会出现（aapt 默认 UTF-8，部分混淆工具写 UTF-16），
    只实现 UTF-8 会在某些样本上静默丢字符串。
    """

    def __init__(self, buf: bytes, off: int):
        ctype, hsize, size = _chunk_header(buf, off)
        if ctype != RES_STRING_POOL_TYPE:
            raise AxmlError("expected string pool, got 0x%04x" % ctype)
        if hsize < 28 or size < 28:
            raise AxmlError("string pool header too small: %d" % hsize)
        self.count = _u32(buf, off + 8)
        if self.count > _MAX_STRING_POOL_COUNT:
            raise AxmlError("string pool count exceeds limit: %d" % self.count)
        self.flags = _u32(buf, off + 16)
        self.strings_start = _u32(buf, off + 20)
        if self.strings_start < hsize:
            raise AxmlError("string pool strings_start before header end")
        self.utf8 = bool(self.flags & 0x100)
        self.end = off + size
        # 索引表紧跟在 header 之后；按需解包偏移避免大 resources.arsc 预分配数十万 int 列表
        idx_off = off + hsize
        if idx_off + self.count * 4 > self.end:
            raise AxmlError("string pool index overruns chunk")
        self._idx_off = idx_off
        self._base = off + self.strings_start
        self._buf = buf
        self._cache: Dict[int, str] = {}

    def get(self, index: int) -> str:
        if index < 0 or index >= self.count:
            return ""
        cached = self._cache.get(index)
        if cached is not None:
            return cached
        rel_off = _u32(self._buf, self._idx_off + index * 4)
        pos = self._base + rel_off
        text = ""
        try:
            text = self._read_utf8(pos) if self.utf8 else self._read_utf16(pos)
        except (AxmlError, IndexError, struct.error):
            text = ""
        self._cache[index] = text
        return text

    def _read_utf8(self, pos: int) -> str:
        buf = self._buf
        if pos >= self.end:
            raise AxmlError("string overruns pool")
        # UTF-8 池：先是 1~2 字节的「字符数」，再是 1~2 字节的「字节数」
        n = buf[pos]
        pos += 2 if n & 0x80 else 1
        if pos >= self.end:
            raise AxmlError("string overruns pool")
        ln = buf[pos]
        if ln & 0x80:
            if pos + 2 > self.end:
                raise AxmlError("string overruns pool")
            ln = ((ln & 0x7F) << 8) | buf[pos + 1]
            pos += 2
        else:
            pos += 1
        if pos + ln > self.end:
            raise AxmlError("string overruns pool")
        return buf[pos:pos + ln].decode("utf-8", "replace")

    def _read_utf16(self, pos: int) -> str:
        buf = self._buf
        if pos + 2 > self.end:
            raise AxmlError("string overruns pool")
        ln = _u16(buf, pos)
        pos += 2
        if ln & 0x8000:
            if pos + 2 > self.end:
                raise AxmlError("string overruns pool")
            ln = ((ln & 0x7FFF) << 16) | _u16(buf, pos)
            pos += 2
        if pos + ln * 2 > self.end:
            raise AxmlError("string overruns pool")
        return buf[pos:pos + ln * 2].decode("utf-16-le", "replace")


# ---------------------------------------------------------------------------
# 解析
# ---------------------------------------------------------------------------

def parse(buf: bytes) -> AxmlNode:
    """把 AXML 字节解析成节点树，返回一个虚拟的根节点（tag == "#document"）。

    结构非法的 manifest（截断/加密/非 AXML）抛 AxmlError。
    """
    if not isinstance(buf, (bytes, bytearray)):
        raise AxmlError("expected bytes")
    buf = bytes(buf)
    if len(buf) < 8:
        raise AxmlError("buffer too small")
    ctype, _hsize, size = _chunk_header(buf, 0)
    if ctype != RES_XML_TYPE:
        raise AxmlError("not an AXML document (type 0x%04x)" % ctype)

    MAX_TREE_DEPTH = 256
    root = AxmlNode(tag="#document")
    stack: List[AxmlNode] = [root]
    pool: Optional[_StringPool] = None
    res_map: List[int] = []

    off = _hsize
    while off < size:
        ctype, hsize, csize = _chunk_header(buf, off)
        if ctype == RES_STRING_POOL_TYPE:
            pool = _StringPool(buf, off)
        elif ctype == RES_XML_RESOURCE_MAP:
            n = (csize - hsize) // 4
            res_map = [_u32(buf, off + hsize + i * 4) for i in range(n)]
        elif ctype == RES_XML_START_ELEMENT:
            if pool is None:
                raise AxmlError("element before string pool")
            if len(stack) > MAX_TREE_DEPTH:
                raise AxmlError("AXML tree depth exceeds %d" % MAX_TREE_DEPTH)
            node = _read_start_element(buf, off, hsize, csize, pool, res_map)
            stack[-1].children.append(node)
            node.parent = stack[-1]
            stack.append(node)
        elif ctype == RES_XML_END_ELEMENT:
            if len(stack) > 1:
                stack.pop()
        elif ctype == RES_XML_CDATA:
            if pool is not None and len(stack) > 1 and off + hsize + 4 <= off + csize:
                t_idx = _u32(buf, off + hsize)
                t_val = pool.get(t_idx)
                if t_val:
                    stack[-1].text = (stack[-1].text + t_val) if stack[-1].text else t_val
        # START_NAMESPACE / END_NAMESPACE：本工具不需要
        off += csize

    return root


def _read_start_element(buf: bytes, off: int, hsize: int, csize: int,
                        pool: _StringPool, res_map: List[int]) -> AxmlNode:
    # ResXMLTree_attrExt 紧跟在 chunk header 之后：
    #   ns(4) name(4) attributeStart(2) attributeSize(2) attributeCount(2) ...
    chunk_end = off + csize
    ext = off + hsize
    if ext + 14 > chunk_end:
        raise AxmlError("truncated start element")
    ns_idx = _u32(buf, ext)
    name_idx = _u32(buf, ext + 4)
    attr_start = _u16(buf, ext + 8)
    attr_size = _u16(buf, ext + 10)
    attr_count = _u16(buf, ext + 12)

    tag = pool.get(name_idx)
    node = AxmlNode(tag=tag, ns=pool.get(ns_idx))

    if attr_count == 0:
        return node
    if attr_size < 20:
        raise AxmlError("bad attribute size %d" % attr_size)

    base = ext + attr_start
    if attr_start < 14 or base + attr_count * attr_size > chunk_end:
        raise AxmlError("attributes overrun start element chunk")
    for i in range(attr_count):
        a = base + i * attr_size
        a_ns = pool.get(_u32(buf, a))
        a_name_idx = _u32(buf, a + 4)
        a_name = pool.get(a_name_idx)
        a_raw = _u32(buf, a + 8)
        vtype = buf[a + 15]
        vdata = _u32(buf, a + 16)

        # 属性名优先用资源映射表翻译：混淆过的名单靠池里的空字符串
        rid = res_map[a_name_idx] if a_name_idx < len(res_map) else 0
        if rid:
            a_name = _ANDROID_ATTR_IDS.get(rid, a_name)

        raw = pool.get(a_raw) if a_raw != 0xFFFFFFFF else ""
        value = _typed_value(vtype, vdata, pool)
        node.attrs.append(AxmlAttr(ns=a_ns, name=a_name, resource_id=rid,
                                   raw=raw, value=value, type=vtype, data=vdata))
    return node


def _typed_value(vtype: int, vdata: int, pool: _StringPool):
    if vtype == TYPE_STRING:
        return pool.get(vdata)
    if vtype == TYPE_INT_BOOLEAN:
        return vdata != 0
    if vtype in (TYPE_INT_DEC, TYPE_INT_HEX):
        # 有符号：Res_value 里的整数是 int32，遇到 -1 之类要还原
        return vdata - 0x100000000 if vdata >= 0x80000000 else vdata
    if vtype == TYPE_REFERENCE:
        return None  # 指向资源，未解析
    if vtype == TYPE_NULL:
        return None
    return vdata


# ---------------------------------------------------------------------------
# 语义层：把 manifest 树整理成本工具真正要用的东西
# ---------------------------------------------------------------------------

@dataclass
class UsesPermission:
    name: str
    required: bool = True
    max_sdk: Optional[int] = None


@dataclass
class Component:
    kind: str            # activity / service / receiver / provider
    name: str
    exported: Optional[bool] = None
    permission: str = ""
    read_permission: str = ""
    write_permission: str = ""
    authorities: str = ""
    intent_actions: List[str] = field(default_factory=list)


@dataclass
class Manifest:
    package: str = ""
    version_name: str = ""
    version_code: int = 0
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None
    shared_user_id: str = ""
    debuggable: bool = False
    allow_backup: Optional[bool] = None
    uses_cleartext: Optional[bool] = None
    network_security_config: str = ""
    application_name: str = ""
    app_label: str = ""
    app_label_ref: str = ""
    meta_data: Dict[str, str] = field(default_factory=dict)
    permissions: List[UsesPermission] = field(default_factory=list)
    declared_permissions: List[str] = field(default_factory=list)  # <permission> 自定义
    components: List[Component] = field(default_factory=list)
    features: List[str] = field(default_factory=list)
    queries_packages: List[str] = field(default_factory=list)
    queries_intents: List[str] = field(default_factory=list)

    def permission_names(self) -> List[str]:
        return [p.name for p in self.permissions if p.name]

    def to_dict(self) -> dict:
        return {
            "package": self.package,
            "versionName": self.version_name,
            "versionCode": self.version_code,
            "minSdk": self.min_sdk,
            "targetSdk": self.target_sdk,
            "sharedUserId": self.shared_user_id,
            "debuggable": self.debuggable,
            "allowBackup": self.allow_backup,
            "usesCleartextTraffic": self.uses_cleartext,
            "networkSecurityConfig": self.network_security_config,
            "applicationName": self.application_name,
            "label": self.app_label,
            "labelRef": self.app_label_ref,
            "metaData": dict(self.meta_data),
            "permissions": [p.name for p in self.permissions],
            "customPermissions": list(self.declared_permissions),
            "features": list(self.features),
            "queriesPackages": list(self.queries_packages),
            "queriesIntents": list(self.queries_intents),
            "components": [
                {
                    "kind": c.kind, "name": c.name, "exported": c.exported,
                    "permission": c.permission, "authorities": c.authorities,
                    "intentActions": c.intent_actions,
                    **({"readPermission": c.read_permission} if c.read_permission else {}),
                    **({"writePermission": c.write_permission} if c.write_permission else {}),
                }
                for c in self.components
            ],
        }


_COMPONENT_TAGS = {
    "activity": "activity",
    "activity-alias": "activity",
    "service": "service",
    "receiver": "receiver",
    "provider": "provider",
}

_INT_SDK = {
    "minSdkVersion", "targetSdkVersion", "maxSdkVersion", "versionCode",
}


def read_manifest(buf: bytes) -> Manifest:
    """解析 AndroidManifest.xml 字节，返回语义化结构。"""
    root = parse(buf)
    mani = root.find("manifest")
    m = Manifest()
    if mani is None:
        raise AxmlError("no <manifest> element")

    m.package = mani.value("package", ns=None)
    m.version_name = _coerce_str(mani.value("versionName"))
    m.version_code = _coerce_int(mani.value("versionCode"), 0)
    m.shared_user_id = mani.value("sharedUserId")

    uses_sdk = mani.find("uses-sdk")
    if uses_sdk is not None:
        m.min_sdk = _coerce_int(uses_sdk.value("minSdkVersion"), None)
        m.target_sdk = _coerce_int(uses_sdk.value("targetSdkVersion"), None)

    app = mani.find("application")
    if app is not None:
        m.debuggable = app.flag("debuggable", False)
        if app.attr("allowBackup") is not None:
            m.allow_backup = app.flag("allowBackup", True)
        if app.attr("usesCleartextTraffic") is not None:
            m.uses_cleartext = app.flag("usesCleartextTraffic", False)
        m.network_security_config = app.ref_or_value("networkSecurityConfig")
        raw_app_name = _coerce_str(app.value("name")).strip()
        if raw_app_name.startswith(".") and m.package:
            raw_app_name = m.package + raw_app_name
        m.application_name = raw_app_name
        m.app_label = _coerce_str(app.value("label"))
        if not m.app_label:
            m.app_label_ref = app.ref_or_value("label")

        # <meta-data>：application 直属优先于组件子节点（用于破壳还原 SDK Key / realApplication）
        direct_meta = [ch for ch in app.children if ch.tag == "meta-data"]
        other_meta = [nd for nd in app.find_all("meta-data") if nd not in direct_meta]
        for mnode in direct_meta + other_meta:
            if len(m.meta_data) >= 400:
                break
            mk = _coerce_str(mnode.value("name")).strip()
            if not mk or mk in m.meta_data:
                continue
            mv = mnode.ref_or_value("value") or mnode.ref_or_value("resource")
            m.meta_data[mk] = _coerce_str(mv)

        # 组件：只看 application 的直接子节点（这层里可能还嵌 intent-filter）
        for child in app.children:
            kind = _COMPONENT_TAGS.get(child.tag)
            if not kind:
                continue
            exported = None
            if child.attr("exported") is not None:
                exported = child.flag("exported", False)
            comp = Component(
                kind=kind,
                name=child.value("name"),
                exported=exported,
                permission=child.value("permission"),
                read_permission=child.value("readPermission") if kind == "provider" else "",
                write_permission=child.value("writePermission") if kind == "provider" else "",
                authorities=child.value("authorities"),
            )
            for flt in child.find_all("intent-filter"):
                for act in flt.find_all("action"):
                    name = act.value("name")
                    if name:
                        comp.intent_actions.append(name)
            m.components.append(comp)

    for node in mani.find_all("uses-permission"):
        name = node.value("name")
        if not name:
            continue
        m.permissions.append(UsesPermission(
            name=name,
            required=node.flag("required", True),
            max_sdk=_coerce_int(node.value("maxSdkVersion"), None),
        ))
    # uses-permission-sdk-23 也是真实存在的声明方式
    for node in mani.find_all("uses-permission-sdk-23"):
        name = node.value("name")
        if name and name not in m.permission_names():
            m.permissions.append(UsesPermission(name=name, required=True))

    for node in mani.find_all("permission"):
        name = node.value("name")
        if name:
            m.declared_permissions.append(name)

    for node in mani.find_all("uses-feature"):
        name = node.value("name")
        if name and name not in m.features:
            m.features.append(name)

    for qnode in mani.find_all("queries"):
        for pkg_node in qnode.find_all("package"):
            pname = pkg_node.value("name")
            if pname and pname not in m.queries_packages:
                m.queries_packages.append(pname)
        for inode in qnode.find_all("intent"):
            for act in inode.find_all("action"):
                aname = act.value("name")
                if aname and aname not in m.queries_intents:
                    m.queries_intents.append(aname)

    return m


def _coerce_str(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _coerce_int(value, default):
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def parse_network_security_config(buf: bytes) -> Optional[Dict[str, Any]]:
    """解析 Android network_security_config.xml（支持编译后 AXML 与明文 XML）。"""
    if not isinstance(buf, (bytes, bytearray)) or not buf:
        return None
    raw = bytes(buf)
    base_cleartext = False
    cleartext_domains: List[str] = []
    seen_domains = set()
    trust_user_certs = False
    debug_user_certs = False

    def _add_domain(val: str) -> None:
        d = (val or "").strip()
        if d and d not in seen_domains and len(cleartext_domains) < 20:
            seen_domains.add(d)
            cleartext_domains.append(d)

    def _bool_attr(val: str) -> bool:
        return (val or "").strip().lower() in ("true", "1")

    try:
        root = parse(raw)
        nsc = root.find("network-security-config")
        if nsc is None:
            return None

        def _has_user_cert_axml(node: AxmlNode) -> bool:
            for c in node.find_all("certificates"):
                src = c.value("src", ns=None) or c.value("src")
                if (src or "").strip().lower() == "user":
                    return True
            return False

        def _walk_dc_axml(node: AxmlNode, inherited_clear: bool = False) -> None:
            nonlocal trust_user_certs
            attr = node.attr("cleartextTrafficPermitted", ns=None) or node.attr("cleartextTrafficPermitted")
            dc_clear = inherited_clear if attr is None else node.flag("cleartextTrafficPermitted", False) if attr.ns == ANDROID_NS else _bool_attr(attr.as_text())
            if dc_clear:
                for ch in node.children:
                    if ch.tag == "domain":
                        _add_domain(ch.text)
            if _has_user_cert_axml(node):
                trust_user_certs = True
            for ch in node.children:
                if ch.tag == "domain-config":
                    _walk_dc_axml(ch, dc_clear)

        for ch in nsc.children:
            if ch.tag == "base-config":
                attr = ch.attr("cleartextTrafficPermitted", ns=None) or ch.attr("cleartextTrafficPermitted")
                if attr is not None:
                    is_clear = ch.flag("cleartextTrafficPermitted", False) if attr.ns == ANDROID_NS else _bool_attr(attr.as_text())
                    if is_clear:
                        base_cleartext = True
                if _has_user_cert_axml(ch):
                    trust_user_certs = True
            elif ch.tag == "domain-config":
                _walk_dc_axml(ch, False)
            elif ch.tag == "debug-overrides":
                if _has_user_cert_axml(ch):
                    debug_user_certs = True
    except AxmlError:
        if raw.lstrip()[:1] != b"<":
            return None
        try:
            et_root = ET.fromstring(raw.decode("utf-8", "replace"))
        except (ET.ParseError, ValueError):
            return None
        tag_name = et_root.tag.rsplit("}", 1)[-1]
        if tag_name != "network-security-config":
            return None

        def _et_has_user_cert(elem: ET.Element) -> bool:
            for c in elem.iter():
                if c.tag.rsplit("}", 1)[-1] == "certificates":
                    if (c.attrib.get("src") or "").strip().lower() == "user":
                        return True
            return False

        def _walk_dc_et(elem: ET.Element, inherited_clear: bool = False) -> None:
            nonlocal trust_user_certs
            raw_attr = elem.attrib.get("cleartextTrafficPermitted")
            dc_clear = inherited_clear if raw_attr is None else _bool_attr(raw_attr)
            if dc_clear:
                for ch in elem:
                    if ch.tag.rsplit("}", 1)[-1] == "domain" and ch.text:
                        _add_domain(ch.text)
            if _et_has_user_cert(elem):
                trust_user_certs = True
            for ch in elem:
                if ch.tag.rsplit("}", 1)[-1] == "domain-config":
                    _walk_dc_et(ch, dc_clear)

        for ch in et_root:
            cname = ch.tag.rsplit("}", 1)[-1]
            if cname == "base-config":
                if _bool_attr(ch.attrib.get("cleartextTrafficPermitted", "")):
                    base_cleartext = True
                if _et_has_user_cert(ch):
                    trust_user_certs = True
            elif cname == "domain-config":
                _walk_dc_et(ch, False)
            elif cname == "debug-overrides":
                if _et_has_user_cert(ch):
                    debug_user_certs = True

    return {
        "baseCleartext": base_cleartext,
        "cleartextDomains": cleartext_domains,
        "trustUserCerts": trust_user_certs,
        "debugUserCerts": debug_user_certs,
    }


def parse_manifest_safe(buf: bytes):
    """解析失败不抛异常，返回 (Manifest|None, error_message)。"""
    try:
        return read_manifest(buf), ""
    except AxmlError as exc:
        return None, str(exc)
    except Exception as exc:  # 防御：任何未预期的结构问题都降级
        return None, "%s: %s" % (type(exc).__name__, exc)
