# -*- coding: utf-8 -*-
"""隐私政策内含 SDK / 应用链接提取、可达性探测与对端正文分析。

职责
----
1. 从 Policy（正文 + docx/pdf 超链接注解）、第三方 SDK 清单文本及安装包
   policyEntry.urls 中提取、清洗、去重 HTTP(S) 链接，并识别角色
   （sdk_list / sdk_policy / app_policy）与主体名称。
2. 并发调用 fetch.probe_url() 探测公网链接可达性，区分：
   - ok_policy / ok_other（正常访问，提取数据采集类别与完整句摘录）
   - ok_spa（JS 空壳页，需浏览器复核）
   - restricted（HTTP 401/403/429，访问受限，需浏览器复核，不误判为死链）
   - broken / timeout / blocked_local
3. 为 AI 研判生成精简核验简报（format_links_brief），并为无 AI 模式提供
   温和的规则层补充说明（apply_link_notes，只降级至「待核实」，不自动判「不符合」）。
"""
import re
import threading
import time
from collections import OrderedDict
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait as futures_wait
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import fetch as fetch_mod
from . import sdk as sdk_mod

# 仅匹配 ASCII 合法 URL 字符（排除 Markdown 括号 [] 与分号 ; 等常见分隔符）
_URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#@!$&()*+=%]+", re.I)
# Markdown 显式链接 [锚文本](URL) 的目标允许含未编码中文路径
_MD_LINK_RE = re.compile(
    r"\[([^\[\]\n]{1,120})\]\(\s*(https?://[^\s()\[\]<>\"']+)\s*\)",
    re.I,
)
_ITEM_HEADER_RE = re.compile(r"^\s*(?:[(（]?\d{1,3}[)）.、]|•|·|-|\*)\s*\S")
_SECTION_HEADING_RE = re.compile(
    r"^\s*(?:[一二三四五六七八九十]+[、.．]|[（(][一二三四五六七八九十]+[)）]|第[一二三四五六七八九十百\d]+[章节部分篇条])"
)
_SECTION_TITLE_WORDS = ("目录", "清单", "章节", "我们如何", "引言", "总则", "附则", "联系我们")
_SDK_NAME_KV_EXTRACT_RE = re.compile(
    r"^\s*(?:SDK\s*名称|第三方\s*(?:SDK\s*)?名称|插件名称|组件名称|合作方名称|名称)\s*[：:]\s*(.+)$",
    re.I,
)
_CATEGORY_CELL_RE = re.compile(
    r"^(?:[\u4e00-\u9fff]{2,10}(?:类|类型|服务|功能)|推送|统计|定位|地图|支付|分享|登录|安全|风控|广告|客服)$"
)
_ADVERSATIVE_RE = re.compile(r"(?:但是|不过|除外|除了|除非|但)")
_SENT_BOUND_RE = re.compile(r"[。；！？\n]")

_IGNORED_DOMAINS = (
    "schemas.openxmlformats.org",
    "www.w3.org",
    "w3.org",
    "purl.org",
    "schemas.android.com",
    "ns.adobe.com",
    "beian.miit.gov.cn",
    "miit.gov.cn",
    "mps.gov.cn",
    "12377.cn",
    "12321.cn",
    "cac.gov.cn",
    "gov.cn",
)
_IGNORED_PREFIXES = (
    "apple.com/dtds",
    "www.apple.com/dtds",
)

_SDK_LIST_HINTS = (
    "第三方清单", "sdk清单", "第三方目录", "sdk目录", "共享清单",
    "第三方共享清单", "第三方信息共享", "合作方清单", "合作伙伴清单",
    "嵌入sdk", "接入sdk清单", "sdk-list", "sdklist", "sdk_list",
    "third-party", "thirdparty", "third_party", "sdk-directory",
)

_THIRD_PARTY_CONTEXT_MARKERS = (
    "sdk", "第三方", "合作方", "合作伙伴", "共享", "对外提供", "嵌入", "委托处理", "接入",
)
_KNOWN_SDK_VENDORS = (
    "bugly", "极光", "jpush", "友盟", "umeng", "高德", "amap", "baidumap",
    "百度地图", "百度定位", "腾讯地图", "qqconnect", "opensdk", "个推", "getui",
    "穿山甲", "pangle", "优量汇", "神策", "sensors", "growingio", "talkingdata",
    "firebase", "mob", "sharesdk", "openinstall", "shumei", "数美", "同盾",
    "网易易盾", "阿里云", "腾讯云", "华为hms", "hms", "mipush", "小米推送",
    "oppopush", "vivopush",
    "卓信", "zxid", "数盟", "shuzilm", "顶象", "dingxiang", "极验", "geetest",
    "诸葛", "zhuge", "数数", "thinkingdata", "热云", "reyun", "火山引擎",
    "volcengine", "applog", "快手", "kwad", "百青藤", "sigmob", "topon",
    "anythink", "tradplus", "京准通", "jadyun", "秒针", "miaozhen", "天翼",
    "移动认证", "cmic", "闪验", "shanyan", "个验", "秒验", "secverify",
    "融云", "rongcloud", "环信", "easemob", "云信", "声网", "agora",
    "即构", "zego", "trtc", "bytertc", "七鱼", "qiyukf", "美洽", "meiqia",
    "智齿", "sobot", "udesk", "七陌", "合合", "intsig", "旷视", "megvii",
    "商汤", "sensetime", "慧眼", "讯飞", "iflytek", "银联", "unionpay",
    "荣耀推送", "hihonor",
    "易道博识", "exocr", "梆梆", "everisk", "mpaas",
    "倍孜", "beizi", "博睿", "bonree", "岳鹰", "effirst",
    "图灵盾", "zoloz", "一砂", "esand", "信安世纪", "infosec",
)
_SDK_FUNC_WORDS = (
    "推送", "统计", "定位", "地图", "崩溃", "风控", "埋点", "广告",
)
_FIRST_PARTY_POLICY_RE = re.compile(
    r"(?:本应用|本软件|本平台|本服务|本小程序|本公众号|本服务号|本生活号|我们|本行|本公司)[^|。；\n]{0,14}《?(?:隐私政策|隐私权政策|个人信息保护政策|隐私协议)"
)
_FIRST_PARTY_AGREEMENT_MARKERS = (
    "用户服务协议", "用户协议", "服务协议", "服务条款",
    "儿童隐私", "儿童个人信息", "未成年人",
)
_GENERIC_META_LABELS = (
    "隐私政策链接", "隐私协议链接", "隐私权政策链接", "隐私政策地址", "官网链接",
    "官方网址", "运营方", "提供方", "开发者", "公司名称", "所属公司",
    "收集个人信息类型", "收集的信息", "使用目的", "使用场景", "个人信息类型",
    "链接", "地址", "详见",
)
_CONTEXT_SYNONYMS: Dict[str, Tuple[str, ...]] = {
    "地理位置": ("位置", "定位信息", "定位数据", "定位权限"),
    "应用安装列表": ("安装列表", "应用列表", "软件列表", "已安装应用", "应用信息"),
    "通讯录/通话/短信": ("通讯录", "联系人", "短信", "通话"),
    "IMEI/设备唯一标识": ("设备标识", "唯一标识", "设备识别"),
    "IMSI/SIM信息": ("sim", "运营商"),
    "OAID/广告标识": ("广告标识", "oaid", "idfa", "zxid", "卓信", "odid"),
    "MAC地址": ("mac",),
    "剪贴板": ("剪贴", "粘贴板"),
    "传感器信息": ("传感器", "加速度", "陀螺仪", "摇一摇", "重力"),
    "生物识别/人脸证照": ("人脸", "生物识别", "活体", "指纹", "声纹", "面容", "身份证"),
}

_GENERIC_ANCHORS = {
    "点击查看", "查看", "查看详情", "详情", "链接", "这里", "此处", "点此",
    "点击这里", "官网", "官方网站", "隐私政策", "隐私协议", "隐私权政策",
    "隐私声明", "服务协议", "用户协议", "更多", "地址", "网址", "下载",
    "查看隐私政策", "查看隐私协议", "查看隐私声明", "隐私政策链接",
    "隐私政策地址", "隐私权政策链接", "点击阅读", "阅读全文",
}

# 对端政策中识别的数据类别：(类别名, 关键词元组, 是否属于高敏需提示类别)
_REMOTE_DATA_CATEGORIES: List[Tuple[str, Tuple[str, ...], bool]] = [
    ("MAC地址", ("mac地址", "mac 地址", "mac address", "bssid", "wifi mac"), True),
    ("应用安装列表", ("应用安装列表", "已安装应用", "安装应用列表", "软件列表", "应用程序列表", "getinstalledpackages", "运行中进程", "应用列表"), True),
    ("剪贴板", ("剪贴板", "剪切板", "clipboard"), True),
    ("地理位置", ("地理位置", "位置信息", "经纬度", "gps", "精确位置", "粗略位置", "基站信息", "wifi定位"), True),
    ("通讯录/通话/短信", ("通讯录", "联系人信息", "通话记录", "短信内容", "sms", "call log"), True),
    ("IMEI/设备唯一标识", ("imei", "meid", "设备唯一标识", "设备识别码", "硬件序列号", "serial number", "udid", "idfa"), True),
    ("IMSI/SIM信息", ("imsi", "iccid", "sim卡信息", "sim序列号"), True),
    ("OAID/广告标识", ("oaid", "aaid", "vaid", "广告标识", "idfv", "gaid", "zxid", "卓信id", "odid"), True),
    ("Android ID", ("android id", "android_id", "安卓id"), True),
    ("IP地址", ("ip地址", "ip address"), False),
    ("设备型号/系统", ("设备型号", "操作系统版本", "设备品牌", "屏幕分辨率"), False),
    ("网络信息", ("网络类型", "网络状态", "运营商"), False),
    ("日志/崩溃信息", ("日志信息", "崩溃信息", "crash", "诊断数据", "错误日志"), False),
    ("传感器信息", ("传感器", "加速度", "陀螺仪", "摇一摇", "重力感应"), True),
    ("生物识别/人脸证照", ("人脸", "面部识别", "活体检测", "指纹识别", "声纹", "生物识别", "身份证照片", "银行卡号"), True),
]

_NEGATION_RE = re.compile(
    r"(不收集|不会收集|不获取|不会获取|不采集|不会采集|不读取|不会读取|不使用|不上传|不包含|未收集|未获取|无需)"
)

_EXCERPT_HINTS = (
    "收集", "采集", "获取", "使用目的", "个人信息", "设备", "位置", "imei",
    "oaid", "mac", "android id", "剪贴板", "应用列表", "通讯录", "共享", "sdk",
    "第三方", "存储", "保存", "撤回", "注销",
)

# 进程内 LRU/TTL 缓存（仅在未传自定义 fetcher 时启用）
_PROBE_CACHE_MAX = 256
_PROBE_CACHE_TTL = 900.0
_PROBE_CACHE: "OrderedDict[str, Tuple[float, Dict]]" = OrderedDict()
_CACHE_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# URL 清洗与分类
# ---------------------------------------------------------------------------

_HOME_ANCHORS = {"官网", "官方网站", "公司官网", "企业官网", "开发者官网", "网站首页", "首页"}
_POLICY_URL_WORDS = ("privacy", "policy", "agreement", "yinsi", "legal", "license", "sdk", "隐私", "协议", "声明", "条款")


def _clean_url(raw: str) -> str:
    u = (raw or "").strip().replace("&amp;", "&")
    if not u:
        return ""
    # 去掉尾部常见标点
    while u and u[-1] in ".,;:'\"!?<>、。，；：！？）】》":
        u = u[:-1]
    # 去掉不配对的尾括号/方括号
    while u.endswith(")") and u.count(")") > u.count("("):
        u = u[:-1]
    while u.endswith("]") and u.count("]") > u.count("["):
        u = u[:-1]
    if not re.match(r"^https?://", u, re.I):
        return ""
    try:
        sp = urlsplit(u)
    except Exception:
        return ""
    if not sp.hostname:
        return ""
    return u


def _url_key(url: str) -> str:
    try:
        sp = urlsplit(url)
        host = (sp.hostname or "").lower()
        port = (":%d" % sp.port) if sp.port and sp.port not in (80, 443) else ""
        path = sp.path.rstrip("/") or "/"
        q = ("?" + sp.query) if sp.query else ""
        return "%s://%s%s%s%s" % (sp.scheme.lower(), host, port, path, q)
    except Exception:
        return (url or "").strip().lower()


def _is_ignored_url(url: str) -> bool:
    try:
        sp = urlsplit(url)
    except Exception:
        return True
    host = (sp.hostname or "").lower()
    if not host:
        return True
    for dom in _IGNORED_DOMAINS:
        if host == dom or host.endswith("." + dom):
            return True
    hp = (host + sp.path).lower()
    for pfx in _IGNORED_PREFIXES:
        if hp.startswith(pfx):
            return True
    return False


def _classify_role(url: str, anchor: str, context: str, heading: str, source: str) -> str:
    low_url = (url or "").lower()
    low_anchor = (anchor or "").lower()
    low_ctx = (context or "").lower()
    low_head = (heading or "").lower()

    # 仅基于 URL、锚文本与链接所在当前段判断是否「独立 SDK 清单页」，
    # 避免「四、第三方 SDK 目录」章节标题或上方字段污染单个 SDK 链接。
    own_seg = low_ctx.split("|")[-1].strip() if "|" in low_ctx else low_ctx
    segs = [s.strip() for s in (context or "").split("|") if s.strip()]
    is_kv_or_table_sdk = (
        any(_SDK_NAME_KV_EXTRACT_RE.match(_strip_item_prefix(s)) for s in segs)
        or (len(segs) >= 3 and any(("sdk" in s.lower() or any(v in s.lower() for v in _KNOWN_SDK_VENDORS)) for s in segs[:-1]))
    )
    anchor_url_probe = re.sub(r"\s+", "", low_url + " " + low_anchor)
    own_probe = re.sub(r"\s+", "", " ".join((low_url, low_anchor, own_seg[:160])))
    explicit_list_anchor = (
        any(k in anchor_url_probe for k in _SDK_LIST_HINTS)
        or (("名单" in anchor_url_probe or "清单" in anchor_url_probe or "目录" in anchor_url_probe)
            and ("sdk" in anchor_url_probe or "第三方" in anchor_url_probe))
        or (bool(("sdk" in low_url or "third" in low_url)
                 and re.search(r"/(?:sdk[-_]?)?list\b|/catalog\b|/directory\b", low_url)))
    )
    if explicit_list_anchor:
        return "sdk_list"
    if not is_kv_or_table_sdk:
        if any(k in own_probe for k in _SDK_LIST_HINTS):
            return "sdk_list"
        if ("名单" in own_probe or "清单" in own_probe or "目录" in own_probe) and ("sdk" in own_probe or "第三方" in own_probe):
            return "sdk_list"

    if source == "sdk_text":
        return "sdk_policy"
    if source == "artifact_entry":
        return "app_policy"

    # 第一方协议保护：避免主政策提及「注册登录/支付」时把用户服务协议/儿童隐私声明误判为 SDK 政策
    anc_url = low_anchor + " " + low_url
    anc_ctx = low_anchor + " " + low_ctx
    has_direct_sdk = ("sdk" in anc_url) or any(v in anc_url for v in _KNOWN_SDK_VENDORS)
    if any(m in anc_ctx for m in _FIRST_PARTY_AGREEMENT_MARKERS) and not has_direct_sdk:
        return "app_policy"

    # 若文本明确指向本应用/本平台主隐私政策且非 URL 正文不含任何 SDK/第三方标记，
    # 不得仅因 URL 路径碰巧含 "sdk" 子串就归类为 sdk_policy。
    text_without_url = ((anchor or "") + " " + (context or "").replace(url or "", "")).lower()
    if (not any(m in low_head for m in _THIRD_PARTY_CONTEXT_MARKERS)
            and _FIRST_PARTY_POLICY_RE.search((anchor or "") + " " + (context or ""))
            and not ("sdk" in text_without_url
                     or any(v in text_without_url for v in _KNOWN_SDK_VENDORS)
                     or any(m in text_without_url for m in _THIRD_PARTY_CONTEXT_MARKERS))):
        return "app_policy"

    # 区分「厂商营销官网」：避免每行同时给官网+隐私政策时，首页挤占 max_links 探测配额
    anc_stripped = (anchor or "").strip().strip("《》\"'“”")
    is_home_label = anc_stripped in _HOME_ANCHORS
    is_home_prefix = False
    if context and url in context:
        idx_u = context.find(url)
        before_u = context[max(0, idx_u - 16):idx_u]
        is_home_prefix = bool(re.search(r"(?:官网|官方网站|官网链接|官方网址)\s*[：:]\s*$", before_u))
    is_bare_home = False
    try:
        sp_u = urlsplit(url)
        if sp_u.path in ("", "/") and not sp_u.query:
            if not any(w in (low_url + " " + low_anchor) for w in _POLICY_URL_WORDS):
                is_bare_home = True
    except Exception:
        pass
    if (is_home_label or is_home_prefix) and not any(w in (low_url + " " + low_anchor) for w in ("privacy", "policy", "yinsi", "隐私")):
        return "vendor_home"

    all_hint_blob = low_anchor + " " + low_url + " " + low_ctx
    if is_bare_home and any(m in (low_head + " " + low_ctx) for m in _THIRD_PARTY_CONTEXT_MARKERS + _KNOWN_SDK_VENDORS):
        return "vendor_home"
    if "sdk" in all_hint_blob or any(v in all_hint_blob for v in _KNOWN_SDK_VENDORS):
        return "sdk_policy"
    if any(m in (low_head + " " + low_ctx) for m in _THIRD_PARTY_CONTEXT_MARKERS):
        if any(w in all_hint_blob for w in _SDK_FUNC_WORDS) or "隐私" in all_hint_blob or "privacy" in all_hint_blob:
            return "sdk_policy"
    return "app_policy"


def _strip_item_prefix(s: str) -> str:
    return re.sub(r"^\s*(?:[(（]?\d{1,3}[)）.、]|•|·|-|\*)\s*", "", s or "").strip()


def _infer_subject(url: str, anchor: str, context: str, role: str) -> str:
    a = re.sub(r"\s+", " ", (anchor or "").strip()).strip("《》\"'“”")
    if a and a not in _GENERIC_ANCHORS and not re.match(r"^https?://", a, re.I) and len(a) >= 2:
        return _strip_item_prefix(a)[:40] or a[:40]
    ctx = re.sub(r"\s+", " ", (context or "").strip())
    if ctx:
        # 表格行或多行 SDK 块
        if "|" in ctx:
            parts = [p.strip() for p in ctx.split("|") if p.strip()]
            # 1) 优先匹配「SDK名称：xxx」等明确键值行
            for part in parts:
                stripped = _strip_item_prefix(part)
                mkv = _SDK_NAME_KV_EXTRACT_RE.match(stripped)
                if mkv:
                    val = mkv.group(1).strip().strip("《》\"'“”")
                    if val and val not in _GENERIC_ANCHORS:
                        return val[:40]
            # 2) 过滤序号、纯 URL、章节标题、整句引言与字段标签行
            candidates: List[str] = []
            for part in parts:
                if re.fullmatch(r"\d{1,3}", part) or re.match(r"^https?://", part, re.I):
                    continue
                if part in _GENERIC_ANCHORS or _SECTION_HEADING_RE.match(part):
                    continue
                stripped = _strip_item_prefix(part)
                if not stripped or len(stripped) < 2:
                    continue
                if stripped.endswith(("。", "：")) and not _SDK_NAME_KV_EXTRACT_RE.match(stripped):
                    continue
                if any(stripped.startswith(lbl + "：") or stripped.startswith(lbl + ":") or stripped == lbl
                       for lbl in _GENERIC_META_LABELS):
                    continue
                candidates.append(stripped)
            if candidates:
                first = candidates[0]
                # 多列分类表保护：首列为「消息推送类」等功能分类时，优先取后列的 SDK 名称
                if (len(candidates) >= 2 and "sdk" not in first.lower()
                        and _CATEGORY_CELL_RE.match(first)):
                    for nxt in candidates[1:3]:
                        nl = nxt.lower()
                        if "sdk" in nl or any(v in nl for v in _KNOWN_SDK_VENDORS):
                            return nxt[:40]
                return first[:40]
        # 单行键值「SDK名称：xxx」
        mkv_line = _SDK_NAME_KV_EXTRACT_RE.match(_strip_item_prefix(ctx))
        if mkv_line:
            val = mkv_line.group(1).strip().strip("《》\"'“”")
            if val and val not in _GENERIC_ANCHORS:
                return val[:40]
        # 书名号或冒号前名称
        m = re.search(r"《([^》]{2,36})》", ctx)
        if m and m.group(1) not in _GENERIC_ANCHORS:
            return m.group(1)[:40]
        m = re.match(r"^(?:[(（]?\d{1,3}[)）.、]\s*)?([^：:，,\s]{2,28})[：:]", ctx)
        if m:
            cand = m.group(1).strip()
            if cand not in _GENERIC_ANCHORS and cand not in _GENERIC_META_LABELS:
                return cand[:40]
    if role == "sdk_list":
        return "第三方 SDK 清单"
    try:
        host = (urlsplit(url).hostname or "").lower()
        return host[:40]
    except Exception:
        return ""


_TEMPLATE_URL_RE = re.compile(r"%(?:\d+\$)?s(?![A-Za-z0-9])|%\d+\$[sdioxXf]|\{[A-Za-z0-9_]+\}")


def _add_candidate(items: List[Dict], seen: Dict[str, int], raw_url: str, *,
                   anchor: str = "", context: str = "", heading: str = "",
                   source: str = "policy_text") -> None:
    url = _clean_url(raw_url)
    if not url or _is_ignored_url(url):
        return
    if source == "artifact_entry" and _TEMPLATE_URL_RE.search(url):
        return
    key = _url_key(url)
    ctx_clean = re.sub(r"\s+", " ", (context or "").strip())[:360]
    anc_clean = re.sub(r"\s+", " ", (anchor or "").strip())[:100]
    hd_clean = re.sub(r"\s+", " ", (heading or "").strip())[:100]
    if key in seen:
        idx = seen[key]
        existing = items[idx]
        # 优先保留更丰富的上下文 / 锚文本 / 超链接来源
        if not existing.get("anchor") and anc_clean:
            existing["anchor"] = anc_clean
        if len(ctx_clean) > len(existing.get("context") or ""):
            existing["context"] = ctx_clean
        if not existing.get("heading") and hd_clean:
            existing["heading"] = hd_clean
        role = _classify_role(existing["url"], existing.get("anchor", ""),
                              existing.get("context", ""), existing.get("heading", ""),
                              existing.get("source", source))
        existing["role"] = role
        if not existing.get("subject") or existing["subject"] == (urlsplit(url).hostname or ""):
            existing["subject"] = _infer_subject(url, existing.get("anchor", ""), existing.get("context", ""), role)
        return
    role = _classify_role(url, anc_clean, ctx_clean, hd_clean, source)
    subject = _infer_subject(url, anc_clean, ctx_clean, role)
    seen[key] = len(items)
    items.append({
        "url": url,
        "role": role,
        "subject": subject,
        "anchor": anc_clean,
        "context": ctx_clean,
        "heading": hd_clean,
        "source": source,
    })


def _extract_urls_from_line(line: str) -> List[Tuple[str, str]]:
    """先反转义 &amp;，再提取 Markdown 链接 [text](url) 与剩余裸 URL，避免括号与分号粘连。"""
    s = (line or "").replace("&amp;", "&")
    found: List[Tuple[str, str]] = []
    spans: List[Tuple[int, int]] = []
    for m in _MD_LINK_RE.finditer(s):
        raw_anchor = (m.group(1) or "").strip()
        raw_url = (m.group(2) or "").strip()
        anchor = "" if re.match(r"^https?://", raw_anchor, re.I) else raw_anchor
        found.append((raw_url, anchor))
        spans.append((m.start(), m.end()))
    if spans:
        chars = list(s)
        for st, ed in spans:
            for i in range(st, ed):
                chars[i] = " "
        rest = "".join(chars)
    else:
        rest = s
    for m in _URL_RE.finditer(rest):
        found.append((m.group(0), ""))
    return found


def _line_window_context(lines: List[str], idx: int) -> str:
    """为多行段落式 SDK 说明回溯最多 4 行上下文，遇到编号条目头或 SDK名称 行即止。"""
    cur = (lines[idx] or "").strip()
    if "|" in cur:
        return cur
    collected = [cur] if cur else []
    steps = 0
    j = idx - 1
    while j >= 0 and steps < 4:
        prev = (lines[j] or "").strip()
        j -= 1
        if not prev:
            continue
        collected.insert(0, prev)
        steps += 1
        if _ITEM_HEADER_RE.match(prev) or _SDK_NAME_KV_EXTRACT_RE.match(prev):
            break
    return " | ".join(collected)[:360]


def _is_item_heading(heading: str) -> bool:
    h = (heading or "").strip()
    if not h:
        return False
    if _SECTION_HEADING_RE.match(h):
        return False
    if any(w in h for w in _SECTION_TITLE_WORDS):
        return False
    return True


def extract_policy_links(policy, sdk_text: str = "", artifact: Optional[Dict] = None) -> List[Dict]:
    """从 Policy、SDK 清单文本及安装包入口 URL 中提取候选链接并去重。"""
    items: List[Dict] = []
    seen: Dict[str, int] = {}

    if policy is not None:
        # 1) 文档超链接注解（docx <w:hyperlink>/域代码 / pdf /Annots）
        for hl in getattr(policy, "hyperlinks", []) or []:
            if not isinstance(hl, dict):
                continue
            _add_candidate(
                items, seen, hl.get("url") or "",
                anchor=hl.get("text") or "",
                context=hl.get("context") or "",
                heading=hl.get("heading") or "",
                source=hl.get("source") or "docx-hyperlink",
            )
        # 2) 政策正文里的明文 URL（按章节遍历，保留 heading 与多行 SDK 块上下文）
        sections = getattr(policy, "sections", None) or []
        if sections:
            major_heading = ""
            for sec in sections:
                heading = getattr(sec, "heading", "") or ""
                if heading and not _is_item_heading(heading):
                    major_heading = heading
                if heading:
                    h_urls = _extract_urls_from_line(heading)
                    for raw_url, anchor in h_urls:
                        _add_candidate(
                            items, seen, raw_url,
                            anchor=anchor, context=heading, heading=major_heading or heading, source="policy_text",
                        )
                lines = (getattr(sec, "text", "") or "").splitlines()
                prepend_item_h = _is_item_heading(heading)
                for idx, line in enumerate(lines):
                    urls = _extract_urls_from_line(line)
                    if not urls:
                        continue
                    ctx = _line_window_context(lines, idx)
                    if prepend_item_h and "|" not in line and len(ctx) < 320 and heading not in ctx:
                        ctx = (heading + " | " + ctx)[:360]
                    for raw_url, anchor in urls:
                        _add_candidate(
                            items, seen, raw_url,
                            anchor=anchor, context=ctx, heading=heading, source="policy_text",
                        )
        else:
            lines = (getattr(policy, "full_text", "") or "").splitlines()
            for idx, line in enumerate(lines):
                urls = _extract_urls_from_line(line)
                if not urls:
                    continue
                ctx = _line_window_context(lines, idx)
                for raw_url, anchor in urls:
                    _add_candidate(
                        items, seen, raw_url,
                        anchor=anchor, context=ctx, source="policy_text",
                    )

    # 3) 用户提供的第三方 SDK 清单文本
    if sdk_text:
        lines = (sdk_text or "").splitlines()
        for idx, line in enumerate(lines):
            urls = _extract_urls_from_line(line)
            if not urls:
                continue
            ctx = _line_window_context(lines, idx)
            for raw_url, anchor in urls:
                _add_candidate(
                    items, seen, raw_url,
                    anchor=anchor, context=ctx, source="sdk_text",
                )

    # 4) 安装包静态解析出的政策入口 URL
    if isinstance(artifact, dict):
        entry = artifact.get("policyEntry")
        if isinstance(entry, dict):
            raw_urls = entry.get("urls")
            if isinstance(raw_urls, list):
                for u in raw_urls:
                    if isinstance(u, str) and u:
                        _add_candidate(items, seen, u, context="安装包政策入口", source="artifact_entry")

    # 优先级排序：sdk_list → sdk_policy → app_policy → vendor_home，同级保持原文顺序
    order = {"sdk_list": 0, "sdk_policy": 1, "app_policy": 2, "vendor_home": 3}
    items.sort(key=lambda x: order.get(x.get("role") or "app_policy", 9))
    return items


# ---------------------------------------------------------------------------
# 对端正文解析
# ---------------------------------------------------------------------------

def _is_negated_before(text: str, idx: int) -> bool:
    """句内否定判定：向前回溯至句界与转折连词，识别长并列否定清单及逗号后的肯定动词重置。"""
    prefix = text[max(0, idx - 60):idx]
    parts = _SENT_BOUND_RE.split(prefix)
    clause = parts[-1] if parts else prefix
    adv = list(_ADVERSATIVE_RE.finditer(clause))
    if adv:
        clause = clause[adv[-1].end():]
    aff_parts = re.split(r"[，,]\s*(?=(?:仅|只|会|将|需|需要)?(?:收集|获取|采集|读取|使用))", clause)
    if aff_parts:
        clause = aff_parts[-1]
    return bool(_NEGATION_RE.search(clause))


def _is_excluded_after(low: str, end_idx: int) -> bool:
    tail = low[end_idx:end_idx + 12]
    return bool(re.match(r"^[\s)）]*(?:除外|以外)", tail))


def _detect_categories(text: str) -> List[str]:
    low = (text or "").lower()
    if not low:
        return []
    found: List[str] = []
    for cat, kws, _high in _REMOTE_DATA_CATEGORIES:
        hit = False
        for kw in kws:
            kw_l = kw.lower()
            is_ascii = all(ord(ch) < 128 for ch in kw_l)
            if is_ascii:
                pattern = r"(?<![a-z0-9])" + re.escape(kw_l) + r"(?![a-z0-9])"
                for m in re.finditer(pattern, low):
                    if not _is_negated_before(low, m.start()) and not _is_excluded_after(low, m.end()):
                        hit = True
                        break
            else:
                start = 0
                while True:
                    idx = low.find(kw_l, start)
                    if idx < 0:
                        break
                    end_idx = idx + len(kw_l)
                    if not _is_negated_before(low, idx) and not _is_excluded_after(low, end_idx):
                        hit = True
                        break
                    start = end_idx
            if hit:
                break
        if hit:
            found.append(cat)
    return found


def _clip_sentence(s: str, n: int) -> str:
    s = (s or "").strip()
    if len(s) <= n:
        return s
    lo = max(n // 2, n - 100)
    win = s[:n]
    for seps in (("。", "；", "！", "？", "\n"), ("，", "、", "：", ";", ",")):
        idx = max((win.rfind(ch, lo) for ch in seps), default=-1)
        if idx >= lo:
            cut = s[:idx + 1].strip()
            return cut if seps[0] == "。" else (cut.rstrip("，、：;,") + "…")
    return s[:n - 1].rstrip() + "…"


def _pick_excerpt(text: str, role: str) -> str:
    t = (text or "").strip()
    if not t:
        return ""
    limit = 1800 if role == "sdk_list" else 520
    if len(t) <= limit:
        return t
    parts = [x.strip() for x in re.split(r"(?<=[。；！？\n])", t) if len(x.strip()) >= 8]
    if role == "sdk_list":
        picked = [x for x in parts if any(k in x.lower() for k in ("sdk", "第三方", "收集", "目的", "隐私", "http"))]
        source = picked if picked else parts
    else:
        picked = [x for x in parts if any(k in x.lower() for k in _EXCERPT_HINTS)]
        source = picked if picked else parts
    acc = ""
    for seg in source:
        if acc and len(acc) + len(seg) + 1 > limit:
            break
        acc = (acc + "\n" + seg) if (acc and role == "sdk_list") else (acc + seg)
    return acc.strip() or _clip_sentence(t, limit)


def _analyze_remote_content(probe: Dict, item: Dict) -> Dict:
    text = probe.get("text") or ""
    status = probe.get("status") or "broken"
    role = item.get("role") or "app_policy"
    categories = _detect_categories(text) if status in ("ok_policy", "ok_other") else []
    excerpt = _pick_excerpt(text, role) if status in ("ok_policy", "ok_other") else ""
    undisclosed: List[str] = []

    ctx = (item.get("context") or "").strip()
    if role == "sdk_policy" and status == "ok_policy" and len(ctx) >= 12:
        ctx_low = (ctx + " " + (item.get("heading") or "")).lower()
        for cat, kws, is_high in _REMOTE_DATA_CATEGORIES:
            if not is_high or cat not in categories:
                continue
            check_terms = tuple(kws) + _CONTEXT_SYNONYMS.get(cat, ())
            if not any(term.lower() in ctx_low for term in check_terms):
                undisclosed.append(cat)

    merged = dict(item)
    merged.update({
        "finalUrl": probe.get("finalUrl") or item["url"],
        "isHttps": bool(probe.get("isHttps", item["url"].lower().startswith("https://"))),
        "httpStatus": probe.get("httpStatus"),
        "reachable": probe.get("reachable"),
        "status": status,
        "statusLabel": probe.get("statusLabel") or status,
        "title": (probe.get("title") or "")[:120],
        "chars": int(probe.get("chars") or len(text)),
        "error": (probe.get("error") or "")[:200],
        "categories": categories,
        "undisclosedHints": undisclosed,
        "excerpt": excerpt,
        "text": text[:fetch_mod.MAX_PROBE_TEXT],
    })
    return merged


# ---------------------------------------------------------------------------
# 并发探测 + LRU/TTL 缓存
# ---------------------------------------------------------------------------

def _cache_get(url: str) -> Optional[Dict]:
    now = time.time()
    key = _url_key(url)
    with _CACHE_LOCK:
        hit = _PROBE_CACHE.get(key)
        if not hit:
            return None
        ts, val = hit
        if now - ts > _PROBE_CACHE_TTL:
            _PROBE_CACHE.pop(key, None)
            return None
        _PROBE_CACHE.move_to_end(key)
        return dict(val)


def _cache_put(url: str, val: Dict) -> None:
    key = _url_key(url)
    with _CACHE_LOCK:
        _PROBE_CACHE[key] = (time.time(), dict(val))
        _PROBE_CACHE.move_to_end(key)
        while len(_PROBE_CACHE) > _PROBE_CACHE_MAX:
            _PROBE_CACHE.popitem(last=False)


def probe_policy_links(
    policy,
    sdk_text: str = "",
    artifact: Optional[Dict] = None,
    *,
    max_links: int = 20,
    timeout: int = 8,
    max_workers: int = 6,
    fetcher: Optional[Callable[[str], Dict]] = None,
    progress: Optional[Callable[[int, int, str], None]] = None,
    cancel_event=None,
) -> Dict:
    """提取并并发探测政策内链接，返回完整报告（含 raw text，对外展示请经 public_report）。"""
    from .ai import AiCancelledError
    candidates = extract_policy_links(policy, sdk_text=sdk_text, artifact=artifact)
    total_found = len(candidates)
    limit = 20 if max_links is None else max(0, int(max_links))
    targets = candidates[:limit]
    use_cache = fetcher is None
    fn = fetcher or (lambda u: fetch_mod.probe_url(u, timeout=timeout))

    def _run_one(item: Dict) -> Dict:
        if cancel_event is not None and cancel_event.is_set():
            raise AiCancelledError("已取消外链核验")
        url = item["url"]
        if use_cache:
            cached = _cache_get(url)
            if cached is not None:
                return _analyze_remote_content(cached, item)
        try:
            probe = fn(url) or {}
        except Exception as exc:  # noqa: BLE001
            probe = {
                "url": url,
                "finalUrl": url,
                "isHttps": url.lower().startswith("https://"),
                "httpStatus": None,
                "reachable": False,
                "status": "broken",
                "statusLabel": "探测异常",
                "title": "",
                "chars": 0,
                "text": "",
                "error": str(exc)[:200],
            }
        if use_cache and probe.get("status") not in ("timeout",):
            _cache_put(url, probe)
        return _analyze_remote_content(probe, item)

    results: List[Dict] = []
    if targets:
        workers = max(1, min(int(max_workers or 6), len(targets)))
        ordered: List[Optional[Dict]] = [None] * len(targets)
        done = 0
        pool = ThreadPoolExecutor(max_workers=workers)
        cancelled = False
        try:
            fut_map = {pool.submit(_run_one, item): idx for idx, item in enumerate(targets)}
            pending_futs = set(fut_map.keys())
            while pending_futs:
                if cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    for f in pending_futs:
                        f.cancel()
                    raise AiCancelledError("已取消外链核验")
                finished, pending_futs = futures_wait(
                    pending_futs, timeout=0.15, return_when=FIRST_COMPLETED
                )
                for fut in finished:
                    idx = fut_map[fut]
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise AiCancelledError("已取消外链核验")
                    try:
                        ordered[idx] = fut.result()
                    except AiCancelledError:
                        cancelled = True
                        for f in pending_futs:
                            f.cancel()
                        raise
                    done += 1
                    if progress:
                        progress(done, len(targets), "正在核验外链 (%d/%d)" % (done, len(targets)))
        finally:
            pool.shutdown(wait=not cancelled, cancel_futures=cancelled)
        results = [x for x in ordered if x is not None]

    counts = {
        "totalFound": total_found,
        "probed": len(results),
        "skipped": max(0, total_found - len(results)),
        "okPolicy": sum(1 for x in results if x.get("status") == "ok_policy"),
        "okOther": sum(1 for x in results if x.get("status") == "ok_other"),
        "okSpa": sum(1 for x in results if x.get("status") == "ok_spa"),
        "restricted": sum(1 for x in results if x.get("status") == "restricted"),
        "broken": sum(1 for x in results if x.get("status") == "broken"),
        "timeout": sum(1 for x in results if x.get("status") == "timeout"),
        "blockedLocal": sum(1 for x in results if x.get("status") == "blocked_local"),
        "cleartextHttp": sum(1 for x in results if not x.get("isHttps")),
        "withUndisclosed": sum(1 for x in results if x.get("undisclosedHints")),
    }
    return {
        "enabled": True,
        "counts": counts,
        "items": results,
    }


# ---------------------------------------------------------------------------
# 简报 / 脱敏输出 / 规则匹配
# ---------------------------------------------------------------------------

def public_report(report: Optional[Dict]) -> Optional[Dict]:
    """剔除 80KB 原始正文，生成适合 API 返回与前端展示的精简报告。"""
    if not isinstance(report, dict):
        return None
    items_out = []
    for it in report.get("items") or []:
        if not isinstance(it, dict):
            continue
        items_out.append({k: v for k, v in it.items() if k != "text"})
    return {
        "enabled": bool(report.get("enabled", True)),
        "counts": dict(report.get("counts") or {}),
        "items": items_out,
    }


def format_links_brief(report: Optional[Dict], max_chars: int = 7500) -> str:
    """生成给 AI 研判使用的结构化链接核验简报（<= max_chars）。"""
    if not isinstance(report, dict) or not (report.get("items") or []):
        return ""
    c = report.get("counts") or {}
    header = (
        "【政策内含 SDK/应用链接主动核验结果】\n"
        "共发现链接 %d 个，已联网核验 %d 个（正常政策页 %d、其他可访问 %d、"
        "需JS渲染 %d、访问受限 %d、失效/报错 %d、超时 %d、明文HTTP %d）。\n"
        % (
            c.get("totalFound", 0), c.get("probed", 0),
            c.get("okPolicy", 0), c.get("okOther", 0),
            c.get("okSpa", 0), c.get("restricted", 0),
            c.get("broken", 0), c.get("timeout", 0),
            c.get("cleartextHttp", 0),
        )
    )
    role_names = {"sdk_list": "第三方SDK清单页", "sdk_policy": "SDK/第三方政策", "app_policy": "应用政策/协议", "vendor_home": "厂商官网"}
    parts = [header]
    used = len(header)
    for idx, it in enumerate(report.get("items") or [], 1):
        role_label = role_names.get(it.get("role") or "", "外部链接")
        subj = it.get("subject") or it.get("url") or ""
        line = ["%d. [%s] %s — %s" % (idx, role_label, subj, it.get("statusLabel") or it.get("status") or "")]
        line.append("   URL: %s" % (it.get("finalUrl") or it.get("url") or ""))
        if not it.get("isHttps"):
            line.append("   协议警示: 使用明文 HTTP")
        if it.get("title"):
            line.append("   页面标题: %s" % it["title"])
        if it.get("error"):
            line.append("   错误: %s" % it["error"])
        if it.get("categories"):
            line.append("   对端提及信息类别: %s" % "、".join(it["categories"][:12]))
        if it.get("undisclosedHints"):
            line.append("   未见于本条上下文的高敏类别: %s（请核对全文与实际行为）"
                        % "、".join(it["undisclosedHints"][:8]))
        if it.get("excerpt"):
            ex = re.sub(r"\s+", " ", it["excerpt"]).strip()
            ex_cap = 900 if it.get("role") == "sdk_list" else 340
            line.append("   对端正文摘录: %s" % _clip_sentence(ex, ex_cap))
        block = "\n".join(line) + "\n"
        if used + len(block) > max_chars:
            parts.append("（其余链接已省略，避免超出上下文预算）\n")
            break
        parts.append(block)
        used += len(block)
    return "".join(parts).strip()


def _slim_link(it: Dict) -> Dict:
    return {
        "url": it.get("url") or "",
        "finalUrl": it.get("finalUrl") or it.get("url") or "",
        "role": it.get("role") or "",
        "subject": it.get("subject") or "",
        "status": it.get("status") or "",
        "statusLabel": it.get("statusLabel") or "",
        "httpStatus": it.get("httpStatus"),
        "isHttps": bool(it.get("isHttps", True)),
        "title": it.get("title") or "",
        "categories": list(it.get("categories") or []),
        "undisclosedHints": list(it.get("undisclosedHints") or []),
        "excerpt": (it.get("excerpt") or "")[:360],
        "error": it.get("error") or "",
    }


def _is_policy_access_rule(rule) -> bool:
    """按标题与要求识别「隐私政策无法访问 / 外链有效性」检测项，避免跨口径硬编码编号。"""
    title = getattr(rule, "title", "") or ""
    req = getattr(rule, "requirement", "") or ""
    if any(k in title for k in ("无法正常访问", "无法访问")):
        return True
    blob = title + " " + req
    return any(k in blob for k in ("外部链接", "超链接", "有效链接"))


def _is_sdk_broken(item: Dict) -> bool:
    role = item.get("role") or ""
    if role in ("sdk_list", "sdk_policy") or item.get("source") == "sdk_text":
        return True
    if role == "vendor_home":
        ctx = ((item.get("heading") or "") + " " + (item.get("context") or "")).lower()
        return any(k in ctx for k in ("sdk", "第三方", "合作伙伴", "共享"))
    return False


def _format_broken_note(broken_items: List[Dict]) -> str:
    broken_desc = "、".join(
        "%s(%s)" % ((x.get("subject") or x.get("url") or "")[:24],
                    x.get("httpStatus") or x.get("error") or "无法访问")
        for x in broken_items[:4]
    )
    if len(broken_items) > 4:
        broken_desc += " 等 %d 个" % len(broken_items)
    return "【链接核验】联网探测发现政策内 %d 个链接无法正常访问：%s，建议人工复核。" % (
        len(broken_items), broken_desc)


def match_links_to_rules(rules, report: Optional[Dict]) -> Dict[str, List[Dict]]:
    """把已核验链接按主题映射到对应检测项，供前端行内展示。"""
    if not isinstance(report, dict):
        return {}
    items = report.get("items") or []
    if not items:
        return {}
    sdk_items = [
        _slim_link(x) for x in items
        if x.get("role") in ("sdk_list", "sdk_policy")
        or (x.get("role") == "vendor_home" and x.get("status") == "broken")
    ]
    all_slim = [_slim_link(x) for x in items]
    http_items = [_slim_link(x) for x in items if not x.get("isHttps")]
    issue_items = [
        _slim_link(x) for x in items
        if x.get("status") in ("broken", "timeout", "ok_spa", "restricted") or x.get("undisclosedHints")
    ]
    out: Dict[str, List[Dict]] = {}
    for r in rules:
        no = str(getattr(r, "no", "") or "")
        text = (getattr(r, "title", "") or "") + " " + (getattr(r, "requirement", "") or "")
        matched: List[Dict] = []
        if sdk_mod.is_sdk_rule(r) and sdk_items:
            matched = sdk_items[:8]
        elif _is_policy_access_rule(r):
            matched = (issue_items or all_slim)[:8]
        elif http_items and any(k in text for k in ("加密", "传输", "HTTPS", "明文")):
            matched = http_items[:6]
        if matched:
            out[no] = matched
    return out


def apply_link_notes(findings, rules, report: Optional[Dict], ai_used: bool = False) -> List[str]:
    """在未经过 AI 研判或人工覆盖的相关检测项中补充死链说明，并温和降级核心 SDK 清单项。

    绝对不自动将任何项判为「不符合」；403/429/SPA 也不当作死链。
    按条目级别跳过：人工覆盖项（auto=False）与已被 AI 判定的项绝不改写。
    """
    if not isinstance(report, dict):
        return []
    items = report.get("items") or []
    if not items:
        return []
    broken_items = [x for x in items if x.get("status") == "broken"]
    if not broken_items:
        return []
    sdk_broken = [x for x in broken_items if _is_sdk_broken(x)]
    all_note = _format_broken_note(broken_items)
    sdk_note = _format_broken_note(sdk_broken) if sdk_broken else ""

    from .ai import _is_ai_note

    touched: List[str] = []
    by_rule = {r.no: r for r in rules}
    for f in findings:
        if not getattr(f, "auto", True):
            continue
        f_note = getattr(f, "note", "") or ""
        if _is_ai_note(f_note):
            continue
        if ai_used and not f_note:
            continue
        r = by_rule.get(f.no)
        if r is None:
            continue
        is_access_rule = _is_policy_access_rule(r)
        if getattr(r, "mode", "") == "manual" and not is_access_rule:
            continue
        if sdk_mod.is_sdk_rule(r):
            if not sdk_broken:
                continue
            f.process = (f.process or "").rstrip() + (" " if f.process else "") + sdk_note
            if sdk_mod.is_sdk_list_rule(r) and f.conclusion == "符合":
                f.conclusion = "待核实"
                f.note = (f_note + "+links").strip("+")
            touched.append(f.no)
        elif is_access_rule:
            f.process = (f.process or "").rstrip() + (" " if f.process else "") + all_note
            touched.append(f.no)
    return touched


__all__ = [
    "extract_policy_links",
    "probe_policy_links",
    "format_links_brief",
    "public_report",
    "match_links_to_rules",
    "apply_link_notes",
    "_is_policy_access_rule",
]
