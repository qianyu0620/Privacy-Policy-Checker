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
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import fetch as fetch_mod
from . import sdk as sdk_mod

# 仅匹配 ASCII 合法 URL 字符，避免把紧贴在后的中文标点或汉字吞进 URL
_URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", re.I)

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

_SDK_POLICY_HINTS = (
    "sdk", "推送", "统计", "定位", "地图", "支付", "分享", "登录", "崩溃",
    "广告", "风控", "客服", "语音", "人脸", "实名", "验证", "安全", "埋点",
    "bugly", "极光", "jpush", "友盟", "umeng", "高德", "amap", "百度", "baidu",
    "腾讯", "qq", "wechat", "weixin", "阿里", "alipay", "个推", "getui",
    "穿山甲", "优量汇", "神策", "sensors", "growingio", "talkingdata",
    "firebase", "mob", "sharesdk", "openinstall", "shumei", "数美", "同盾",
    "云闪付", "银联", "华为", "小米", "oppo", "vivo", "荣耀",
)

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
    ("OAID/广告标识", ("oaid", "aaid", "vaid", "广告标识", "idfv", "gaid"), True),
    ("Android ID", ("android id", "android_id", "安卓id"), True),
    ("IP地址", ("ip地址", "ip address"), False),
    ("设备型号/系统", ("设备型号", "操作系统版本", "设备品牌", "屏幕分辨率"), False),
    ("网络信息", ("网络类型", "网络状态", "运营商"), False),
    ("日志/崩溃信息", ("日志信息", "崩溃信息", "crash", "诊断数据", "错误日志"), False),
    ("传感器信息", ("传感器", "加速度", "陀螺仪"), False),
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

def _clean_url(raw: str) -> str:
    u = (raw or "").strip()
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
    probe_text = re.sub(r"\s+", "", " ".join((low_url, low_anchor, low_ctx[:140])))
    if any(k in probe_text for k in _SDK_LIST_HINTS):
        return "sdk_list"
    if ("名单" in probe_text or "清单" in probe_text or "目录" in probe_text) and ("sdk" in probe_text or "第三方" in probe_text):
        return "sdk_list"
    if ("sdk" in low_url or "third" in low_url) and re.search(r"/(?:sdk[-_]?)?list\b|/catalog\b|/directory\b", low_url):
        return "sdk_list"
    if source == "sdk_text":
        return "sdk_policy"
    if any(k in (low_anchor + " " + low_url) for k in ("sdk", "privacy")):
        # 若上下文含第三方/SDK 提示或锚文本非纯"隐私政策"，归入 sdk_policy
        if any(k in (low_ctx + " " + low_head + " " + low_anchor + " " + low_url) for k in _SDK_POLICY_HINTS):
            # 但如果是被测应用自己的"隐私政策"，避免误标
            if source == "artifact_entry":
                return "app_policy"
            return "sdk_policy"
    if any(k in (low_anchor + " " + low_head + " " + low_ctx[:120]) for k in _SDK_POLICY_HINTS):
        if source != "artifact_entry":
            return "sdk_policy"
    return "app_policy"


def _infer_subject(url: str, anchor: str, context: str, role: str) -> str:
    a = re.sub(r"\s+", " ", (anchor or "").strip()).strip("《》\"'“”")
    if a and a not in _GENERIC_ANCHORS and not re.match(r"^https?://", a, re.I) and len(a) >= 2:
        return a[:40]
    ctx = re.sub(r"\s+", " ", (context or "").strip())
    if ctx:
        # 表格行：取第一个非空且非序号/非 URL 的单元格
        if "|" in ctx:
            parts = [p.strip() for p in ctx.split("|") if p.strip()]
            for part in parts:
                if re.fullmatch(r"\d{1,3}", part) or re.match(r"^https?://", part, re.I):
                    continue
                if part in _GENERIC_ANCHORS:
                    continue
                if len(part) >= 2:
                    return part[:40]
        # 书名号或冒号前名称
        m = re.search(r"《([^》]{2,36})》", ctx)
        if m and m.group(1) not in _GENERIC_ANCHORS:
            return m.group(1)[:40]
        m = re.match(r"^(?:[(（]?\d{1,3}[)）.、]\s*)?([^：:，,\s]{2,28})[：:]", ctx)
        if m and m.group(1) not in _GENERIC_ANCHORS:
            return m.group(1)[:40]
    if role == "sdk_list":
        return "第三方 SDK 清单"
    try:
        host = (urlsplit(url).hostname or "").lower()
        return host[:40]
    except Exception:
        return ""


def _add_candidate(items: List[Dict], seen: Dict[str, int], raw_url: str, *,
                   anchor: str = "", context: str = "", heading: str = "",
                   source: str = "policy_text") -> None:
    url = _clean_url(raw_url)
    if not url or _is_ignored_url(url):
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


def extract_policy_links(policy, sdk_text: str = "", artifact: Optional[Dict] = None) -> List[Dict]:
    """从 Policy、SDK 清单文本及安装包入口 URL 中提取候选链接并去重。"""
    items: List[Dict] = []
    seen: Dict[str, int] = {}

    if policy is not None:
        # 1) 文档超链接注解（docx <w:hyperlink> / pdf /Annots）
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
        # 2) 政策正文里的明文 URL（按章节遍历以保留 heading 上下文）
        sections = getattr(policy, "sections", None) or []
        if sections:
            for sec in sections:
                heading = getattr(sec, "heading", "") or ""
                for line in (getattr(sec, "text", "") or "").splitlines():
                    for m in _URL_RE.finditer(line):
                        _add_candidate(
                            items, seen, m.group(0),
                            context=line, heading=heading, source="policy_text",
                        )
        else:
            for line in (getattr(policy, "full_text", "") or "").splitlines():
                for m in _URL_RE.finditer(line):
                    _add_candidate(items, seen, m.group(0), context=line, source="policy_text")

    # 3) 用户提供的第三方 SDK 清单文本
    if sdk_text:
        for line in (sdk_text or "").splitlines():
            for m in _URL_RE.finditer(line):
                _add_candidate(items, seen, m.group(0), context=line, source="sdk_text")

    # 4) 安装包静态解析出的政策入口 URL
    if isinstance(artifact, dict):
        entry = artifact.get("policyEntry") or {}
        for u in (entry.get("urls") or []):
            _add_candidate(items, seen, str(u or ""), context="安装包政策入口", source="artifact_entry")

    # 优先级排序：sdk_list → sdk_policy → app_policy，同级保持原文顺序
    order = {"sdk_list": 0, "sdk_policy": 1, "app_policy": 2}
    items.sort(key=lambda x: order.get(x.get("role") or "app_policy", 9))
    return items


# ---------------------------------------------------------------------------
# 对端正文解析
# ---------------------------------------------------------------------------

def _detect_categories(text: str) -> List[str]:
    low = (text or "").lower()
    if not low:
        return []
    found: List[str] = []
    for cat, kws, _high in _REMOTE_DATA_CATEGORIES:
        hit = False
        for kw in kws:
            kw_l = kw.lower()
            start = 0
            while True:
                idx = low.find(kw_l, start)
                if idx < 0:
                    break
                win = text[max(0, idx - 10):idx]
                if not _NEGATION_RE.search(win):
                    hit = True
                    break
                start = idx + len(kw_l)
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
    win = s[:n + 1]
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
        ctx_low = ctx.lower()
        for cat, kws, is_high in _REMOTE_DATA_CATEGORIES:
            if not is_high or cat not in categories:
                continue
            if not any(kw.lower() in ctx_low for kw in kws):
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
) -> Dict:
    """提取并并发探测政策内链接，返回完整报告（含 raw text，对外展示请经 public_report）。"""
    candidates = extract_policy_links(policy, sdk_text=sdk_text, artifact=artifact)
    total_found = len(candidates)
    limit = max(0, int(max_links or 20))
    targets = candidates[:limit]
    use_cache = fetcher is None
    fn = fetcher or (lambda u: fetch_mod.probe_url(u, timeout=timeout))

    def _run_one(item: Dict) -> Dict:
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
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_run_one, targets))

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
    role_names = {"sdk_list": "第三方SDK清单页", "sdk_policy": "SDK/第三方政策", "app_policy": "应用政策/协议"}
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


def match_links_to_rules(rules, report: Optional[Dict]) -> Dict[str, List[Dict]]:
    """把已核验链接按主题映射到对应检测项，供前端行内展示。"""
    if not isinstance(report, dict):
        return {}
    items = report.get("items") or []
    if not items:
        return {}
    sdk_items = [_slim_link(x) for x in items if x.get("role") in ("sdk_list", "sdk_policy")]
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
        elif no in ("5.1.1.1", "5.1.1.2", "5.1.1.3") or any(k in text for k in ("外部链接", "超链接", "无法访问", "有效链接")):
            matched = (issue_items or all_slim)[:8]
        elif http_items and any(k in text for k in ("加密", "传输", "HTTPS", "明文")):
            matched = http_items[:6]
        if matched:
            out[no] = matched
    return out


def apply_link_notes(findings, rules, report: Optional[Dict], ai_used: bool = False) -> List[str]:
    """在未启用 AI 时，对死链在相关检测项中补充说明并温和降级核心 SDK 清单项。

    绝对不自动将任何项判为「不符合」；403/429/SPA 也不当作死链。
    """
    if ai_used or not isinstance(report, dict):
        return []
    items = report.get("items") or []
    if not items:
        return []
    broken_items = [x for x in items if x.get("status") == "broken"]
    if not broken_items:
        return []
    broken_desc = "、".join(
        "%s(%s)" % ((x.get("subject") or x.get("url") or "")[:24],
                    x.get("httpStatus") or x.get("error") or "无法访问")
        for x in broken_items[:4]
    )
    if len(broken_items) > 4:
        broken_desc += " 等 %d 个" % len(broken_items)
    note_text = "【链接核验】联网探测发现政策内 %d 个链接无法正常访问：%s，建议人工复核。" % (
        len(broken_items), broken_desc)

    touched: List[str] = []
    by_rule = {f.no: r for r, f in zip(rules, findings)}
    for f in findings:
        r = by_rule.get(f.no)
        if r is None:
            continue
        no = str(getattr(r, "no", "") or "")
        if sdk_mod.is_sdk_rule(r) or no in ("5.1.1.1", "5.1.1.2", "5.1.1.3"):
            f.process = (f.process or "").rstrip() + (" " if f.process else "") + note_text
            if sdk_mod.is_sdk_list_rule(r) and f.conclusion == "符合":
                f.conclusion = "待核实"
                f.note = (f.note + "+links").strip("+")
            touched.append(f.no)
    return touched


__all__ = [
    "extract_policy_links",
    "probe_policy_links",
    "format_links_brief",
    "public_report",
    "match_links_to_rules",
    "apply_link_notes",
]
