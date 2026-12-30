# -*- coding: utf-8 -*-
"""第三方 SDK 清单：解析、给 AI 的摘要、与隐私政策的比对。

操作者把「第三方 SDK 清单 / 说明」贴进来（或给一个网址由本机抓取），
工具做两件事：

1. 把清单摘要作为上下文交给模型，让涉及第三方共享、SDK、委托处理的检测项
   在研判时有据可依，而不是只看政策里有没有「第三方」三个字。
2. 规则层逐个核对：清单里的每个 SDK，隐私政策里有没有提到它。
   没提到的要指名道姓列出来 —— 这正是报告里最常见的「政策与实际不一致」。
"""
import re
from typing import Dict, List

# 涉及第三方 / SDK 的检测项（标题或检测要求里带这些词）
SDK_RULE_MARKERS = ("SDK", "第三方", "共享", "委托", "嵌入", "合作方", "合作机构",
                    "外部链接", "跳转", "接入")
# 「政策必须列出第三方 SDK 清单」的核心项（标题带 SDK 且带 清单/目录/列明/披露 之意）
SDK_LIST_MARKERS = ("SDK", "第三方")


_HEADER_TOKENS = {
    "序号", "编号", "分类", "类别", "类型", "功能类型", "功能类别", "业务类型",
    "名称", "sdk名称", "sdk", "第三方sdk", "第三方名称",
    "插件名称", "组件名称", "共享方", "共享方名称", "合作方", "合作方名称",
    "公司", "公司名称", "所属公司", "运营方", "提供方", "用途", "使用目的",
    "功能", "包名", "说明", "收集信息", "收集个人信息", "个人信息类型",
    "隐私政策", "隐私政策链接", "官网", "链接",
}
_CATEGORY_CELL_RE = re.compile(
    r"^(?:[\u4e00-\u9fff]{2,10}(?:类|类型|服务|功能)|推送|统计|定位|地图|支付|分享|登录|安全|风控|广告|客服)$"
)
_DESC_SKIP_LABELS = {"查看", "点击查看", "查看隐私政策", "隐私政策", "链接", "详情", "官网"}


def _norm_cell_header(s: str) -> str:
    return re.sub(r"[\s:：()（）]+", "", s or "").lower()


def _clean(s: str) -> str:
    return re.sub(r"[\|\r]+", " ", s or "").strip()


def _is_header_cells(cells: List[str]) -> bool:
    if not cells:
        return True
    first = _norm_cell_header(cells[0])
    if first not in _HEADER_TOKENS:
        return False
    if len(cells) == 1:
        return True
    return sum(1 for c in cells if _norm_cell_header(c) in _HEADER_TOKENS) >= 2


_SDK_NAME_KV_RE = re.compile(
    r"^(?:SDK\s*名称|第三方\s*(?:SDK\s*)?名称|插件名称|组件名称|合作方名称|名称)\s*[：:]\s*(.+)$",
    re.I,
)
_META_KV_RE = re.compile(
    r"^(?:运营方|提供方|开发者|公司名称|所属公司|公司|收集个人信息(?:类型)?|收集的信息|个人信息类型|使用目的|功能|用途|使用场景|包名|说明|官网|隐私政策(?:链接)?|链接|地址)\s*[：:]\s*(.*)$",
    re.I,
)


def parse(text: str) -> List[Dict]:
    """把粘贴或网页抓取的 SDK 清单拆成 [{name, desc}]。

    支持的写法：
    - HTML / Markdown 竖线表格（| 序号 | SDK名称 | 所属公司 | 用途 | 链接 |）
    - Excel / 网页复制的 Tab 分隔表格
    - 每行一个（「1. 极光推送：消息推送」）或用分号分隔
    """
    out: List[Dict] = []
    seen = set()
    raw = text or ""

    def _add(name: str, desc: str) -> None:
        raw_n = (name or "").strip()
        # 剥离 Markdown 链接 [label](https://...) 与括注 URL
        raw_n = re.sub(r"\[([^\]]+)\]\(\s*https?://[^)]+\)", r"\1", raw_n, flags=re.I)
        raw_n = re.sub(r"（[^）]*https?://[^）]*）", "", raw_n, flags=re.I)
        raw_n = re.sub(r"\([^)]*https?://[^)]*\)", "", raw_n, flags=re.I)
        n = re.sub(r"\s+", " ", raw_n.strip(" \t-—_*•·")).strip()
        if len(n) < 2:
            return
        if re.match(r"^(?:https?://|www\.)", n, re.I):
            return
        key = n.lower()
        if key in seen:
            return
        seen.add(key)
        out.append({"name": n[:80], "desc": re.sub(r"\s+", " ", desc or "").strip()[:160]})

    for raw_line in raw.splitlines():
        if len(out) >= 120:
            break
        line = raw_line.strip(" \t\r")
        if not line:
            continue

        # 1) 表格行：竖线表格或含 >= 2 个非空列的 Tab 分隔行
        is_pipe = "|" in line
        tab_cells = [c.strip(" \t\r-•·*") for c in line.split("\t") if c.strip(" \t\r-•·*")] if ("\t" in line and not is_pipe) else []
        if is_pipe or len(tab_cells) >= 2:
            raw_cells = [c.strip(" \t\r-•·*") for c in line.split("|")] if is_pipe else tab_cells
            cells = [c for c in raw_cells if c]
            if not cells:
                continue
            if all(re.fullmatch(r"[-: ]+", c) for c in cells):
                continue
            if _is_header_cells(cells):
                continue
            if len(cells) >= 2 and re.fullmatch(r"[(（]?\d{1,3}[)）.、]?", cells[0]):
                cells = cells[1:]
            if not cells:
                continue
            if (len(cells) >= 2 and "sdk" not in cells[0].lower()
                    and _CATEGORY_CELL_RE.match(cells[0])):
                name, rest = cells[1], cells[2:]
            else:
                name, rest = cells[0], cells[1:]
            desc = "；".join(
                c for c in rest
                if not re.match(r"^(?:https?://|www\.)", c, re.I)
                and c not in _DESC_SKIP_LABELS
            )
            _add(name, desc)
            continue

        # 2) 非表格行：先剥离 Markdown 链接与括注 URL，再按分号拆分（避免「HTTP客户端」或括注 URL 误拦分号）
        line_clean = re.sub(r"\[([^\]]+)\]\(\s*https?://[^)]+\)", r"\1", line, flags=re.I)
        line_clean = re.sub(r"（[^）]*https?://[^）]*）", "", line_clean, flags=re.I)
        line_clean = re.sub(r"\([^)]*https?://[^)]*\)", "", line_clean, flags=re.I)
        sub_lines = [line_clean] if re.search(r"https?://", line_clean, re.I) else re.split(r"[；;]+", line_clean)
        for sub in sub_lines:
            sub = _clean(sub).strip(" \t-•·*")
            if not sub or re.fullmatch(r"[-: ]+", sub):
                continue
            ws_tokens = [t for t in sub.split() if t]
            if len(ws_tokens) >= 2 and sum(1 for t in ws_tokens if _norm_cell_header(t) in _HEADER_TOKENS) == len(ws_tokens):
                continue
            m_sdk_kv = _SDK_NAME_KV_RE.match(sub)
            if m_sdk_kv:
                _add(m_sdk_kv.group(1), "")
                continue
            m_meta_kv = _META_KV_RE.match(sub)
            if m_meta_kv:
                val = (m_meta_kv.group(1) or "").strip()
                if out and val and not re.match(r"^(?:https?://|www\.)", val, re.I) and val not in _DESC_SKIP_LABELS:
                    prev_desc = out[-1].get("desc") or ""
                    joined = (prev_desc + "；" + val) if prev_desc else val
                    out[-1]["desc"] = re.sub(r"\s+", " ", joined).strip()[:160]
                continue
            if re.match(r"^(序号|名称|SDK名称|SDK|第三方SDK|公司|用途|包名|说明)[\s:：]", sub) and len(sub) < 30:
                continue
            sub = re.sub(r"\[([^\]]+)\]\(\s*https?://[^)]+\)", r"\1", sub, flags=re.I)
            sub = re.sub(r"（[^）]*https?://[^）]*）", "", sub, flags=re.I)
            sub = re.sub(r"\([^)]*https?://[^)]*\)", "", sub, flags=re.I)
            sub = re.sub(r"^[(（]?\d{1,3}[)）.、]\s*", "", sub)
            m = re.match(r"^([^：:，,\t]{2,48}?)\s*[：:]\s*(.*)$", sub)
            if m and not re.match(r"^https?$", m.group(1), re.I) and "://" not in m.group(1):
                name, desc = m.group(1).strip(), m.group(2).strip()
            else:
                name, desc = sub, ""
            _add(name, desc)
            if len(out) >= 120:
                break
    return out[:120]


_ALIAS_STOPWORDS = frozenset({
    "sdk", "app", "api", "ios", "android", "web", "h5", "mini", "miniapp",
    "core", "base", "common", "client", "service", "services", "plugin",
    "kit", "open", "opensdk", "cloud", "mobile", "push", "analytics", "stat",
    "stats", "track", "tracking", "ad", "ads", "map", "location", "pay",
    "login", "share", "auth", "im", "rtc", "vod", "live", "ocr", "tts", "ai",
    "iot", "apm", "log",
    "com", "org", "net", "cn", "gov", "edu", "mil", "int", "biz", "info",
    "pro", "xyz", "top", "vip", "ltd", "inc", "corp",
    "安全", "服务", "统计", "推送", "定位", "地图", "支付", "分享", "登录",
    "广告", "风控", "客服", "认证", "语音", "视频", "直播", "存储", "云服务",
    "移动", "组件", "插件", "框架", "引擎", "平台", "工具", "中心", "系统",
    "技术", "科技", "网络", "信息",
})
_SPLIT_VENDOR_STOPWORDS = frozenset({
    "阿里云", "腾讯云", "华为云", "百度云", "华为", "腾讯", "阿里", "百度",
    "字节", "字节跳动", "网易", "小米", "京东",
})


_BRAND_SYNONYMS = (
    ("微信开放平台", "微信opensdk", "wechat opensdk", "libwechatsdk", "微信登录"),
    ("支付宝", "alipay", "alipay sdk"),
    ("高德", "高德地图", "高德定位", "amap", "amaplocation"),
    ("百度地图", "百度定位", "baidu map", "baidulocation"),
    ("腾讯浏览服务", "tbs", "x5内核", "qb sdk"),
    ("bugly", "腾讯bugly"),
    ("友盟", "友盟+", "umeng"),
    ("极光", "极光推送", "jpush", "jcore"),
    ("个推", "getui", "igexin"),
    ("穿山甲", "pangle", "csj"),
    ("优量汇", "广点通", "gdt"),
    ("神策", "sensorsdata", "sensors analytics"),
    ("声网", "agora"),
    ("融云", "rongcloud"),
    ("网易云信", "nim"),
    ("数美", "shumei", "smatifraud"),
    ("同盾", "tongdun", "fmdevice"),
    ("快手联盟", "ksad"),
    ("小红书", "xiaohongshu"),
    ("华为推送", "hms push"),
    ("小米推送", "mipush"),
)
_BRAND_FUNC_SUFFIX_RE = re.compile(
    r"(?i)(?:[-_ +]?(?:sdk|api|kit|core|lite|pro|plus|open\s*sdk|开放平台|移动统计|统计分析|统计|定位|地图|推送|支付|登录|分享|客户端|广告|风控|认证|客服|组件|插件))+$"
)


def _aliases(name: str) -> List[str]:
    """一个 SDK 在政策里的写法可能和清单不一样：带不带「SDK」、中英文、带不带公司名。

    过滤通用功能词与拆分出的大厂母品牌词，避免「安全 SDK」「Acme-App-SDK」
    或「阿里云 OSS」被普通正文误判为已披露。
    """
    n = (name or "").strip()
    out = [n]
    # 若名称里混入了冒号说明（历史脏格式），优先截断到主体名
    head = re.split(r"[：:]", n, maxsplit=1)[0].strip()
    if len(head) >= 2:
        out.append(head)
    base = re.sub(r"(?i)([-_ ]?sdk|[-_ ]?SDK|SDK)$", "", head).strip("-_ +")
    if len(base) >= 2 and base.lower() not in _ALIAS_STOPWORDS and not base.isdigit():
        out.append(base)
    stripped = _BRAND_FUNC_SUFFIX_RE.sub("", base).strip("-_ +")
    if (len(stripped) >= 2 and stripped.lower() not in _ALIAS_STOPWORDS
            and stripped.lower() not in _SPLIT_VENDOR_STOPWORDS and not stripped.isdigit()):
        out.append(stripped)
    for sep in (".", "-", "_", " "):
        if sep in base:
            for tok in (base.split(sep)[-1], base.split(sep)[0]):
                if (len(tok) >= 3 and tok.lower() not in _ALIAS_STOPWORDS
                        and tok.lower() not in _SPLIT_VENDOR_STOPWORDS
                        and not tok.isdigit()):
                    out.append(tok)
    low_cands = {x.lower() for x in out}
    for group in _BRAND_SYNONYMS:
        if any(g in low_cands or (len(g) >= 2 and any(g in c for c in low_cands)) for g in group):
            for g in group:
                if g not in _ALIAS_STOPWORDS and g not in _SPLIT_VENDOR_STOPWORDS and len(g) >= 2:
                    out.append(g)
    return list(dict.fromkeys(x for x in out if len(x) >= 2))


def brief(sdks: List[Dict]) -> str:
    if not sdks:
        return ""
    lines = ["检测对象提供的第三方 SDK 清单（共 %d 个）：" % len(sdks)]
    for i, s in enumerate(sdks, 1):
        lines.append("%d. %s%s" % (i, s["name"], ("：%s" % s["desc"]) if s["desc"] else ""))
    return "\n".join(lines)


def compare(policy, sdks: List[Dict]) -> Dict:
    """逐个 SDK 核对隐私政策有没有提到它。"""
    full_text = getattr(policy, "full_text", "") or ""
    items = []
    for s in sdks:
        hit = None
        for a in _aliases(s["name"]):
            if a.isascii():
                matched = bool(re.search(
                    r"(?<![A-Za-z0-9_])" + re.escape(a) + r"(?![A-Za-z0-9_])",
                    full_text, re.I,
                ))
            else:
                matched = policy.count(a) > 0
            if matched:
                hit = a
                break
        items.append({"name": s["name"], "desc": s.get("desc", ""),
                      "mentioned": bool(hit), "matched": hit})
    missing = [i["name"] for i in items if not i["mentioned"]]
    return {"total": len(items), "mentioned": len(items) - len(missing),
            "missing": missing, "items": items}


def is_sdk_rule(rule) -> bool:
    text = (rule.title or "") + " " + (rule.requirement or "")
    return any(m in text for m in SDK_RULE_MARKERS)


def is_sdk_list_rule(rule) -> bool:
    """「应在隐私政策列出第三方 SDK 清单」这一类披露/目录核心项。"""
    t = rule.title or ""
    if any(bad in t for bad in ("热更新", "自启动", "删除相关代码", "跳转")):
        return False
    if "SDK" in t and any(k in t for k in ("清单", "目录", "列明", "披露", "公示", "基本情况", "未告知", "未声明")):
        return True
    return "第三方" in t and any(k in t for k in ("清单", "目录", "列明", "披露", "公示", "基本情况"))


def apply_sdk(findings, rules, policy, sdks: List[Dict]) -> Dict:
    """把清单比对结果写进相关检测项。返回比对结果供前端展示。

    - 涉及第三方的项：在「测试过程」后追加一句比对结果，整改建议追加补录要求；
    - 核心的「SDK 清单」项：清单里有而政策里一个都没提的 SDK 存在时，
      符合的结论降为「待核实」并提示复核 —— 工具不直接判不符合，
      因为政策可能用「合作伙伴」统称，是否构成问题由人（或 AI）定。
    """
    cmp = compare(policy, sdks)
    if not sdks:
        return cmp
    names = "、".join(cmp["missing"][:6]) + ("等" if len(cmp["missing"]) > 6 else "")
    note = ("【SDK 清单比对】操作者提供 %d 个第三方 SDK，隐私政策提及 %d 个，"
            "未提及 %d 个" % (cmp["total"], cmp["mentioned"], len(cmp["missing"])))
    if cmp["missing"]:
        note += "（%s）。" % names
    else:
        note += "。"
    extra_advice = ("建议在隐私政策的第三方共享 / SDK 目录中逐项列明各 SDK 的名称、"
                   "所属公司、收集的个人信息、使用目的及其隐私政策链接。")
    from .ai import _is_ai_note

    touched = []
    by_rule = {r.no: r for r in rules}
    for f in findings:
        if not getattr(f, "auto", True):
            continue
        if _is_ai_note(getattr(f, "note", "") or ""):
            continue
        r = by_rule.get(f.no)
        if r is None or getattr(r, "mode", "") == "manual" or not is_sdk_rule(r):
            continue
        f.process = (f.process or "").rstrip() + (" " if f.process else "") + note
        if cmp["missing"] and cmp["mentioned"] == 0 and is_sdk_list_rule(r) \
                and f.conclusion == "符合":
            f.conclusion = "待核实"
            f.process = (f.process.rstrip("。") + "。清单中的 SDK 在隐私政策中均未出现，"
                         "请复核政策是否以统称方式披露，或实际是否接入了清单所列 SDK。")
            f.note = (f.note + "+sdk").strip("+")
        if cmp["missing"] and f.conclusion not in ("符合", "不符合", "不适用"):
            f.advice = (f.advice or "").rstrip("。")
            f.advice = ((f.advice + "；") if f.advice and f.advice != "无" else "") + extra_advice
        touched.append(f.no)
    cmp["touchedNos"] = touched
    return cmp
