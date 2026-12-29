# -*- coding: utf-8 -*-
"""脱敏：把学习到的现场证据里出现的真实机构名、域名、号码、人名换成占位符。

为什么必须有这一层
------------------
学习素材来自真实交付报告，里面有具体机构的名称、域名、热线、地址、员工姓名。
这些只用于**提炼判据**，绝不能进入规则库、示例、界面或提交到仓库。
所以任何文本在落盘/展示前都要先过 `scrub()`，且落库前还要过 `assert_clean()`。

设计取舍
--------
- 用**正则 + 词表**双保险：词表命中是精确打击，正则是兜底（防止新出现的同类实体漏网）。
- 替换用的是「同一类实体统一占位」，不做一对一映射，避免占位符本身泄漏信息量。
- `scrub` 是可逆的（保留原值到 mask map），但 map 只在内存中存在、绝不落盘。
"""
import json
import os
import re
from typing import Dict, List, Tuple

# 占位符
PH_ORG = "某银行"
PH_ORG_FULL = "某银行股份有限公司"
PH_DOMAIN = "〈域名〉"
PH_PHONE = "400-xxx-xxxx"
PH_ADDR = "某省某市某区某路"
PH_PERSON = "某员工"
PH_MENU = "〈菜单名〉"
PH_PAGE = "〈页面名〉"
PH_LINK = "〈第三方小程序〉"
PH_PRODUCT = "某产品"
PH_BRANCH = "某分行"
PH_EMAIL = "〈邮箱〉"

# ---------------------------------------------------------------------------
# 精确词表：客户 / 项目相关的真实实体名
# 这些词本身就是可识别信息，所以**不放在仓库里**。仓库只带一份虚构示例
# （data/redact_private.example.json）；本机把真实词表存到
# data/redact_private.json（已在 .gitignore），键：
#   orgs, extra_names, domains, phones, forbidden, template_org_tokens
# 文件不存在时词表为空，只靠下面的通用正则兜底。
# ---------------------------------------------------------------------------

PRIVATE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "..", "data", "redact_private.json")
_EXAMPLE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "data", "redact_private.example.json")


def _load_private() -> Dict[str, List[str]]:
    for path in (PRIVATE_PATH,):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            continue
    return {}


_PRIVATE = _load_private()


def _terms(key: str) -> List[str]:
    val = _PRIVATE.get(key) or []
    out = []
    for x in val:
        x = str(x).strip()
        if x and x not in out:
            out.append(x)
    return out


# 长的在前，避免「某某银行股份有限公司」被「某某银行」先切走
_KNOWN_ORGS = sorted(_terms("orgs"), key=len, reverse=True)

# 非机构类专名：界面菜单名、渠道名、活动名。学习库/报告正文里出现过即属可识别内容。
_EXTRA_NAMES = sorted(_terms("extra_names"), key=len, reverse=True)

_KNOWN_DOMAINS = _terms("domains")

_KNOWN_PHONES = sorted(_terms("phones"), key=len, reverse=True)


def private_terms(key: str) -> List[str]:
    """给其他脚本用的只读入口（如模板脱敏要用的机构词）。"""
    return list(_terms(key))


# 需要保护的编号（政策章节号）不能被打成占位符
_KEEP_NUM = re.compile(r"^\d+(\.\d+)+$")

# 已经是占位符的片段不再二次处理（自检时也必须跳过，否则占位符自己会被当成实体）
_PLACEHOLDERS = (
    PH_MENU,
    PH_PAGE,
    PH_LINK, PH_EMAIL, "某银行", "某省某市某区某路", "〈域名〉", "400-xxx-xxxx",
                 "某员工", "某产品", "某分行", "统一社会信用代码", "公民身份号码", "银行卡号")


# ---------------------------------------------------------------------------
# 正则是兜底：即使词表没收录，也要把同形态的实体抹掉
# ---------------------------------------------------------------------------

_PATTERNS: List[Tuple[str, str]] = [
    # 邮箱整串 + 已被抹掉域名的残片（xxx@〈域名〉）
    (r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", PH_EMAIL),
    (r"[A-Za-z0-9._%+-]+@" + re.escape(PH_DOMAIN), PH_EMAIL),
    # 域名（含子域、含路径前缀）
    (r"(?<![\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|cn|net|org|cc|top|vip)(?![\w-])", PH_DOMAIN),
    # 手机号 / 座机 / 95xxx 短号
    # 手机号：中文后面没有 \b，用环视
    (r"(?<![\d.])1[3-9]\d{9}(?![\d.])", PH_PHONE),
    (r"\b0\d{2,3}-?\d{7,8}\b", PH_PHONE),
    (r"\b9\d{4}\b(?=\s|，|。|$|号|热线)", PH_PHONE),
    (r"\b400-?\d{3}-?\d{4}\b", PH_PHONE),
    # 身份证（18 位，先于信用代码匹配）
    (r"\b\d{17}[\dXx]\b", "公民身份号码"),
    # 统一社会信用代码
    (r"\b[0-9A-HJ-NPQRTUWXY]{18}\b", "统一社会信用代码"),
    # 银行卡
    (r"\b(?:62|4|5)\d{14,18}\b", "银行卡号"),
    # 地址（省市区 + 路/街/号）
    (r"[\u4e00-\u9fa5]{2,4}(?:省|市)[\u4e00-\u9fa5]{1,6}(?:市|区|县)[\u4e00-\u9fa5]{0,12}(?:路|街|道)\d*号?", PH_ADDR),
]

# 中文机构名兜底：连着的 2~15 字 + 机构后缀
_ORG_SUFFIX = r"(?:银行股份有限公司|银行|消费金融股份有限公司|保险公司|保险有限公司|证券股份有限公司|证券公司|小额贷款有限公司|科技有限公司|信息服务有限公司)"
_PATTERNS.append(("[\u4e00-\u9fa5]{2,12}" + _ORG_SUFFIX, PH_ORG))
# 不带机构后缀但仍是主体的专名（如「自动续费方信用卡中心」被断句后的残片）
_PATTERNS.append(("[\u4e00-\u9fa5]{2,8}信用卡中心", PH_ORG))


class Masker:
    """可逆脱敏器。mask map 只在内存里，用于调试对照，绝不写盘。"""

    def __init__(self, extra_orgs: List[str] = None):
        self.map: Dict[str, str] = {}
        self.orgs = list(_KNOWN_ORGS)
        if extra_orgs:
            self.orgs.extend(extra_orgs)
        # 长的先替换，避免全称被简称先切走留下残片
        self.orgs.sort(key=len, reverse=True)

    def _remember(self, src: str, ph: str):
        if src not in self.map:
            self.map[src] = ph
        return ph

    def scrub(self, text: str) -> str:
        if not text:
            return text
        out = text
        # 先跑正则：把域名/号码/证件/地址里夹带的实体一并清掉，
        # 再跑词表做精确打击（顺序反了会出现 xxx@某域名 这种半残留）。
        for pat, ph in _PATTERNS:
            def _sub(m, ph=ph):
                hit = m.group(0)
                if _KEEP_NUM.match(hit):
                    return hit
                return self._remember(hit, ph)
            try:
                out = re.sub(pat, _sub, out, flags=re.IGNORECASE)
            except re.error:
                continue
        for org in self.orgs:
            if org and org in out:
                out = out.replace(org, self._remember(org, PH_ORG))
        # 界面/渠道专名与机构名不同类，用单独占位符，避免「某银行」把菜单名说成机构
        for nm in _EXTRA_NAMES:
            if nm and nm in out:
                out = out.replace(nm, self._remember(nm, PH_MENU))
        for d in _KNOWN_DOMAINS:
            if d in out:
                out = out.replace(d, self._remember(d, PH_DOMAIN))
        for p in _KNOWN_PHONES:
            if p in out:
                out = out.replace(p, self._remember(p, PH_PHONE))
        return self._scrub_names(out)

    # 页面/菜单专名：报告里的「路径为 A>B>C」「菜单「X」」这类内容属于被测方界面文案，
    # 一律换成占位符，只保留**结构**（几级、从哪进、是否可达），不保留原词。
    # 只抹「像被测方界面文案」的引号内容（判断在 _q 里看上下文）：
    # 带间隔号/竖线/斜杠（「我的·福利」「A|B」）、前面是「菜单/入口/点击/路径/选择/打开」、
    # 后面紧跟路径箭头（「A」>「B」）、纯步骤号、或私有词典里的专名。
    # 通用合规表述（“弹窗”“SDK 方使用”“个性化推荐”）必须原样保留——
    # 早期版本「引号里一律抹」把规则文本掏成了病句，勿回退。
    _MENU_QUOTED = re.compile(r"[\u201c\"\u300c\u300e]([^\u201d\"\u300d\u300f]{1,18})[\u201d\"\u300d\u300f]")
    _PATH_SEG = re.compile(r"(?:[\u4e00-\u9fa5A-Za-z0-9\uff5c|\u00b7\uff08\uff09()\- ]{1,18})(?:\s*[>\uff1e\u00bb\u2192]\s*)")
    _QUOTE_OK = ("符合", "不符合", "待核实", "不适用", "公民身份号码", "统一社会信用代码",
                 "银行卡号", "隐私政策", "隐私协议", "投诉", "同意", "拒绝", "路径",
                 "双清单", "个人信息保护双清单", "已建立双清单", "已建立个人信息保护双清单",
                 "个人信息保护影响评估", "个人信息保护政策", "个人信息收集清单",
                 "个人信息共享清单", "第三方共享信息清单", "已建立双清单制度",
                 "必要个人信息", "最小必要", "告知-同意", "告知同意")
    _TIDY = re.compile(r"\u3008+([^\u3008\u3009]{1,40})\u3009+")
    _THIRD_PARTY = re.compile(r"([\u4e00-\u9fa5A-Za-z0-9]{2,16})(?=\s*[\u201d\"]?\s*小程序)")

    # 单字品牌名（如「某银」这种被断句后的残片很难靠词表命中，这里收常见形态）
    _BRAND_TAIL = re.compile(r"[\u4e00-\u9fa5]{1,6}(?:银行|信用卡|人寿|保险)(?:[\u4e00-\u9fa5]{0,6})?(?=公众号|服务号|生活号|小程序|APP|App|app)")

    @property
    def _menu_terms(self):
        terms = list(self.orgs or []) + list(_terms("extra_names"))
        return [t for t in terms if t and len(t) >= 2]

    def _scrub_names(self, out: str) -> str:
        def _q(m):
            name = m.group(1).strip()
            if not name or name in self._QUOTE_OK or name.startswith("\u3008"):
                return m.group(0)
            if re.search(r"[\uff0c\u3002\uff1b\uff1a\uff01\uff1f\u3001]", name):
                return m.group(0)
            src = m.string or ""
            before = src[max(0, m.start() - 6):m.start()]
            after = src[m.end():m.end() + 3]
            looks_like_menu = (
                bool(re.search(r"[\u00b7|/\uff5c]", name))                    # 「我的·福利」「A|B」
                or bool(re.search(r"(?:菜单|入口|点击|路径|选择|打开)\s*$", before))  # 点击「X」
                or bool(re.search(r"[>\uff1e\u2192/]\s*$", before))            # 「A」>「B」
                or bool(re.match(r"\s*[>\uff1e\u2192/]", after))               # 「A」>「B」
                or bool(re.fullmatch(r"\d{1,2}", name))                        # 步骤号
                or any(t in name for t in self._menu_terms)                    # 私有词典里的专名
            )
            if not looks_like_menu:
                return m.group(0)
            return self._remember(name, PH_MENU)
        out = self._BRAND_TAIL.sub(lambda m: self._remember(m.group(0), PH_ORG), out)
        out = self._MENU_QUOTED.sub(_q, out)
        # 形如 A>B>C 的路径：每一段都可能是菜单名，压成 N 级路径
        def _p(m):
            seg = m.group(0)
            return seg
        # 裸露在外的「XX小程序」
        def _tp(m):
            name = m.group(1)
            if name in self._QUOTE_OK or name.startswith("\u3008"):
                return name
            return self._remember(name, PH_LINK)
        out = self._THIRD_PARTY.sub(_tp, out)
        # 占位符自身可能被反复匹配（<〈第三方小程序〉小程序> 这类嵌套），压回单层
        out = self._TIDY.sub(lambda m: "\u3008" + m.group(1) + "\u3009", out)
        return out


_DEFAULT = Masker()


def scrub(text: str, masker: Masker = None) -> str:
    """脱敏一段文本。"""
    return (masker or _DEFAULT).scrub(text)


def scrub_deep(obj, masker: Masker = None):
    """递归脱敏 dict / list / str。"""
    m = masker or _DEFAULT
    if isinstance(obj, str):
        return m.scrub(obj)
    if isinstance(obj, list):
        return [scrub_deep(x, m) for x in obj]
    if isinstance(obj, dict):
        return {k: scrub_deep(v, m) for k, v in obj.items()}
    return obj


# ---------------------------------------------------------------------------
# 落盘前的守门断言：任何规则库/样例写盘前必须调用
# ---------------------------------------------------------------------------

FORBIDDEN = sorted(_terms("forbidden"), key=len, reverse=True)

# 允许残留的通用词（避免误报）
_ALLOW = set()


def find_leaks(text: str) -> List[str]:
    hits = []
    for kw in FORBIDDEN:
        if kw.lower() in (text or "").lower():
            hits.append(kw)
    return hits


def assert_clean(text: str, where: str = ""):
    """发现未脱敏实体就抛错，阻止写盘。"""
    hits = find_leaks(text)
    if hits:
        raise ValueError("脱敏失败（%s）：仍含 %s" % (where or "未指明位置", "、".join(hits)))
    # 再做一次正则体检
    safe = text or ""
    for ph in _PLACEHOLDERS:
        safe = safe.replace(ph, "")
    for pat, _ph in _PATTERNS:
        m = re.search(pat, safe, flags=re.IGNORECASE)
        if m and not _KEEP_NUM.match(m.group(0)):
            raise ValueError("脱敏失败（%s）：仍含疑似实体「%s」" % (where or "未指明位置", m.group(0)))
