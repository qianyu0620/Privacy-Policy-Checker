# -*- coding: utf-8 -*-
"""规则加载与判定引擎：把隐私政策文本 + 规则库 → 97 项检测结果。"""
import json
import os
import re
import threading
from typing import Dict, List, Optional, Tuple

from .model import (Rule, Check, Finding, CAT_POLICY, CAT_APP, CAT_OTHER,
                    CONFORM, NONCONFORM, PENDING, NA, PRIO_ISSUE, PRIO_SUGGEST,
                    SRC_POLICY, SRC_APP, SRC_BOTH,
                    STANDARD_STRICT, STANDARD_LENIENT, STANDARD_DEFAULT, STANDARDS)
from .policy import Policy, _norm
from .dates import date_finding, is_date_rule

# 判定模式
MODE_POLICY = "policy"    # 仅凭政策文本即可定论
MODE_HYBRID = "hybrid"    # 政策缺失即判不符合；政策齐全仍需人工实测确认
MODE_MANUAL = "manual"    # 只能人工实测（纯功能项）

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
RULES_DIR = os.path.join(DATA_DIR, "rules")


def load_items(platform: str) -> List[Dict]:
    """读取该平台的 97 项基础文本（编号/标题/要求/标准/分类等）。

    Android / iOS 各有独立的 184 项文本（安卓专属的替代方案措辞不同），
    但两者共享同一套 miniapp 结构编号，所以 items 文件是 items_app.json /
    items_ios.json；harmony 与 miniapp 共用同一份。
    """
    fn = os.path.join(DATA_DIR, "items_%s.json" % _items_key(platform))
    with open(fn, "r", encoding="utf-8") as f:
        return json.load(f)["items"]


def load_overlay(platform: str) -> Dict[str, Dict]:
    """读取该平台的判定逻辑覆盖层（按编号索引）。

    ios 有独立的 overlay（设备标识、相册/短信替代方案已改成 iOS 口径），
    android 与历史 "app" 共用 overlay_app.json。
    """
    fn = os.path.join(RULES_DIR, "overlay_%s.json" % _items_key(platform))
    if not os.path.exists(fn):
        return {}
    with open(fn, "r", encoding="utf-8") as f:
        return json.load(f)


_KNOWN_PLATFORMS = frozenset({
    "weixin", "gzghao", "zhifubao", "miniapp", "harmony", "app", "android", "ios",
})


def _items_key(platform: str) -> str:
    """平台 id → 数据文件名后缀（支持自定义基座 base_*）。

    只在这一个地方做归一，新增平台口径时改这里就够，
    不用去改 load_items / load_overlay 的调用方。
    """
    if isinstance(platform, str) and platform.startswith("base_"):
        from . import custom_templates as _ct_mod
        b = _ct_mod.get_base(platform)
        ref = str((b or {}).get("defaultRulePlatform") or "android")
        return _items_key(ref)
    if not isinstance(platform, str) or platform not in _KNOWN_PLATFORMS:
        raise ValueError("不支持的平台口径：%r" % (platform,))
    if platform == "ios":
        return "ios"
    if platform in ("android", "app"):
        return "app"
    return platform


_RULES_CACHE: Dict[str, List[Rule]] = {}
_CACHE_LOCK = threading.Lock()

# 缓存键附带数据文件的 (mtime, size)。长驻进程（Web 工作台一开就是几小时）里
# 规则 JSON 改完不会自动重载，曾经导致「改了 items 但分析还是旧标题」——
# 那种情况下界面上看不出任何异常，只有导出文档里才暴露。用 mtime+size 做指纹，
# 文件一变指纹就变，缓存自然失效，不必重启进程。
_RULES_STAMP: Dict[str, tuple] = {}


def _data_stamp(platform: str) -> tuple:
    """规则数据文件的指纹：(路径, mtime, size)。取不到就返回空指纹。"""
    key = _items_key(platform)
    parts = []
    for path in (os.path.join(DATA_DIR, "items_%s.json" % key),
                 os.path.join(RULES_DIR, "overlay_%s.json" % key)):
        try:
            st = os.stat(path)
            parts.append((path, st.st_mtime_ns, st.st_size))
        except OSError:
            parts.append((path, 0, 0))
    return tuple(parts)


def clear_rules_cache():
    """规则文件变了（热更新/测试改写 overlay）后调用。"""
    with _CACHE_LOCK:
        _RULES_CACHE.clear()
        _RULES_STAMP.clear()


_NUMERAL_SYNONYMS = (
    ("十五个工作日", "15个工作日"),
    ("十五日", "15日"),
    ("三十日", "30日"),
    ("十四周岁", "14周岁"),
    ("十八周岁", "18周岁"),
    ("七日", "7日"),
    ("七天", "7天"),
    ("三天", "3天"),
    ("三个工作日", "3个工作日"),
    ("五个工作日", "5个工作日"),
    ("十个工作日", "10个工作日"),
    ("未满14周岁的儿童", "未满十四周岁的儿童"),
)


def _kw_variants(kw: str) -> List[str]:
    """展开中文/阿拉伯数字同义写法，避免「15个工作日」误判缺失「十五个工作日」。"""
    s = kw or ""
    out = [s]
    for a, b in _NUMERAL_SYNONYMS:
        if a in s:
            v = s.replace(a, b)
            if v not in out:
                out.append(v)
        elif b in s:
            v = s.replace(b, a)
            if v not in out:
                out.append(v)
    return out


def _compile_check(chk: Check) -> Check:
    """预编译正则并预归一化关键词/数字同义词，消除每次 analyze 的重复计算。"""
    if chk.regex:
        try:
            chk._compiled_re = re.compile(chk.regex)
        except re.error:
            chk._compiled_re = None
    else:
        chk._compiled_re = None
    kws = chk.keywords or []
    chk._kw_groups = [_kw_variants(k) for k in kws if k]
    chk._flat_kws = []
    seen = set()
    for grp in chk._kw_groups:
        for v in grp:
            if v not in seen:
                seen.add(v)
                chk._flat_kws.append(v)
    chk._norm_kw_groups = [[nk for nk in (_norm(v) for v in grp) if nk] for grp in chk._kw_groups]
    chk._norm_flat_kws = [nk for nk in (_norm(v) for v in chk._flat_kws) if nk]
    return chk


def load_rules(platform: str, template_id: Optional[str] = None) -> List[Rule]:
    """加载规则列表。**结果按平台（或自定义模板）+ 文件指纹缓存**。

    每项要构造 Rule + 若干 Check 对象，实测单次约 9ms；并发时每个请求都重做一遍，
    既是纯浪费也增加 GC 压力。返回的列表必须当作**只读**用（eval_rule 不改 rule，
    只改它产出的 Finding），需要改动请 deepcopy。

    缓存按「平台/模板 + 数据文件指纹」失效，所以改完 JSON 不用重启进程。
    """
    tid = str(template_id or "").strip()
    if tid:
        from . import custom_templates as _ct_mod
        cache_key = (platform, tid)
        stamp = _ct_mod.template_stamp(tid)
        with _CACHE_LOCK:
            cached = _RULES_CACHE.get(cache_key)
            if cached is not None and _RULES_STAMP.get(cache_key) == stamp:
                return cached
        tpl = _ct_mod.get_template(tid)
        if tpl is None:
            raise ValueError("自定义模板不存在或已被删除：%s" % tid)
        raw_items = [it for it in (tpl.get("items") or []) if isinstance(it, dict) and it.get("enabled", True) is not False]
        if not raw_items:
            raise ValueError("自定义模板「%s」没有启用的检测项" % (tpl.get("name") or tid))
        rules = _build_rules_from_custom_items(raw_items)
        with _CACHE_LOCK:
            _RULES_CACHE[cache_key] = rules
            _RULES_STAMP[cache_key] = stamp
        return rules

    stamp = _data_stamp(platform)
    with _CACHE_LOCK:
        cached = _RULES_CACHE.get(platform)
        if cached is not None and _RULES_STAMP.get(platform) == stamp:
            return cached
    items = load_items(platform)
    overlay = load_overlay(platform)
    rules = []
    for it in items:
        ov = overlay.get(it["no"], {})
        checks = []
        for c in ov.get("checks", []):
            checks.append(_compile_check(Check(type=c.get("type", "kw_any"),
                                               keywords=c.get("keywords", []),
                                               regex=c.get("regex", ""),
                                               weight=c.get("weight", 1.0),
                                               hint=c.get("hint", ""))))
        r = Rule(
            no=it["no"], title=it["title"], section=it["section"], group=it["group"],
            requirement=it["requirement"], classification=it["classification"],
            standard=it["standard"], priority=it["priority"],
            category=ov.get("category", _default_category(it)),
            source=ov.get("source", SRC_POLICY),
            checks=checks,
            topic=ov.get("topic", []),
            pass_note=ov.get("pass_note", ""),
            fail_note=ov.get("fail_note", ""),
            advice=ov.get("advice", ""),
            advice_pass=ov.get("advice_pass", "无"),
        )
        # 记录模式（不进 dataclass，挂在动态属性上以保持序列化干净）
        r.mode = ov.get("mode", MODE_POLICY)
        r.required = ov.get("required", True)
        # 还要抓包/看端口才能定论 → 待办归「抓包验证」
        r.capture = bool(ov.get("capture", False))
        # 宽松档的替代判据。没配就沿用严格档的判据（多数项两档结论相同）。
        r.lenient = _parse_lenient(ov.get("lenient"))
        from .lenient_rules import alternatives
        r.equivalents = [_compile_check(Check(**c)) for c in alternatives(r.title)]
        rules.append(r)
    with _CACHE_LOCK:
        _RULES_CACHE[platform] = rules
        _RULES_STAMP[platform] = stamp
    return rules


def _build_rules_from_custom_items(raw_items: List[Dict]) -> List[Rule]:
    from .lenient_rules import alternatives
    rules: List[Rule] = []
    for it in raw_items:
        checks = []
        for c in it.get("checks") or []:
            if not isinstance(c, dict):
                continue
            checks.append(_compile_check(Check(
                type=c.get("type", "kw_any"),
                keywords=c.get("keywords", []),
                regex=c.get("regex", ""),
                weight=c.get("weight", 1.0),
                hint=c.get("hint", ""),
            )))
        r = Rule(
            no=it["no"],
            title=it["title"],
            section=it.get("section") or "",
            group=it.get("group") or "",
            requirement=it.get("requirement") or "",
            classification=it.get("classification") or "",
            standard=it.get("standard") or "",
            priority=it.get("priority") or PRIO_ISSUE,
            category=it.get("category") or _default_category(it),
            source=it.get("source") or SRC_POLICY,
            checks=checks,
            topic=list(it.get("topic") or []),
            pass_note=it.get("pass_note") or "",
            fail_note=it.get("fail_note") or "",
            advice=it.get("advice") or "",
            advice_pass=it.get("advice_pass") or "无",
        )
        r.mode = it.get("mode") or MODE_POLICY
        r.required = True
        r.capture = bool(it.get("capture", False))
        r.lenient = _parse_lenient(it.get("lenient"))
        r.equivalents = [_compile_check(Check(**c)) for c in alternatives(r.title)]
        rules.append(r)
    return rules


def _parse_lenient(block) -> Optional[Dict]:
    """把 overlay 里的 lenient 段解析成 {checks, pass_note, fail_note, advice}。

    宽松档的判据不是「这一项一律放过」，而是**另一组更弱的条件**，
    照样按当期政策文本重新求值。这样换一份政策时结论会跟着变，
    不会像写死结论那样把别家的真问题漏掉。
    """
    if not isinstance(block, dict):
        return None
    raw = block.get("checks")
    if not isinstance(raw, list) or not raw:
        return None
    checks = []
    for c in raw:
        checks.append(_compile_check(Check(type=c.get("type", "kw_any"),
                                           keywords=c.get("keywords", []),
                                           regex=c.get("regex", ""),
                                           weight=c.get("weight", 1.0),
                                           hint=c.get("hint", ""))))
    return {
        "checks": checks,
        "pass_note": block.get("pass_note", ""),
        "fail_note": block.get("fail_note", ""),
        "advice": block.get("advice", ""),
    }


def _default_category(it: Dict) -> str:
    sec = it.get("section", "")
    if sec.startswith("5.1"):
        return CAT_POLICY
    if sec.startswith("5.6") or sec.startswith("5.8"):
        return CAT_OTHER
    return CAT_APP


# ---------------------------------------------------------------------------
# 单条检测单元求值
# ---------------------------------------------------------------------------

def eval_check(chk: Check, policy: Policy) -> Tuple[bool, List[str]]:
    """返回 (是否满足, 证据句列表)。使用预编译正则与预展开数字同义词。"""
    t = chk.type
    norm_text = policy.norm_text
    kw_groups = getattr(chk, "_kw_groups", None)
    norm_groups = getattr(chk, "_norm_kw_groups", None)
    flat_kws = getattr(chk, "_flat_kws", None)
    norm_flat = getattr(chk, "_norm_flat_kws", None)
    if kw_groups is None:
        _compile_check(chk)
        kw_groups = chk._kw_groups
        norm_groups = chk._norm_kw_groups
        flat_kws = chk._flat_kws
        norm_flat = chk._norm_flat_kws

    if t == "kw_all":
        ev, ok = [], True
        for grp, ngrp in zip(kw_groups, norm_groups):
            matched_kw = None
            for v, nv in zip(grp, ngrp):
                if nv in norm_text:
                    matched_kw = v
                    break
            if matched_kw is None:
                ok = False
                break
            ev.extend(policy.evidence([matched_kw], max_items=1))
        return ok, ev

    if t == "kw_none":
        hit = any(nv in norm_text for nv in norm_flat)
        return (not hit), ([] if not hit else policy.evidence(flat_kws, max_items=2))

    if t == "section":
        ok = policy.has_section_about(flat_kws)
        if ok:
            return True, policy.evidence(flat_kws, max_items=1, prefer_section=True)
        return ok, []

    if t == "regex":
        cre = getattr(chk, "_compiled_re", None)
        m = cre.search(policy.full_text) if cre is not None else (re.search(chk.regex, policy.full_text) if chk.regex else None)
        if m:
            return True, policy.evidence([m.group(0)], max_items=1) or [m.group(0)]
        return False, []

    # 默认 kw_any
    hits = policy.evidence(flat_kws, max_items=2)
    return bool(hits), hits


def eval_rule(rule: Rule, policy: Policy, standard: str = STANDARD_DEFAULT) -> Finding:
    """对一项检测项求值。

    standard 决定用哪一组判据：
      strict  —— 规则库 checks（要求表述完整、准确、前后一致）
      lenient —— 规则库 lenient.checks（只要求"提到过且不自相矛盾"）
                 没配 lenient 段的项，两档共用严格判据，结论一致。
    """
    mode = getattr(rule, "mode", MODE_POLICY)
    if mode == MODE_POLICY and is_date_rule(rule):
        return date_finding(rule, policy.full_text, standard)
    lenient_block = getattr(rule, "lenient", None) if standard == STANDARD_LENIENT else None

    if lenient_block:
        active_checks = lenient_block["checks"]
    else:
        active_checks = rule.checks
    active_fail_note = (lenient_block or {}).get("fail_note") or rule.fail_note
    active_advice = (lenient_block or {}).get("advice") or rule.advice
    active_pass_note = (lenient_block or {}).get("pass_note") or rule.pass_note
    used_lenient = bool(lenient_block)

    results = []
    evidence: List[str] = []
    for chk in active_checks:
        ok, ev = eval_check(chk, policy)
        results.append((chk, ok))
        evidence.extend(ev)

    # The detailed checks and their equivalents are alternative complete paths.
    # Never combine partial evidence from the two or relax manual checks.
    if (standard == STANDARD_LENIENT and mode != MODE_MANUAL and results
            and not all(ok for _, ok in results) and getattr(rule, 'equivalents', None)):
        alternative = [(c, eval_check(c, policy)) for c in rule.equivalents]
        if all(ok for _, (ok, _) in alternative):
            active_checks = rule.equivalents
            results = [(c, ok) for c, (ok, _) in alternative]
            evidence = [fragment for _, (_, parts) in alternative for fragment in parts]
            active_pass_note = ''
            used_lenient = True

    total = len(active_checks)
    weight_total = sum(c.weight for c in active_checks) or 1.0
    weight_pass = sum(c.weight for c, ok in results if ok)
    ratio = weight_pass / weight_total

    # 未命中项的一句说明
    missing = [c for c, ok in results if not ok]

    if mode == MODE_MANUAL:
        # 默认人工项：工具不下结论。政策文本的分析结果只作参考附在后面，
        # 结论与测试过程由本人实际操作 / 复核 / 抓包后补充。
        # 参考句不照搬 pass_note / fail_note 里的「经核查……符合规范」结论性措辞，
        # 只陈述政策文本里看到了什么，避免未实测就写成已核查。
        if total == 0:
            ref = ""
        elif ratio < 1.0:
            ref = "政策文本参考：" + _compose_fail(rule, missing, policy)
            ref = ref.rstrip("。") + "。"
        else:
            seen = "、".join("“%s”" % e[:24] for e in _dedup(evidence)[:2] if e)
            ref = "政策文本参考：隐私政策已提及该项内容" + ("（如%s）" % seen if seen else "")
            ref = ref.rstrip("。") + "。"
        return Finding(no=rule.no, conclusion=PENDING,
                       process=("待人工操作补充：本项目需本人实际操作、实测复核"
                                + ("并抓包" if getattr(rule, "capture", False) else "")
                                + "后填写结论与截图。" + ref),
                       advice=rule.advice or "无", evidence=evidence[:3], auto=True,
                       note="manual")

    if total == 0:
        # 规则库里没给判定逻辑 → 工具对这条**没有任何可陈述的依据**。
        # 从前这里回「待核实」，结果它会一直待在待办清单最上面，看起来像
        # 「工具发现了问题待确认」；实际是规则库缺数据。现在如实说缺什么，
        # 并把这个缺口单独标出来（note=no-check），免得被当成检测发现。
        gap = ("本项目在规则库中尚未配置判定逻辑（既无政策判据，也无实测指引），"
               "工具据此无法给出任何结论，需由检测人按 %s 的要求直接判定"
               % (rule.standard or "对应标准"))
        return Finding(no=rule.no, conclusion=PENDING,
                       process="规则库缺口：" + gap,
                       advice=rule.advice or "请按检测标准人工判定本项目并补充规则",
                       evidence=[], auto=True, note="no-check")

    if ratio < 1.0:
        # 判据未满足 → 不符合
        return Finding(no=rule.no, conclusion=NONCONFORM,
                       process=active_fail_note or _compose_fail(rule, missing, policy),
                       advice=active_advice or _default_advice(rule),
                       evidence=_dedup(evidence)[:4], auto=True,
                       note=STANDARD_LENIENT if used_lenient else "")

    # 判据全过
    if mode == MODE_HYBRID:
        return Finding(no=rule.no, conclusion=PENDING,
                       process=active_pass_note or "隐私政策已载明相关规则，需结合实际功能测试确认",
                       advice="无", evidence=_dedup(evidence)[:4], auto=True,
                       note="policy-ok-need-test")

    return Finding(no=rule.no, conclusion=CONFORM,
                   process=active_pass_note or "经核查，隐私政策已载明相关要求",
                   advice=rule.advice_pass or "无",
                   evidence=_dedup(evidence)[:4], auto=True,
                   note=STANDARD_LENIENT if used_lenient else "")


def _compose_fail(rule: Rule, missing: List[Check], policy: Policy) -> str:
    # 判据提示本身常以「隐私政策未…」开头，拼接时去掉，否则成「隐私政策隐私政策未…」
    hints = [re.sub(r"^(经核查[，,]?)?(本隐私政策|隐私政策|政策)", "", c.hint).strip(" ，,")
             for c in missing if c.hint]
    if hints:
        return "经核查，隐私政策" + "；".join(hints) + "。"
    return "经核查，隐私政策未完整载明本项目所要求的告知内容。"


def _dedup(xs: List[str]) -> List[str]:
    out, seen = [], set()
    for x in xs:
        k = x[:30]
        if x and k not in seen:
            seen.add(k)
            out.append(x)
    return out


def _default_advice(rule: Rule) -> str:
    if rule.priority == PRIO_SUGGEST:
        return "建议在隐私政策中补充载明本项目要求的相关内容。"
    return "应在隐私政策中补充载明本项目要求的相关内容。"


# ---------------------------------------------------------------------------
# 批量
# ---------------------------------------------------------------------------

def analyze(policy: Policy, platform: str,
            standard: str = STANDARD_DEFAULT,
            template_id: Optional[str] = None) -> List[Finding]:
    """跑全量检测项。standard 决定用严格档还是宽松档判据；template_id 指定自定义模板。"""
    standard = normalize_standard(standard)
    rules = load_rules(platform, template_id=template_id)
    return [eval_rule(r, policy, standard) for r in rules]


def normalize_standard(standard) -> str:
    """把前端/命令行传来的各种写法归一到 strict / lenient。"""
    s = str(standard or "").strip().lower()
    if s in (STANDARD_LENIENT, "loose", "宽松", "宽", "lenient"):
        return STANDARD_LENIENT
    return STANDARD_STRICT


def lenient_rule_nos(platform: str) -> List[str]:
    """哪些项在宽松档有独立判据（用于前端提示"这一项两档结论可能不同"）。"""
    return [
        r.no for r in load_rules(platform)
        if getattr(r, "lenient", None) or getattr(r, "equivalents", None) or is_date_rule(r)
    ]


# 互斥分支项：5.3.1.4（属 39 种常见服务类型）与 5.3.1.5（不属常见类型）是对立的，
# 检测对象只能落在其中一个分支。
# 2026-12-07 定稿：先按「检测对象是什么服务类型」定下适用哪一项，
# 另一项直接不适用；再看适用那一项有没有列出各业务功能所需的个人信息范围。
PAIR_EXCLUSIONS = [("5.3.1.4", "5.3.1.5")]
PAIR_STD_TITLE = "标准服务类型必要性"
PAIR_NONSTD_TITLE = "非标准服务类型必要性"

SVC_AUTO, SVC_STANDARD, SVC_NONSTANDARD = "auto", "standard", "nonstandard"

# 《常见类型移动互联网应用程序必要个人信息范围规定》的 39 类常见服务类型。
# 「类型」栏命中其中之一 → 属常见类型（5.3.1.4）；其余（如金融营销、信用卡服务）→ 非常见类型（5.3.1.5）。
COMMON_SERVICE_TYPES = [
    "地图导航", "网络约车", "网约车", "即时通信", "网络社区", "网络支付", "网上购物",
    "餐饮外卖", "邮件快件寄递", "快递", "交通票务", "婚恋相亲", "求职招聘", "网络借贷",
    "房屋租售", "二手房", "二手车交易", "问诊挂号", "旅游服务", "酒店服务", "网络游戏",
    "学习教育", "在线教育", "本地生活", "女性健康", "用车服务", "投资理财", "手机银行",
    "邮箱云盘", "网盘", "远程会议", "网络直播", "在线影音", "短视频", "新闻资讯",
    "运动健身", "浏览器", "输入法", "安全管理", "电子图书", "演出票务", "应用商店",
    "实用工具",
]


def normalize_service_type(value, app_type: str = "") -> str:
    """把前端的选项 + 「类型」栏文字归一成 standard / nonstandard。

    明确选了就按选的；没选（auto）就按「类型」栏文字是否命中 39 类常见服务类型判断。
    """
    v = str(value or "").strip().lower()
    if v in (SVC_STANDARD, "standard", "标准", "常见"):
        return SVC_STANDARD
    if v in (SVC_NONSTANDARD, "nonstandard", "非标准", "非常见"):
        return SVC_NONSTANDARD
    text = str(app_type or "")
    if not text.strip():
        return SVC_AUTO          # 类型栏空着、又没明确选：只能沿用「一项符合另一项不适用」
    for t in COMMON_SERVICE_TYPES:
        if t in text:
            return SVC_STANDARD
    return SVC_NONSTANDARD


def _pair_by_title(rules, title_part: str):
    for r in rules or []:
        t = r.title or ""
        if title_part == PAIR_STD_TITLE:
            if PAIR_STD_TITLE in t and "非标准" not in t:
                return r.no
        elif title_part in t:
            return r.no
    return None


def apply_pair_rules(findings: List[Finding], service_type: str = SVC_AUTO,
                     app_type: str = "", rules=None) -> List[Finding]:
    """对立项收口。

    1. 服务类型已知（操作者选定或按「类型」栏推断）→ 不适用的那一项直接「不适用」，
       适用那一项正常保留（符合 / 不符合都看它有没有列出各业务功能所需的个人信息范围）。
    2. 服务类型未知（auto 且推断不出）→ 沿用老规则：一项符合，另一项不适用。

    放在 AI 研判和用户覆盖之后执行（最终裁决），保证落到报告里的对立关系自洽。
    两项都符合时以常见类型分支为准（若仅非标准分支为人工覆盖符合，则优先保留人工覆盖）。
    """
    by_no = {f.no: f for f in findings}
    pairs = list(PAIR_EXCLUSIONS)
    if rules:
        a = _pair_by_title(rules, PAIR_STD_TITLE)
        b = _pair_by_title(rules, PAIR_NONSTD_TITLE)
        pairs = [(a, b)] if (a and b) else []
    elif "5.3.1.8" in by_no and "5.3.1.9" in by_no and len(by_no) > 100:
        pairs = [("5.3.1.8", "5.3.1.9")]

    svc = normalize_service_type(service_type, app_type)

    def _na(loser: Finding, winner_no: str, why: str):
        if loser.conclusion == NA or not getattr(loser, "auto", True):
            return
        loser.conclusion = NA
        loser.process = ("%s本项目不适用，按 %s 判定。" % (why, winner_no))
        loser.advice = "无"
        loser.evidence = []
        loser.auto = True
        loser.note = ((loser.note + "+pair-exclusion").strip("+"))

    for std_no, nonstd_no in pairs:
        fa, fb = by_no.get(std_no), by_no.get(nonstd_no)
        if not fa or not fb:
            continue
        if fa.conclusion == NA and fb.conclusion == NA:
            continue
        if svc == SVC_STANDARD:
            t = (app_type or "").strip()
            why = ("检测对象属于 39 种常见服务类型（%s）。" % t) if t else \
                  "检测对象属于 39 种常见服务类型。"
            _na(fb, std_no, why)
            continue
        if svc == SVC_NONSTANDARD:
            t = (app_type or "").strip()
            why = ("检测对象类型「%s」不属于 39 种常见服务类型。" % t) if t else \
                  "检测对象不属于 39 种常见服务类型。"
            _na(fa, nonstd_no, why)
            continue
        if fa.conclusion == CONFORM and fb.conclusion == CONFORM:
            if not getattr(fb, "auto", True) and getattr(fa, "auto", True):
                winner, loser = fb, fa
            else:
                winner, loser = fa, fb
        elif fa.conclusion == CONFORM:
            winner, loser = fa, fb
        elif fb.conclusion == CONFORM:
            winner, loser = fb, fa
        else:
            continue
        if loser.conclusion == NA:
            continue
        _na(loser, winner.no, "本项目与 %s 对立适用：检测对象类型已按该分支判定符合，" % winner.no)
    return findings


def stats(findings: List[Finding], rules: List[Rule]) -> Dict:
    by_no = {r.no: r for r in rules}
    out = {"total": len(findings), "conform": 0, "nonconform": 0, "pending": 0, "na": 0,
           "issue": 0, "suggest": 0, "by_category": {}}
    for f in findings:
        r = by_no.get(f.no)
        cat = r.category if r else CAT_OTHER
        d = out["by_category"].setdefault(
            cat, {"total": 0, "nonconform": 0, "issue": 0, "suggest": 0,
                  "conform": 0, "pending": 0, "na": 0})
        d["total"] += 1
        if f.conclusion == CONFORM:
            out["conform"] += 1
            d["conform"] += 1
        elif f.conclusion == NA:
            out["na"] += 1
            d["na"] += 1
        elif f.conclusion == NONCONFORM:
            out["nonconform"] += 1
            d["nonconform"] += 1
            if r and r.priority == PRIO_ISSUE:
                out["issue"] += 1
                d["issue"] += 1
            else:
                out["suggest"] += 1
                d["suggest"] += 1
        else:
            out["pending"] += 1
            d["pending"] += 1
    return out
