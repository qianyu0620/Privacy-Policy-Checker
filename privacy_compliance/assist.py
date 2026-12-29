# -*- coding: utf-8 -*-
"""待办清单：告诉用户「哪些还得你亲自去做」。

用户明确说过：抓包和软件测试仍由本人来做。所以工具的价值不是替用户测，
而是把 97 项里**哪些能靠政策文本定论、哪些必须上手实测/抓包**分清，
并把人要做的事写成可勾选的清单（带具体动作提示）。

判定依据（三层）：
1. 规则库的 mode
   - policy  —— 纯文本可判
   - hybrid  —— 文本齐了也得实测确认
   - manual  —— 只能人工
2. 规则库的 source
   - 政策文本  —— 文本为唯一依据
   - 两者结合  —— 文本 + 功能表现共同构成结论
   - 功能实测  —— 必须有运行证据
3. 结论是否需要人来收口
   - 待核实(结论为空) —— 无论如何都要人补
   - 已判不符合但属功能类 —— 需要用实测/抓包证据坐实，否则报告站不住
"""
import re
from typing import Dict, List

from .model import (Rule, Finding, PENDING, NONCONFORM, CONFORM, NA,
                    SRC_POLICY, SRC_APP, SRC_BOTH)

# 待办种类（前端按这个分组、上色）
KIND_TEST = "功能测试"      # 需要在小程序/公众号里点
KIND_CAPTURE = "抓包验证"   # 需要抓网络请求看 SDK/接口
KIND_REVIEW = "待复核"      # 政策文本已有结论，需对照实际功能/渠道复核后确认
KIND_CONFIRM = "待复核"     # 已判不符合但依赖功能表现，需实测坐实
KIND_MANUAL = "人工操作"    # 用户指定的默认人工项：去号内操作、查历史信息、截图后补结论

# 两大拨（用户 2026-12-07 定稿：带复核的不算进「需人工操作」）：
#   manual —— 默认人工项：工具不下结论，必须本人操作/抓包后补
#   review —— 工具已给出结论，但要对照实际功能复核后才能写进报告
GROUP_MANUAL = "manual"
GROUP_REVIEW = "review"
GROUP_LABEL = {GROUP_MANUAL: "需人工操作", GROUP_REVIEW: "带复核"}

# 「这件事要怎么做」的动作提示，按编号前缀粗匹配；命中越具体越优先
_HINT_RULES = [
    (r"^5\.1\.1\.2$|^5\.1\.4\.[13]$",
     "实际打开检测对象，按真实入口路径查找隐私政策，"
     "记录从进入应用到打开政策共几步、政策是否可正常打开、是否在固定路径展示，"
     "并截图留证"),
    (r"^5\.2\.[78]\.|^5\.3\.3\.|^5\.2\.5\.",
     "运行检测对象，触发对应功能（定位、拍照、录音、相册、通讯录等），"
     "同时抓包观察是否在用户未主动触发时发起了采集请求；截图权限弹窗时机"),
    (r"^5\.3\.1\.|^5\.3\.2\.|^5\.3\.4\.",
     "逐项核对表单/授权弹窗实际索取的字段与场景，判断是否超出当前业务必要范围；"
     "同时抓包看实际上报字段是否多于声称范围"),
    (r"^5\.4\.",
     "持续观察消息触达频率（模板消息/群发/客服消息），记录一天内条数与是否可退订；"
     "测试拒绝授权后是否反复弹窗"),
    (r"^5\.5\.2\.|^5\.5\.1\.",
     "抓包比对：实际发起的第三方 SDK 请求 vs 隐私政策 SDK 清单，"
     "核对是否存在清单外第三方、是否超范围传输个人信息"),
    (r"^5\.6\.2\.|^5\.6\.3\.",
     "实际走一遍注销/撤回同意/投诉路径，验证是否可达成、是否设置不合理条件、"
     "是否有响应时限说明"),
    (r"^5\.8\.4\.5$",
     "拨打客服热线，记录接通率与平均等待时长，多次尝试"),
    (r"^5\.8\.5\.",
     "检索该主体近期历史推文/活动页，核对是否存在违禁词、诱导分享、虚假宣传"),
]

_TITLE_HINTS = [
    (("不满14周岁", "未成年人", "适龄"),
     "核查涉及未成年人/儿童功能的专门处理规则、监护人单独同意流程及适龄提示界面，并截图留证"),
    (("无法正常访问", "无法访问", "难以访问", "固定路径"),
     "实际打开检测对象，按真实入口路径查找隐私政策，记录点击步骤数与链接加载状态，并截图留证"),
    (("投诉", "举报"),
     "检查应用内投诉/举报渠道与处理机制公示页，核对处理时限、反馈渠道并截图留证"),
    (("客服热线",),
     "核对公示客服热线准确性并多次试拨，记录接通率与等待时长"),
    (("双清单", "共享个人信息基本情况", "收集个人信息基本情况"),
     "进入应用隐私设置查找「已收集个人信息清单」和「与第三方共享个人信息清单」，核对字段完整性并截图留证"),
    (("开屏", "弹窗信息"),
     "多次冷启动观察开屏页与弹窗关闭/跳过按钮的大小、位置及是否易误触，并截图留证"),
    (("自启动", "关联启动"),
     "检查应用后台启动与关联启动记录，以及设置中是否提供关闭开关，并截图留证"),
    (("日历", "应用程序列表", "软件安装列表", "设备信息", "短信", "通话记录", "通讯录", "位置", "定位", "相册", "录音", "拍摄", "生物识别", "传感器", "剪贴板", "剪切板"),
     "运行检测对象并触发对应敏感权限/信息采集场景，结合抓包或行为监控核对申请时机、目的说明与上报范围，并截图留证"),
    (("SDK", "第三方"),
     "抓包比对实际发起的第三方/SDK 请求与隐私政策 SDK 清单，核对是否存在清单外第三方或超范围采集"),
    (("注销", "更正", "删除", "撤回同意"),
     "实际走一遍查询/更正/删除/撤回同意/注销流程，验证功能真实可用且未设置不合理门槛"),
    (("定向推送", "个性化"),
     "查看推荐/推送内容是否显著标识个性化展示，以及是否提供便捷的关闭或退出开关"),
    (("便捷卸载",),
     "实际走一遍应用卸载流程，确认可便捷卸载且无诱导阻拦"),
]

_DEFAULT_HINT = "结合政策文本结论，运行实际功能确认行为与声明一致，并截图留证"


# 只有抓包能看清的项：接口里究竟传了什么、传给了谁
_CAPTURE_PATTERNS = r"^5\.5\.|^5\.2\.[78]\.|^5\.3\.3\.|^5\.2\.5\."
_CAPTURE_TITLE_TERMS = (
    "抓包", "后台", "未打开", "静默", "上报", "传输", "加密", "明文",
    "第三方", "SDK", "主动触发", "停止收集", "应用程序列表", "软件安装列表",
    "设备信息", "设备识别码", "传感器", "剪贴板", "剪切板", "地理位置", "位置信息",
    "通话记录", "短信", "日历", "通讯录", "相册", "录音", "录像", "生物识别",
)
_NON_CAPTURE_TITLE_TERMS = (
    "分别申请同意", "服务类型分别", "弹窗", "开屏", "关闭按钮", "显著区分",
    "退出或关闭个性化", "难以访问", "无法正常访问", "固定路径", "双清单",
    "投诉", "客服热线", "适龄", "便捷卸载", "欺骗用户下载",
)


_NON_SNS_PLATFORMS = frozenset({"miniapp", "harmony", "android", "ios", "app"})
_APP_HINT_RULES = [
    (r"^5\.4\.",
     "持续观察应用弹窗、权限申请频次与退出/关闭选项，测试拒绝授权后是否反复弹窗索权"),
]


def _hint_for(no: str, title: str = "", platform: str = "") -> str:
    t = (title or "").strip()
    if t:
        for kws, hint in _TITLE_HINTS:
            if any(k in t for k in kws):
                return hint
    non_sns = (platform or "").strip().lower() in _NON_SNS_PLATFORMS or (
        not (platform or "").strip() and any(k in t for k in ("App", "APP", "小程序", "元服务"))
    )
    if non_sns:
        for pattern, hint in _APP_HINT_RULES:
            if re.search(pattern, no):
                return hint
    for pattern, hint in _HINT_RULES:
        if re.search(pattern, no):
            if non_sns and "模板消息" in hint:
                continue
            return hint
    return _DEFAULT_HINT


def _kind_for(no: str, fallback: str, capture: bool = False, title: str = "") -> str:
    """按编号/标题分派「抓包」还是「点功能」，让清单能分两拨去做。

    规则库显式标了 capture 的优先；提供 title 时按语义判定，避免跨口径编号错位
    把纯界面授权项（如 5.2.5.2「未按照服务类型分别申请同意」）误归到抓包验证。
    """
    if capture:
        return KIND_CAPTURE
    t = (title or "").strip()
    if t:
        if any(k in t for k in _NON_CAPTURE_TITLE_TERMS) and not any(k in t for k in ("SDK", "第三方", "后台", "加密", "传输")):
            return fallback
        if any(k in t for k in _CAPTURE_TITLE_TERMS):
            return KIND_CAPTURE
        return fallback
    if re.search(_CAPTURE_PATTERNS, no):
        return KIND_CAPTURE
    return fallback


def _kind(rule: Rule, fallback: str) -> str:
    return _kind_for(rule.no, fallback, bool(getattr(rule, "capture", False)), title=rule.title or "")


def classify(rule: Rule, finding: Finding, platform: str = "") -> Dict:
    """给单项打上「人要不要做、做什么」的标签。

    返回 needed（人是否必须介入）、kind（做什么类活）、group（归「需人工操作」还是「带复核」）、
    hint（怎么做）、reason（为什么要做）。
    """
    mode = getattr(rule, "mode", "policy")
    source = rule.source or SRC_POLICY
    conclusion = finding.conclusion

    # 对立项另一分支已判符合 → 本项不适用，人不用管
    if conclusion == NA:
        return {"needed": False, "kind": "", "group": "", "hint": "",
                "reason": "对立项已按另一分支判定，本项目不适用"}

    # 纯文本项且已有确定结论 → 人不用管，工具直接出
    text_only = (mode == "policy" and source == SRC_POLICY)
    if text_only and conclusion in (CONFORM, NONCONFORM):
        return {"needed": False, "kind": "", "group": "", "hint": "",
                "reason": "政策文本已可定论"}

    # 已有结论但仍需功能证据 → 实测坐实（否则报告里这句站不住）
    if conclusion == NONCONFORM:
        return {"needed": True, "kind": _kind(rule, KIND_CONFIRM), "group": GROUP_REVIEW,
                "hint": _hint_for(rule.no, rule.title or "", platform=platform),
                "reason": "已判不符合，但依据涉及实际功能表现，需实测/抓包坐实后再写进报告"}
    if conclusion == CONFORM:
        return {"needed": True, "kind": _kind(rule, KIND_CONFIRM), "group": GROUP_REVIEW,
                "hint": _hint_for(rule.no, rule.title or "", platform=platform),
                "reason": "政策文本已齐，仍需实际功能表现与之一致才能判符合"}

    # 用户指定的默认人工项：统一归「人工操作」（要抓包的归「抓包验证」）
    if mode == "manual":
        return {"needed": True, "kind": _kind(rule, KIND_MANUAL), "group": GROUP_MANUAL,
                "hint": _hint_for(rule.no, rule.title or "", platform=platform),
                "reason": (finding.process or "本项目需人工操作后补充结论")[:200]}

    # 待核实：工具判不了，全靠人
    if conclusion == PENDING:
        # hybrid（政策写齐了仍要看实际表现）属于「带复核」，不是人工实测
        fallback = KIND_TEST if source in (SRC_APP, SRC_BOTH) else KIND_REVIEW
        return {"needed": True, "kind": _kind(rule, fallback), "group": GROUP_REVIEW,
                "hint": _hint_for(rule.no, rule.title or "", platform=platform),
                "reason": (finding.process or "本项目需人工实测后判定")[:200]}

    # 兜底：结论缺失
    return {"needed": True, "kind": _kind(rule, KIND_REVIEW), "group": GROUP_REVIEW,
            "hint": _hint_for(rule.no, rule.title or "", platform=platform),
            "reason": (finding.process or "结论缺失，需人工确认")[:200]}


def build_worklist(rules: List[Rule], findings: List[Finding],
                   with_onsite: bool = True, platform: str = "") -> List[Dict]:
    """返回待办清单；needed=False 的项也返回，前端可折叠显示「无需人工」。

    `with_onsite`：是否附带 `onsite`（现场校验指引 —— 去哪儿点、看什么、截什么图）。
    指引来自 `privacy_compliance.onsite`，是**脱敏后的通用形态**，不含任何机构文案。
    """
    from . import onsite as _onsite

    f_by_no = {f.no: f for f in findings}
    out = []
    for r in rules:
        f = f_by_no.get(r.no)
        if f is None:
            continue
        tag = classify(r, f, platform=platform)
        rec = {
            "no": r.no,
            "title": r.title,
            "category": r.category,
            "priority": r.priority,
            "conclusion": f.conclusion,
            "source": r.source,
            "mode": getattr(r, "mode", "policy"),
            "capture": bool(getattr(r, "capture", False)),
            **tag,
        }
        if with_onsite:
            rec["onsite"] = _onsite.guide_for(
                r.no, r.source, getattr(r, "mode", "policy"),
                title=r.title or "", platform=platform,
            )
        out.append(rec)
    return out


def worklist_stats(worklist: List[Dict]) -> Dict:
    """前端顶部的「你要做 N 件事」数字。"""
    out = {"total": len(worklist), "needed": 0, "byKind": {}}
    for w in worklist:
        if not w["needed"]:
            continue
        out["needed"] += 1
        k = w["kind"] or KIND_REVIEW
        out["byKind"][k] = out["byKind"].get(k, 0) + 1
        g = w.get("group") or GROUP_REVIEW
        out["byGroup"] = out.get("byGroup", {})
        out["byGroup"][g] = out["byGroup"].get(g, 0) + 1
    return out
