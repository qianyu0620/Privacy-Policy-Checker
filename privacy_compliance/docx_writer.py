# -*- coding: utf-8 -*-
"""docx 报告导出器：复制模板 → 文本外科手术 → 格式零漂移。

设计原则
--------
模板 <包内>/templates/report_template.docx
里 97 个检测项的「要求 / 分类 / 标准规范」文本量巨大且已定稿，绝不能重建。
做法：把模板整份 copy 一份，然后只改动下面这些位置：

  封面标题          P0010  'XXX 公众号'          → '{产品名} {平台词}'
  概述计数          P0031  '本次对XXX公众号…共发现0个…' → 真实数字
  概述条目          在三个分类引导段后插入正文条目（样式 245 + numId=16），末尾追加空段
  2.1 基本信息表    P0041  6x2 表 → 实际信息
  '检测结果汇总'表  P0080  5x5 表 → 实际统计
  每项标题          Heading5 末尾 run → '{标题}（符合|不符合）（问题项|建议项）'
  每项测试过程      item 表 row4 (idx 3) → 文字 + 可选图片
  每项整改建议      item 表 row5 (idx 4) → 文字

平台差异（支付宝 vs 微信）通过 platform profile 表达，不写死在逻辑里。
"""
import copy
import os
import re
import shutil
import base64
import io
from typing import Dict, List, Optional

import docx
from docx.oxml.ns import qn
from docx.shared import Emu
from docx.text.paragraph import Paragraph
from docx.table import Table
from lxml import etree

from .model import (CAT_POLICY, CAT_APP, CAT_OTHER, CONFORM, NONCONFORM, PENDING, NA,
                    PRIO_ISSUE, PRIO_SUGGEST)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 模板随包放在 <包>/templates/ 下；如需使用自备模板，用环境变量覆盖即可。
_TPL_DIR = os.path.join(HERE, "templates")
TEMPLATE_DOCX = os.environ.get(
    "PRIVACY_TEMPLATE_DOCX",
    os.path.join(_TPL_DIR, "report_template.docx"),
)
TEMPLATE_XLSX = os.environ.get(
    "PRIVACY_TEMPLATE_XLSX",
    os.path.join(_TPL_DIR, "summary_template.xlsx"),
)

# 按平台区分的报告模板文件名（都在 templates/ 下）。
# 环境变量 PRIVACY_TEMPLATE_DOCX / _XLSX 一旦设置，对**所有**平台生效（调试用）。
PLATFORM_TEMPLATES = {
    "weixin":    ("tpl_weixin_service.docx",   "tpl_summary_sns.xlsx"),
    "gzghao":    ("tpl_weixin_official.docx",  "tpl_summary_sns.xlsx"),
    "zhifubao":  ("tpl_zhifubao_life.docx",    "tpl_summary_sns.xlsx"),
    "miniapp":   ("tpl_miniapp.docx",          "tpl_summary_app.xlsx"),
    "harmony":   ("tpl_harmony.docx",          "tpl_summary_app.xlsx"),
    # "app" 是历史的「App（Android/iOS 混排）」口径，保留只为兼容既有项目存档；
    # 新报告一律走 android / ios —— 两者的检测清单措辞不同（设备标识、
    # 相册替代方案、短信发送方式都是平台专属的），混在一份报告里
    # 会让整改方不知道该改哪一端。
    "app":       ("tpl_app.docx",              "tpl_summary_app.xlsx"),
    "android":   ("tpl_app.docx",              "tpl_summary_app.xlsx"),
    "ios":       ("tpl_app.docx",              "tpl_summary_app.xlsx"),
}


def template_paths(platform: str):
    """返回 (docx 模板, xlsx 模板) 的绝对路径，显式设置的环境变量优先。支持自定义基座 base_*。"""
    env_docx = os.environ.get("PRIVACY_TEMPLATE_DOCX", "").strip()
    env_xlsx = os.environ.get("PRIVACY_TEMPLATE_XLSX", "").strip()
    names = PLATFORM_TEMPLATES.get(platform)
    if not names and isinstance(platform, str) and platform.startswith("base_"):
        from . import custom_templates as _ct_mod
        b = _ct_mod.get_base(platform)
        if b and b.get("layoutStyle") == "sns":
            names = ("tpl_weixin_service.docx", "tpl_summary_sns.xlsx")
        else:
            names = ("tpl_app.docx", "tpl_summary_app.xlsx")
    docx_p = env_docx or TEMPLATE_DOCX
    xlsx_p = env_xlsx or TEMPLATE_XLSX
    if names:
        if not env_docx:
            cand = os.path.join(_TPL_DIR, names[0])
            if os.path.exists(cand):
                docx_p = cand
        if not env_xlsx:
            cand = os.path.join(_TPL_DIR, names[1])
            if os.path.exists(cand):
                xlsx_p = cand
    return docx_p, xlsx_p

W = qn  # 简写


# 章节定位：老模板的章节标题带中文序号（「二、检测信息」），2026-11 以后的新模板
# （小程序/鸿蒙/APP）**不带**（「检测信息」「检测详情」）。用「以关键词结尾」匹配，
# 两种写法都能命中，也不用为每个平台维护一份文案。
_CHAPTER_ALIASES = {
    "overview": ("检测概述",),
    "info":     ("检测信息",),
    "content":  ("检测内容",),
    "summary":  ("检测结果汇总",),
    "details":  ("检测详情",),
}


def _find_chapter(doc, kind: str) -> int:
    """按章节类型找标题段落下标，兼容带/不带中文序号两种模板。

    **返回的是 body 子元素下标，不是 doc.paragraphs 下标。**
    body 里除了段落还有表格（App 模板有 187 个表），两个下标在第一个表之后
    就分叉了：App 模板「检测信息」在 doc.paragraphs 里是 51，在 body 里是 56。
    历史上这里返回的是段落下标、三个调用点却都拿它去索引 _body_children，
    结果概述区清理少删 5 个元素、详情区从一个错误位置开始遍历。
    微信模板恰好表都在章节标题之后且偏移为 0，所以这个 bug 长期没暴露。
    """
    names = _CHAPTER_ALIASES[kind]
    for i, el in enumerate(_body_children(doc)):
        if not _is_p(el):
            continue
        st = _style_name(el, doc)
        if not (st.lower().startswith("heading") or st.startswith("标题")):
            continue
        t = Paragraph(el, doc).text.strip()
        if not t:
            continue
        for n in names:
            if re.fullmatch(r"(?:[一二三四五六七八九十]+\s*[、.．]\s*)?" + re.escape(n), t):
                return i
    return -1


def _chapter_para(doc, kind: str):
    """返回章节标题的 XML 元素（插入/移动结点要的是元素不是 Paragraph）。"""
    idx = _find_chapter(doc, kind)
    if idx < 0:
        return None
    return _body_children(doc)[idx]

# 「一、检测概述」里问题罗列条目用的段落样式：正文（首行缩进2字符），styleId=245。
# 用正文而不是 Heading 5 —— 罗列项不该出现在 Word 导航窗格 / 自动目录里。
OVERVIEW_ITEM_STYLE_ID = "245"


# ---------------------------------------------------------------------------
# 平台 Profile：报告里所有随平台变化的措辞都集中在这里
# ---------------------------------------------------------------------------

PLATFORM_PROFILES = {
    "weixin": {
        "platform_word": "服务号",          # 用于 3.1 说明段措辞（2026-11 模板已是服务号口径）
        "app_type": "微信服务号",            # 汇总表 C 列
        "overview_suffix": "服务号",         # 概述条目结尾 "；服务号"
        "cover_placeholders": ("XXX 服务号", "XXX 公众号", "XXX 生活号", "XXX支付宝生活号"),  # 封面占位段（新/旧模板都认）
        "info_heading": "2.1 服务号基本信息",
        "info_rows": [                       # (行标题, 占位符 key)
            ("服务号名称", "name"),
            ("类型", "type"),
            ("微信号", "wechat_id"),
            ("原始ID", "raw_id"),
            ("认证主题", "cert_subject"),
            ("账号类型", "account_type"),
        ],
        # 规则库（overlay JSON）里残留的「公众号」一律替换成「服务号」再写进报告，
        # 与 2026-11 新模板的措辞保持一致。
        "text_subs": (("公众号", "服务号"),),
        "report_title": "{name}个人信息合规报告",
        # 检测对象名称通常已经含应用类型（如「XX银行信用卡服务号」），
        # 所以这里不能再拼一次，否则会重复。
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",      # 微信版 D 列写 "隐私政策文本"（无"问题"）
        "policies_extra": [],                # 法规清单是否增补（微信 == 模板，无需动）
        "policies_drop": [],
    },
    "zhifubao": {
        "platform_word": "生活号",
        "app_type": "支付宝生活号",
        "overview_suffix": "生活号",
        "cover_placeholders": ("XXX 服务号", "XXX 公众号", "XXX 生活号", "XXX支付宝生活号"),
        "info_heading": "2.1 生活号基本信息",
        # 真实 zfb 报告 5.8.5 组标题写「支付宝生活号运营合规要求」，而模板写
        # 「微信{服务号|公众号}运营合规要求」——专指替换必须排在泛词替换之前。
        "text_subs": (("微信公众号运营合规要求", "支付宝生活号运营合规要求"),
                      ("微信服务号运营合规要求", "支付宝生活号运营合规要求"),
                      ("公众号", "生活号"), ("服务号", "生活号")),
        "info_rows": [
            ("生活号名称", "name"),
            ("类型", "type"),
            ("认证主题", "cert_subject"),
            ("账号类型", "account_type"),
        ],
        "report_title": "{name}个人信息合规报告",
        # 检测对象名称通常已经含应用类型，这里统一用检测对象名称，
        # 否则会重复拼一次应用类型。
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "问题",  # 支付宝版 D 列写 "隐私政策文本问题"
        "policies_extra": [
            "《支付宝“生活”服务管理规范》",
            "《用户信息处理规范》",
            "《生活号数据使用规范》",
            "《生活号（内容）平台运营规范》",
        ],
        "policies_drop": ["《微信公众平台运营规范》", "《微信开放平台数据开放指南》"],
    },

    # ---------------------------------------------------------------- 微信公众号
    # 与「服务号」共用 97 项规则库，只有措辞差异：封面「XXX 公众号」、
    # 2.1 表头「公众号基本信息」、概述条目结尾「；公众号」。
    "gzghao": {
        "platform_word": "公众号",
        "app_type": "微信公众号",
        "overview_suffix": "公众号",
        "cover_placeholders": ("XXX 公众号", "XXX 服务号"),
        "info_heading": "2.1 公众号基本信息",
        "info_rows": [
            ("公众号名称", "name"),
            ("类型", "type"),
            ("微信号", "wechat_id"),
            ("原始ID", "raw_id"),
            ("认证主题", "cert_subject"),
            ("账号类型", "account_type"),
        ],
        "text_subs": (),
        "report_title": "{name}个人信息合规报告",
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",
        "policies_extra": [],
        "policies_drop": [],
    },

    # ---------------------------------------------------------------- 小程序
    # 182 项规则库。封面「XXX 小程序」，2.1 表 6 行（软件名称/类型/包名/
    # 软件大小/软件版本/签名信息），3.1 说明段措辞用「小程序」。
    "miniapp": {
        "platform_word": "小程序",
        "app_type": "微信小程序",
        "overview_suffix": "小程序",
        "cover_placeholders": ("XXX 小程序",),
        "info_heading": "2.1 应用基本信息",
        "info_rows": [
            ("软件名称", "name"),
            ("类型", "type"),
            ("包名", "package_name"),
            ("软件大小", "app_size"),
            ("软件版本", "version"),
            ("签名信息", "signature"),
        ],
        "text_subs": (),
        "report_title": "{name}个人信息合规报告",
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",
        "policies_extra": [],
        "policies_drop": ["《App申请安卓系统权限机制分析与建议》（APP专项治理工作组）"],
    },

    # ---------------------------------------------------------------- 鸿蒙元服务
    "harmony": {
        "platform_word": "鸿蒙元服务",
        "app_type": "鸿蒙元服务",
        "overview_suffix": "鸿蒙元服务",
        "cover_placeholders": ("XXX 鸿蒙元服务", "XXX 元服务", "XXX 小程序"),
        "info_heading": "2.1 应用基本信息",
        "info_rows": [
            ("软件名称", "name"),
            ("类型", "type"),
            ("包名", "package_name"),
            ("软件大小", "app_size"),
            ("软件版本", "version"),
            ("签名信息", "signature"),
        ],
        "text_subs": (),
        "report_title": "{name}个人信息合规报告",
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",
        "policies_extra": [],
        "policies_drop": ["《App申请安卓系统权限机制分析与建议》（APP专项治理工作组）"],
    },

    # ---------------------------------------------------------------- APP
    # 184 项规则库。3.1 说明段用「应用」，报告标题写「个人信息合规报告」。
    "app": {
        "platform_word": "应用",
        "app_type": "Android",
        "overview_suffix": "APP",
        "cover_placeholders": ("XXX APP", "XXX 应用"),
        "info_heading": "2.1 应用基本信息",
        "info_rows": [
            ("软件名称", "name"),
            ("类型", "type"),
            ("包名", "package_name"),
            ("软件大小", "app_size"),
            ("软件版本", "version"),
            ("签名信息", "signature"),
        ],
        "text_subs": (),
        "report_title": "{name}个人信息合规报告",
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",
        "policies_extra": [],
        "policies_drop": [],
    },

    # ------------------------------------------------- APP（Android / iOS 分列）
    # 与 "app" 共用 184 项与同一套 docx/xlsx 模板，差异只有三处：
    #   overview_suffix —— 概述条目结尾的「；Android」「；iOS」，
    #                      让同一份报告里的整改项一眼能看出该改哪一端；
    #   app_type        —— 汇总表 C 列「检测对象类型」；
    #   cover_placeholders —— 封面占位段按平台提示。
    # 规则库层面 android 走 items_app.json / overlay_app.json，
    # ios 走 items_ios.json / overlay_ios.json（安卓专属替代方案已改写为
    # CallKit / telp:// / PHPicker / MFMessageComposeViewController 口径）。
    "android": {
        "platform_word": "应用",
        "app_type": "Android",
        "overview_suffix": "Android",
        "cover_placeholders": ("XXX APP", "XXX 应用"),
        "info_heading": "2.1 应用基本信息",
        "info_rows": [
            ("软件名称", "name"),
            ("类型", "type"),
            ("包名", "package_name"),
            ("软件大小", "app_size"),
            ("软件版本", "version"),
            ("签名信息", "signature"),
        ],
        "text_subs": (),
        "report_title": "{name}个人信息合规报告",
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",
        "policies_extra": [],
        "policies_drop": [],
    },
    "ios": {
        "platform_word": "应用",
        "app_type": "iOS",
        "overview_suffix": "iOS",
        "cover_placeholders": ("XXX APP", "XXX 应用"),
        "info_heading": "2.1 应用基本信息",
        # iOS 侧没有「包名」「签名信息」这类 Android 打包产物，
        # 换成 App Store 上架时同样要写进报告的两项。
        "info_rows": [
            ("软件名称", "name"),
            ("类型", "type"),
            # 与 APP 模板、真实 iOS 报告一致：这一格是证书主题，不是最低系统版本。
            # 曾经写成「最低支持系统」，导致 minOS 被塞进签名信息那一格，
            # 而证书无处可放。模板第 3~6 行都是 包名/大小/版本/签名信息。
            ("包名", "package_name"),
            ("软件大小", "app_size"),
            ("软件版本", "version"),
            ("签名信息", "signature"),
        ],
        "text_subs": (),
        "report_title": "{name}个人信息合规报告",
        "overview_product": "{name}",
        "xlsx_problem_type_suffix": "",
        "policies_extra": [],
        "policies_drop": ["《App申请安卓系统权限机制分析与建议》（APP专项治理工作组）"],
    },
}


def get_profile(platform: str) -> Dict:
    # 支持自定义基座 base_*；其余未知平台给明确报错。
    if isinstance(platform, str) and platform.startswith("base_"):
        from . import custom_templates as _ct_mod
        b = _ct_mod.get_base(platform)
        if b is not None:
            pword = str(b.get("platformWord") or b.get("name") or "应用")
            rows_raw = b.get("infoRows") or []
            info_rows = [(str(r[0]), str(r[1])) for r in rows_raw if isinstance(r, (list, tuple)) and len(r) >= 2]
            if not info_rows:
                info_rows = [("软件名称", "name"), ("类型", "type"), ("包名", "package_name"),
                             ("软件大小", "app_size"), ("软件版本", "version"), ("签名信息", "signature")]
            return {
                "platform_word": pword,
                "app_type": str(b.get("appType") or b.get("name") or pword),
                "overview_suffix": str(b.get("overviewSuffix") or pword),
                "cover_placeholders": ("XXX APP", "XXX 应用", "XXX 服务号", "XXX 公众号", "XXX 小程序", "XXX 鸿蒙元服务"),
                "info_heading": str(b.get("infoHeading") or ("2.1 %s基本信息" % pword)),
                "info_rows": info_rows,
                "text_subs": (),
                "report_title": "{name}个人信息合规报告",
                "overview_product": "{name}",
                "xlsx_problem_type_suffix": "",
                "policies_extra": list(b.get("policiesExtra") or []),
                "policies_drop": list(b.get("policiesDrop") or []),
            }
        return PLATFORM_PROFILES["android"]
    try:
        return PLATFORM_PROFILES[platform]
    except KeyError:
        raise KeyError(
            "未知平台 %r；可用：%s" % (platform, ", ".join(sorted(PLATFORM_PROFILES)))
        ) from None


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------

# python-docx 的 `Paragraph.style` 每次都会去 styles 部件里做一次 xpath + default_for 枚举转换，
# 一次报告构建里会被调用上万次（实测 0.33s / 总 0.70s）。样式名其实就写在 pPr/pStyle/@w:val 上，
# 直接读属性即可绕开整条链。查不到 pStyle 时回退到 python-docx（少数继承默认样式的段落）。
_PSTYLE = qn("w:pStyle")
_VAL = qn("w:val")


def _style_name(el, doc) -> str:
    pPr = el.find(qn("w:pPr"))
    if pPr is not None:
        ps = pPr.find(_PSTYLE)
        if ps is not None:
            sid = ps.get(_VAL)
            if sid:
                # 缓存挂在 doc 实例上，随文档对象一起释放，避免 id(doc) 复用串模板
                m = getattr(doc, "_pc_style_map", None)
                if m is None:
                    m = {}
                    try:
                        for st in doc.styles:
                            m[st.style_id] = st.name
                    except Exception:
                        pass
                    setattr(doc, "_pc_style_map", m)
                return m.get(sid) or sid
    try:
        return Paragraph(el, doc).style.name or ""
    except Exception:
        return ""


def _body_children(doc):
    return list(doc.element.body.iterchildren())


def _is_p(el):
    return el.tag == qn("w:p")


def _is_tbl(el):
    return el.tag == qn("w:tbl")


def _para_text(el, doc):
    return Paragraph(el, doc).text


_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")


def _xml_safe(val, allow_newline: bool = True) -> str:
    """剔除 XML 1.0 / Excel 不允许的控制字符（如 Word 软回车 \\x0b、PDF 换页符 \\x0c）。"""
    if val is None:
        return ""
    s = str(val).replace("\r\n", "\n").replace("\r", "\n")
    if allow_newline:
        s = s.replace("\x0b", "\n").replace("\x0c", "\n")
    else:
        s = s.replace("\x0b", " ").replace("\x0c", " ").replace("\n", " ").replace("\t", " ")
    return _XML_ILLEGAL_RE.sub("", s)


def _set_runs_text(p_el, doc, text):
    """把段落内容替换成单个 run，保留原首个 run 的 rPr。"""
    text = _xml_safe(text, allow_newline=False)
    runs = p_el.findall(qn("w:r"))
    if not runs:
        par = Paragraph(p_el, doc)
        par.add_run(text)
        return
    first = runs[0]
    for r in runs[1:]:
        p_el.remove(r)
    for t in first.findall(qn("w:t")):
        first.remove(t)
    t = etree.SubElement(first, qn("w:t"))
    t.text = text
    t.set(qn("xml:space"), "preserve")


def _set_cell_text(cell, text, keep_style_para=True):
    """把单元格文本替换为 text，保留第一段的格式。支持 \n 分段。"""
    lines = _xml_safe(text, allow_newline=True).split("\n")
    first_p = cell.paragraphs[0]
    # 删除多余段落
    for p in cell.paragraphs[1:]:
        p._p.getparent().remove(p._p)
    # 不用 `run.text = ...`：它每次都要跑 xpath 找 w:t、再经过枚举转换，
    # 97 项 × 5 行 × 每行若干段落，累计是导出耗时的大头。直接操作 lxml 元素。
    _set_paragraph_text(first_p._p, lines[0])
    for extra in lines[1:]:
        newp = copy.deepcopy(first_p._p)
        first_p._p.getparent().append(newp)
        _set_paragraph_text(newp, extra)


def _set_paragraph_text(p_el, text):
    """把段落第一段文字设为 text，删除其余 run；段落无 run 时补一个。"""
    text = _xml_safe(text, allow_newline=True)
    runs = p_el.findall(qn("w:r"))
    if not runs:
        r = etree.SubElement(p_el, qn("w:r"))
        runs = [r]
    first = runs[0]
    for r in runs[1:]:
        p_el.remove(r)
    for child in list(first):
        first.remove(child)          # 清掉旧 w:t / 图片引用等
    t = etree.SubElement(first, qn("w:t"))
    t.text = text if text else ""
    t.set(qn("xml:space"), "preserve")


def _clear_runs_except_first(par):
    runs = par.runs
    for r in runs[1:]:
        r._element.getparent().remove(r._element)


def _find_para(doc, predicate, start=0):
    """返回第一个满足 predicate(Paragraph) 的 body 元素索引。"""
    kids = _body_children(doc)
    for i in range(start, len(kids)):
        el = kids[i]
        if _is_p(el):
            if predicate(Paragraph(el, doc)):
                return i
    return -1


def _make_overview_item_para(guide_el, doc, text_main, text_suffix):
    """生成「一、检测概述」里的问题罗列条目。

    这里**故意用正文样式，不用标题**。早先为了和旧报告逐字节对齐，条目抄成了
    Heading 5（pStyle=8），结果这些罗列项会进 Word 导航窗格和自动目录，把概述区
    撑成一棵标题树 —— 那只是旧模板的写法问题，不是想要的效果。

    做法：拿引导段（'隐私政策文本问题：'，样式「正文（首行缩进2字符）」）当模板，
    清空文字后重建成 2 个 run（主体 + '；平台'），保留 numId=16 的列表符号与悬挂缩进。
    """
    new = copy.deepcopy(guide_el)
    for r in new.findall(qn("w:r")):
        new.remove(r)

    old_pPr = new.find(qn("w:pPr"))
    if old_pPr is not None:
        new.remove(old_pPr)
    # pPr 子元素必须按 OOXML schema 顺序：pStyle → numPr → ind → rPr
    pPr = etree.Element(qn("w:pPr"))
    new.insert(0, pPr)

    pStyle = etree.SubElement(pPr, qn("w:pStyle"))
    pStyle.set(qn("w:val"), OVERVIEW_ITEM_STYLE_ID)

    numPr = etree.SubElement(pPr, qn("w:numPr"))
    ilvl = etree.SubElement(numPr, qn("w:ilvl"))
    ilvl.set(qn("w:val"), "0")
    numId = etree.SubElement(numPr, qn("w:numId"))
    numId.set(qn("w:val"), "16")

    # 正文样式自带首行缩进 2 字符，列表项要改回悬挂缩进，否则符号与文字错位
    ind = etree.SubElement(pPr, qn("w:ind"))
    for k, v in (("w:left", "425"), ("w:leftChars", "0"), ("w:hanging", "425"),
                 ("w:firstLine", "0"), ("w:firstLineChars", "0")):
        ind.set(qn(k), v)

    rPr = etree.SubElement(pPr, qn("w:rPr"))
    rFonts = etree.SubElement(rPr, qn("w:rFonts"))
    for a in ("w:hint", "w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rFonts.set(qn(a), "eastAsia" if a == "w:hint" else "仿宋")
    lang = etree.SubElement(rPr, qn("w:lang"))
    lang.set(qn("w:eastAsia"), "zh-CN")
    sz = etree.SubElement(rPr, qn("w:sz"))
    sz.set(qn("w:val"), "24")

    for txt in (text_main, text_suffix):
        run = etree.SubElement(new, qn("w:r"))
        run_rPr = etree.SubElement(run, qn("w:rPr"))
        rfonts = etree.SubElement(run_rPr, qn("w:rFonts"))
        for a in ("w:hint", "w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            rfonts.set(qn(a), "eastAsia" if a == "w:hint" else "仿宋")
        szr = etree.SubElement(run_rPr, qn("w:sz"))
        szr.set(qn("w:val"), "24")
        t = etree.SubElement(run, qn("w:t"))
        t.text = _xml_safe(txt, allow_newline=False)
        t.set(qn("xml:space"), "preserve")
    return new


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

_ITEM_NO_RE = re.compile(r"^\s*(\d+(?:\.\d+)+)(\s*)")
_PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z\u4e00-\u9fff_]+)\}\}")


def _apply_profile_overrides(profile: Dict, overrides: Optional[Dict]) -> Dict:
    out = dict(profile)
    if not isinstance(overrides, dict):
        return out
    mapping = (
        ("appType", "app_type"),
        ("platformWord", "platform_word"),
        ("overviewSuffix", "overview_suffix"),
        ("infoHeading", "info_heading"),
    )
    for src_k, dst_k in mapping:
        v = str(overrides.get(src_k) or "").strip()
        if v:
            out[dst_k] = v
    if str(overrides.get("platformWord") or "").strip():
        out["text_subs"] = ()
    return out


class ReportBuilder:
    def __init__(self, platform: str = "weixin", template: Optional[str] = None, *,
                 profile_overrides: Optional[Dict] = None,
                 is_custom_template: bool = False,
                 is_custom_docx: bool = False):
        self.platform = platform
        self.profile = _apply_profile_overrides(get_profile(platform), profile_overrides)
        self.is_custom_template = bool(is_custom_template)
        self.is_custom_docx = bool(is_custom_docx)
        # 平台专属模板优先；显式传 template 时以参数为准
        self.template = template or template_paths(platform)[0]
        if not os.path.exists(self.template):
            raise FileNotFoundError("找不到报告模板：" + self.template)

    def build(self, out_path: str, findings, rules_by_no: Dict, info: Optional[Dict] = None,
              product_name: str = "", artifact: Optional[Dict] = None) -> str:
        """findings: List[Finding]；rules_by_no: 编号→Rule；info: 2.1 表内容；artifact: 可选包解析静态证据附录。"""
        import datetime
        import tempfile
        info = dict(info) if isinstance(info, dict) else {}
        if not str(info.get("raw_id") or "").strip():
            wid = str(info.get("wechat_id") or "").strip()
            if wid.startswith("gh_"):
                info["raw_id"] = wid
            elif "/" in wid:
                parts = [x.strip() for x in wid.split("/") if x.strip()]
                gh_parts = [x for x in parts if x.startswith("gh_")]
                if gh_parts:
                    info["raw_id"] = gh_parts[0]
                    other = [x for x in parts if x != gh_parts[0]]
                    if other:
                        info["wechat_id"] = other[0]
        out_dir = os.path.dirname(os.path.abspath(out_path))
        os.makedirs(out_dir, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".ppc_docx_", suffix=".docx", dir=out_dir)
        os.close(fd)
        try:
            shutil.copyfile(self.template, tmp_path)
            doc = docx.Document(tmp_path)

            p = self.profile
            name = product_name or info.get("name") or "XXX"
            self._build_cover(doc, name, p)
            self._build_overview(doc, findings, rules_by_no, name, p)
            self._build_info_table(doc, info, p)
            self._build_toc(doc, p)
            self._build_range_section(doc, p, name, rules_by_no=rules_by_no)
            self._build_policies(doc, p)
            self._build_summary_table(doc, findings, rules_by_no)
            self._build_details(doc, findings, rules_by_no)
            if self.is_custom_docx or self.is_custom_template:
                offenders = [f for f in findings if f.conclusion == NONCONFORM]
                n_issue = sum(1 for f in offenders if rules_by_no[f.no].priority == PRIO_ISSUE)
                n_suggest = sum(1 for f in offenders if rules_by_no[f.no].priority == PRIO_SUGGEST)
                n_conf = sum(1 for f in findings if f.conclusion == CONFORM)
                n_pend = sum(1 for f in findings if f.conclusion == PENDING)
                today_s = datetime.date.today().strftime("%Y-%m-%d")
                self._apply_placeholders(doc, {
                    "productName": name,
                    "检测对象": name,
                    "appType": str(p.get("app_type") or ""),
                    "应用类型": str(p.get("app_type") or ""),
                    "date": today_s,
                    "检测日期": today_s,
                    "total": str(len(findings)),
                    "检测项总数": str(len(findings)),
                    "nonconform": str(len(offenders)),
                    "不符合数": str(len(offenders)),
                    "issueCount": str(n_issue),
                    "问题项数": str(n_issue),
                    "suggestCount": str(n_suggest),
                    "建议项数": str(n_suggest),
                    "conform": str(n_conf),
                    "符合数": str(n_conf),
                    "pending": str(n_pend),
                    "待核实数": str(n_pend),
                })
            if isinstance(artifact, dict) and artifact:
                self._build_package_appendix(doc, artifact, findings, rules_by_no)

            doc.save(tmp_path)
            os.replace(tmp_path, out_path)
            tmp_path = ""
        finally:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        return out_path

    def _apply_placeholders(self, doc, ctx: Dict[str, str]) -> None:
        if not ctx:
            return
        def _repl_match(m):
            key = m.group(1)
            return ctx[key] if key in ctx else m.group(0)
        def _visit_p(p_el):
            par = Paragraph(p_el, doc)
            txt = par.text
            if "{{" not in txt:
                return
            new_txt = _PLACEHOLDER_RE.sub(_repl_match, txt)
            if new_txt != txt:
                _set_runs_text(p_el, doc, new_txt)
        for el in _body_children(doc):
            if _is_p(el):
                _visit_p(el)
            elif _is_tbl(el):
                for tr in el.findall(qn("w:tr")):
                    for tc in tr.findall(qn("w:tc")):
                        for pel in tc.findall(qn("w:p")):
                            _visit_p(pel)

    def _build_package_appendix(self, doc, artifact: Dict, findings, rules_by_no: Dict):
        """追加《附录：代码侧静态证据核查清单》（仅在用户显式勾选时生成，不影响正文结论）。"""
        doc.add_page_break()
        doc.add_heading(_xml_safe("附录：代码侧静态证据核查清单"), level=1)
        doc.add_paragraph(_xml_safe(
            "说明：本附录由安装包静态解析自动生成，仅用于辅助人工实测与抓包复核。"
            "静态证据只能证明安装包内存在相应声明、代码引用或配置，不能替代运行时抓包结论。"
        ))
        man = artifact.get("manifest") if isinstance(artifact.get("manifest"), dict) else {}
        ident = artifact.get("bundleId") or man.get("package") or artifact.get("appId") or artifact.get("name") or "-"
        ver = artifact.get("versionFull") or artifact.get("versionName") or man.get("versionName") or "-"
        fmt = str(artifact.get("format") or "-")
        meta_rows = [
            ("安装包名称", str(artifact.get("name") or "-")),
            ("格式 / 口径", f"{fmt} / {artifact.get('platform') or self.platform}"),
            ("包名 / Bundle ID / AppID", str(ident)),
            ("版本 / 大小", f"{ver} / {artifact.get('appSize') or artifact.get('size') or '-'}"),
        ]
        if artifact.get("decrypted") and artifact.get("encryptionType"):
            meta_rows.append(("加密与解密状态", f"{artifact.get('encryptionType')}（已离线解密）"))
        t0 = doc.add_table(rows=1, cols=2)
        t0.rows[0].cells[0].text = "项目"
        t0.rows[0].cells[1].text = "内容"
        for k, v in meta_rows:
            rc = t0.add_row().cells
            rc[0].text = _xml_safe(k)
            rc[1].text = _xml_safe(v)

        def _as_list(v):
            return v if isinstance(v, list) else []

        p_findings = [f for f in _as_list(artifact.get("findings")) if isinstance(f, dict)]
        if p_findings:
            doc.add_heading(_xml_safe("一、重点复核与矛盾线索清单"), level=2)
            t1 = doc.add_table(rows=1, cols=5)
            for idx, title in enumerate(("规则编号", "检测项", "静态方向", "包内证据摘要", "实测/抓包核查动作")):
                t1.rows[0].cells[idx].text = title
            for pf in p_findings[:80]:
                rc = t1.add_row().cells
                rc[0].text = _xml_safe(str(pf.get("no") or ""))
                rc[1].text = _xml_safe(str(pf.get("title") or ""))
                rc[2].text = _xml_safe(str(pf.get("suggested") or "需实测"))
                evs = [str(e) for e in _as_list(pf.get("evidence"))[:3] if e]
                rc[3].text = _xml_safe("；".join(evs)[:500])
                rc[4].text = _xml_safe(str(pf.get("ask") or ""))[:300]

        dg = artifact.get("dexGraph") if isinstance(artifact.get("dexGraph"), dict) else {}
        chains = [c for c in (_as_list(dg.get("callChains")) + _as_list(artifact.get("callChains"))) if isinstance(c, dict)]
        ast = artifact.get("autoStart") if isinstance(artifact.get("autoStart"), dict) else {}
        mc = artifact.get("macho") if isinstance(artifact.get("macho"), dict) else {}
        msyms = [s for s in _as_list(mc.get("sensitiveSymbols")) if isinstance(s, dict)]
        pcfg = artifact.get("privacyConfig") if isinstance(artifact.get("privacyConfig"), dict) else {}
        if chains or ast.get("hasSignals") or msyms or pcfg:
            doc.add_heading(_xml_safe("二、调用链、自启动与二进制深度线索"), level=2)
            t2 = doc.add_table(rows=1, cols=4)
            for idx, title in enumerate(("线索类别", "归属/来源", "调用链/符号/配置", "关联规则")):
                t2.rows[0].cells[idx].text = title
            for ch in chains[:50]:
                rc = t2.add_row().cells
                rc[0].text = "敏感调用链"
                rc[1].text = _xml_safe(str(ch.get("owner") or "app"))
                rc[2].text = _xml_safe(f"{ch.get('chain') or ''}（{ch.get('label') or ''}）")
                rc[3].text = _xml_safe("、".join(str(r) for r in _as_list(ch.get("rules")) if r))
            if ast.get("hasSignals"):
                rc = t2.add_row().cells
                rc[0].text = "自启动/调度"
                rc[1].text = "Manifest/DEX"
                parts = []
                perms = [str(p).rsplit(".", 1)[-1] for p in _as_list(ast.get("permissions"))[:6] if p]
                if perms:
                    parts.append("权限:" + "、".join(perms))
                comps = [str(c.get("name") or "") for c in _as_list(ast.get("components"))[:5] if isinstance(c, dict) and c.get("name")]
                if comps:
                    parts.append("组件:" + "、".join(comps))
                scheds = [str(s.get("api") or s.get("target") or "") for s in _as_list(ast.get("schedulingCalls"))[:5] if isinstance(s, dict) and (s.get("api") or s.get("target"))]
                if scheds:
                    parts.append("调度:" + "、".join(scheds))
                rc[2].text = _xml_safe("；".join(parts))
                rc[3].text = "5.4.6.1、5.3.3.2"
            for sym in msyms[:50]:
                rc = t2.add_row().cells
                rc[0].text = "Mach-O符号"
                rc[1].text = _xml_safe(f"{sym.get('binary') or 'main'}/{sym.get('source') or ''}")
                rc[2].text = _xml_safe(f"{sym.get('symbol') or ''}（{sym.get('label') or ''}）")
                rc[3].text = _xml_safe("、".join(str(r) for r in _as_list(sym.get("rules")) if r))
            if pcfg:
                rc = t2.add_row().cells
                rc[0].text = "小程序隐私配置"
                rc[1].text = "app-config/WXML"
                upc = pcfg.get("usePrivacyCheck")
                acfg = artifact.get("appConfig") if isinstance(artifact.get("appConfig"), dict) else {}
                extra = []
                if artifact.get("packageRole"):
                    extra.append(f"类型={artifact.get('packageRole')}")
                if int(artifact.get("parts") or 1) > 1:
                    extra.append(f"分包数={int(artifact.get('parts'))}")
                pds = _as_list(acfg.get("pluginsDetail"))
                if pds:
                    extra.append(f"引用插件={len(pds)}")
                emb = _as_list(acfg.get("embeddedAppIdList"))
                if emb:
                    extra.append(f"半屏嵌入={len(emb)}")
                bgs = _as_list(acfg.get("requiredBackgroundModes"))
                if bgs:
                    extra.append("后台模式=" + ",".join(str(x) for x in bgs[:3]))
                wcs = _as_list(artifact.get("wxmlComponents"))
                if wcs:
                    extra.append("敏感组件=" + ",".join(str(x) for x in wcs[:6]))
                rc[2].text = _xml_safe(
                    f"__usePrivacyCheck__={'未配置' if upc is None else str(upc).lower()}，"
                    f"agreePrivacyAuthorization={'有' if pcfg.get('hasAgreeButton') else '无'}，"
                    f"privacy.json={'有' if pcfg.get('hasPrivacyJson') else '无'}"
                    + ("；" + "，".join(extra) if extra else "")
                )
                rc[3].text = "5.2.1.7"

        eps = artifact.get("endpoints") if isinstance(artifact.get("endpoints"), dict) else {}
        http_urls = [str(u) for u in _as_list(eps.get("httpUrls")) if isinstance(u, str) and u]
        domains = [str(d) for d in _as_list(eps.get("domains")) if isinstance(d, str) and d]
        if http_urls or domains:
            doc.add_heading(_xml_safe("三、包内网络端点与域名核查表"), level=2)
            t3 = doc.add_table(rows=1, cols=3)
            for idx, title in enumerate(("类型", "内容", "风险/核查说明")):
                t3.rows[0].cells[idx].text = title
            for u in http_urls[:40]:
                rc = t3.add_row().cells
                rc[0].text = "明文HTTP"
                rc[1].text = _xml_safe(u)
                rc[2].text = "倾向不符合（5.8.6.1）：请抓包确认是否传输个人信息"
            for d in domains[:50]:
                rc = t3.add_row().cells
                rc[0].text = "网络域名"
                rc[1].text = _xml_safe(d)
                rc[2].text = "核对是否属自有域或已在第三方SDK清单披露"

        # v2.2：业务功能画像、加固壳与跨端框架、国内 SDK 合规前置门禁与启动期初始化风险
        feats = [f for f in _as_list(artifact.get("features")) if isinstance(f, dict)]
        if feats:
            doc.add_heading(_xml_safe("四、业务功能与采集能力提取"), level=2)
            t4 = doc.add_table(rows=1, cols=4)
            for idx, title in enumerate(("业务功能", "涉及 SDK", "关键 API/权限与说明", "关联规则")):
                t4.rows[0].cells[idx].text = title
            for ft in feats[:20]:
                rc = t4.add_row().cells
                nm = str(ft.get("name") or ft.get("id") or "")
                if ft.get("hasShakeSignal"):
                    nm += "（疑似摇一摇广告）"
                rc[0].text = _xml_safe(nm)
                rc[1].text = _xml_safe("、".join(str(x) for x in _as_list(ft.get("sdks"))[:5] if x) or "-")
                rc[2].text = _xml_safe(str(ft.get("summary") or "")[:400])
                rc[3].text = _xml_safe("、".join(str(x) for x in _as_list(ft.get("rules")) if x))

        packer = artifact.get("packer") if isinstance(artifact.get("packer"), dict) else {}
        pierce = artifact.get("pierce") if isinstance(artifact.get("pierce"), dict) else {}
        p_parts = []
        if isinstance(pierce.get("realApplication"), str) and pierce.get("realApplication"):
            p_parts.append(f"原始Application：{pierce['realApplication']}")
        p_sdks = [str(x) for x in _as_list(pierce.get("sdkIds"))[:10] if x]
        if p_sdks:
            p_parts.append("破壳还原SDK：" + "、".join(p_sdks))
        p_hdex = [str(x) for x in _as_list(pierce.get("hiddenDex"))[:6] if x]
        if p_hdex:
            p_parts.append("伪装/嵌套DEX：" + "、".join(p_hdex))
        try:
            nd_cnt = int(pierce.get("nativeDomainsCount") or 0)
        except (TypeError, ValueError):
            nd_cnt = 0
        if nd_cnt > 0:
            p_parts.append(f"原生SO域名：{nd_cnt}个")
        gates = [
            g for g in (_as_list(dg.get("sdkComplianceGates")) + _as_list(mc.get("sdkComplianceGates")))
            if isinstance(g, dict)
        ]
        early = [e for e in _as_list(dg.get("earlyInitRisks")) if isinstance(e, dict)]
        if packer.get("packed") or _as_list(packer.get("frameworks")) or p_parts or gates or early:
            doc.add_heading(_xml_safe("五、加固壳、跨端框架与国内 SDK 合规前置门禁"), level=2)
            t5 = doc.add_table(rows=1, cols=4)
            for idx, title in enumerate(("核查项", "状态/方向", "详情与调用入口", "关联规则")):
                t5.rows[0].cells[idx].text = title
            if packer.get("packed"):
                rc = t5.add_row().cells
                rc[0].text = "加固壳盲区"
                rc[1].text = "需动态实测"
                rc[2].text = _xml_safe(str(packer.get("warning") or "、".join(str(x) for x in _as_list(packer.get("packers")))))
                rc[3].text = "5.8.4.4、5.2.1.4"
            if _as_list(packer.get("frameworks")):
                rc = t5.add_row().cells
                rc[0].text = "跨端框架"
                rc[1].text = "已识别"
                cp = "、".join(str(x) for x in _as_list(packer.get("crossPlatformApis"))[:6] if x)
                fw_txt = "、".join(str(x) for x in _as_list(packer.get("frameworks"))[:6] if x)
                rc[2].text = _xml_safe(fw_txt + ("；敏感通道：" + cp if cp else ""))
                rc[3].text = "5.1.3.1"
            if p_parts:
                rc = t5.add_row().cells
                rc[0].text = "静态破壳线索"
                rc[1].text = "需动态复核"
                rc[2].text = _xml_safe("；".join(p_parts)[:500])
                rc[3].text = "5.1.3.3、5.8.4.4"
            for g in gates[:15]:
                rc = t5.add_row().cells
                rc[0].text = _xml_safe(str(g.get("sdkName") or g.get("sdkId") or "SDK门禁"))
                rc[1].text = _xml_safe(str(g.get("suggested") or "需实测"))
                rc[2].text = _xml_safe(str(g.get("detail") or "")[:400])
                rc[3].text = _xml_safe("、".join(str(x) for x in _as_list(g.get("rules")) if x))
            for er in early[:15]:
                rc = t5.add_row().cells
                rc[0].text = "启动期敏感调用"
                rc[1].text = _xml_safe(str(er.get("suggested") or "需实测"))
                rc[2].text = _xml_safe(str(er.get("detail") or er.get("chain") or "")[:400])
                rc[3].text = _xml_safe("、".join(str(x) for x in _as_list(er.get("rules")) if x))

    # -- 封面 ------------------------------------------------------------
    def _build_cover(self, doc, name, p):
        """封面标题 = 检测对象名称（通常已经含应用类型）。

        之前这里拼的是 name + app_type，用户把完整名称填进检测对象
        时就会重复一遍应用类型。检测对象名称本身就是完整的展示名，
        直接用它即可。
        """
        placeholders = p.get("cover_placeholders") or ("XXX 服务号", "XXX 公众号")
        for el in _body_children(doc)[:40]:
            if _is_p(el):
                par = Paragraph(el, doc)
                txt = par.text.strip()
                if txt in placeholders or ((self.is_custom_template or self.is_custom_docx) and re.fullmatch(r"XXX\s*\S{0,12}", txt)):
                    _set_runs_text(el, doc, name)
                    break

    # -- 一、检测概述 ----------------------------------------------------
    def _build_overview(self, doc, findings, rules_by_no, name, p):
        kids = _body_children(doc)

        # 1) 计数段 '本次对XXX公众号进行个人信息合规检测，共发现0个…'
        cnt_idx = _find_para(doc, lambda par: "共发现" in par.text and "问题如下" in par.text)
        if cnt_idx < 0:
            if self.is_custom_docx:
                return
            raise RuntimeError("模板里找不到概述计数段")
        offenders = [f for f in findings if f.conclusion == NONCONFORM]
        n_issue = sum(1 for f in offenders if rules_by_no[f.no].priority == PRIO_ISSUE)
        n_suggest = sum(1 for f in offenders if rules_by_no[f.no].priority == PRIO_SUGGEST)
        new_cnt = "本次对%s进行个人信息合规检测，共发现%d个问题点，%d个检测项分类问题项，%d个检测项分类建议项，问题如下：" % (
            p["overview_product"].format(name=name), len(offenders), n_issue, n_suggest)
        _set_runs_text(kids[cnt_idx], doc, new_cnt)

        # 2) 概述条目：按三个分类插入
        guide_map = [(CAT_POLICY, "隐私政策文本问题"),
                     (CAT_APP, "应用功能设计问题"),
                     (CAT_OTHER, "其他要求问题")]

        guide_els = {}
        for i in range(cnt_idx, len(kids)):
            el = kids[i]
            if _is_p(el):
                t = Paragraph(el, doc).text.strip()
                for cat, g in guide_map:
                    if t.startswith(g):
                        guide_els[cat] = el
        if len(guide_els) != 3:
            if self.is_custom_docx:
                return
            raise RuntimeError("模板里概述引导段不完整，找到 %d 个" % len(guide_els))

        # 条目格式以「隐私政策文本问题：」引导段为样板（正文样式 + 符号列表），
        # 不再借用详情区的 Heading 5 —— 概述罗列项不该是标题。
        tmpl_item = guide_els[CAT_POLICY]

        end_idx = _find_chapter(doc, "info")
        if end_idx < 0:
            if self.is_custom_docx:
                return
            raise RuntimeError("模板里找不到「检测信息」章节标题")
        end_el = kids[end_idx]

        # 3) 清空三个引导段之间的全部内容（保留 guide2/guide3 自身）
        start_el = guide_els[CAT_POLICY]
        keep_guide = {id(guide_els[CAT_APP]), id(guide_els[CAT_OTHER])}
        removing = False
        for el in list(_body_children(doc)):
            if el is start_el:
                removing = True
                continue
            if el is end_el:
                break
            if removing and id(el) not in keep_guide:
                el.getparent().remove(el)

        # 4) 逐分类插入条目 + 尾部空段
        suffix = "；" + p["overview_suffix"]
        for cat, _ in guide_map:
            g_el = guide_els[cat]
            prev = g_el
            for f in offenders:
                rule = rules_by_no[f.no]
                if rule.category != cat:
                    continue
                main = "%s%s（%s）" % (f.no, rule.title, rule.priority)
                new_el = _make_overview_item_para(tmpl_item, doc,
                                                  _sub_platform(p, main), suffix)
                prev.addnext(new_el)
                prev = new_el

        # 5) 参考产出里条目之间没有空段，只在最后（'其他要求问题：' 之后）留 2 个空段
        node = guide_els[CAT_OTHER]
        while node.getnext() is not None and node.getnext() is not end_el:
            node = node.getnext()
        for _ in range(2):
            blank = copy.deepcopy(guide_els[CAT_OTHER])
            for r in blank.findall(qn("w:r")):
                blank.remove(r)
            node.addnext(blank)
            node = blank

    # -- 二、2.1 基本信息表 ----------------------------------------------
    def _build_info_table(self, doc, info, p):
        idx = _find_para(doc, lambda par: par.text.strip().startswith("2.1"))
        if idx < 0:
            if self.is_custom_docx:
                return
            raise RuntimeError("模板里找不到 2.1 标题")
        # 标题文字按平台改
        _set_runs_text(_body_children(doc)[idx], doc, p["info_heading"])

        kids = _body_children(doc)
        tbl_el = None
        for i in range(idx, len(kids)):
            if _is_tbl(kids[i]):
                tbl_el = kids[i]
                break
        if tbl_el is None:
            if self.is_custom_docx:
                return
            raise RuntimeError("2.1 标题后找不到表格")
        tbl = Table(tbl_el, doc)

        wanted = p["info_rows"]
        # 模板固定 6 行；支付宝只要 4 行 → 删多余行
        while len(tbl.rows) > len(wanted):
            tr = tbl.rows[-1]._tr
            tr.getparent().remove(tr)
        while len(tbl.rows) < len(wanted):
            tbl_el.append(copy.deepcopy(tbl.rows[-1]._tr))

        for r, (label, key) in zip(tbl.rows, wanted):
            _set_cell_text(r.cells[0], label)
            _set_cell_text(r.cells[1], str(info.get(key, "") or ""))

    # -- 目录（TOC 缓存条目） -------------------------------------------
    def _build_toc(self, doc, p):
        """把目录里那条 '2.1 应用基本信息' 缓存文本改成平台实际标题。

        Word 的目录是域（TOC field）的**缓存结果**：正文标题改了，目录里那行不会
        自动跟着变，除非在 Word 里按 F9 更新。模板正文标题是「2.1 公众号基本信息」，
        而目录缓存却写着「2.1 应用基本信息」—— 旧模板自己的错。这里顺手对齐，
        免得导出的报告目录与正文标题不一致。
        """
        old = "2.1 应用基本信息"
        new = p["info_heading"]
        if old != new:
            for t in doc.element.body.iter(qn("w:t")):
                if t.text and old in t.text:
                    t.text = t.text.replace(old, new)
        # 页码也是缓存值，正文一变就对不上；所有口径都让 Word 打开时自动刷新域。
        # CT_Settings 是 sequence：updateFields 必须排在 footnotePr/compat/rsids 等
        # **之前**，乱插会被 Word 判定文档损坏。
        settings = doc.settings.element
        if settings.find(qn("w:updateFields")) is None:
            upd = etree.Element(qn("w:updateFields"))
            upd.set(qn("w:val"), "true")
            later = {qn("w:hdrShapeDefaults"), qn("w:footnotePr"), qn("w:endnotePr"),
                     qn("w:compat"), qn("w:docVars"), qn("w:rsids"),
                     qn("w:mathPr"), qn("w:themeFontLang"), qn("w:clrSchemeMapping")}
            anchor = None
            for child in settings:
                if child.tag in later:
                    anchor = child
                    break
            if anchor is None:
                settings.append(upd)
            else:
                anchor.addprevious(upd)

    # -- 三、3.1 检测范围说明段 -----------------------------------------
    def _build_range_section(self, doc, p, name, rules_by_no=None):
        idx = _find_para(doc, lambda par: par.text.strip().startswith("3.1"))
        if idx < 0:
            return
        kids = _body_children(doc)
        for i in range(idx + 1, len(kids)):
            el = kids[i]
            if _is_p(el):
                par = Paragraph(el, doc)
                if par.text.strip().startswith("本次") and "合规评估将依据" in par.text:
                    t = par.text
                    w = p["platform_word"]
                    if w == "应用":
                        t = (t.replace("App/小程序/公众号", "App")
                              .replace("App/小程序", "App")
                              .replace("小程序/公众号", "App"))
                    if w not in ("小程序", "鸿蒙元服务"):
                        t = t.replace("公众号", w).replace("服务号", w)
                    _set_runs_text(el, doc, t)
                    break
        # 同步 3.1 评估范围汇总表中的「评估层面」「评估项」与合计行
        if rules_by_no and (len(rules_by_no) >= 90 or self.is_custom_template or self.is_custom_docx):
            sec_counts = {}
            sec_groups = {}
            for no in rules_by_no:
                parts = str(no).split(".")
                if len(parts) >= 2 and parts[0] == "5" and parts[1].isdigit():
                    sec_no = parts[1]
                    sec_counts[sec_no] = sec_counts.get(sec_no, 0) + 1
                    if len(parts) >= 3:
                        sec_groups.setdefault(sec_no, set()).add(".".join(parts[:3]))
            if len(sec_counts) == 8 or (sec_counts and (self.is_custom_template or self.is_custom_docx)):
                for i in range(idx + 1, len(kids)):
                    el = kids[i]
                    if _is_p(el) and Paragraph(el, doc).text.strip().startswith("3.2"):
                        break
                    if not _is_tbl(el):
                        continue
                    tbl = Table(el, doc)
                    if len(tbl.rows) < 10:
                        continue
                    hdr = [c.text.strip() for c in tbl.rows[0].cells]
                    if "评估类" in hdr and "评估层面" in hdr and "评估项" in hdr:
                        tot_g = 0
                        tot_i = 0
                        for row in tbl.rows[1:9]:
                            sno = row.cells[0].text.strip()
                            if sno in sec_counts or self.is_custom_template or self.is_custom_docx:
                                ng = len(sec_groups.get(sno, set()))
                                ni = sec_counts.get(sno, 0)
                                _set_cell_text(row.cells[2], str(ng))
                                _set_cell_text(row.cells[3], str(ni))
                                tot_g += ng
                                tot_i += ni
                        if tbl.rows[9].cells[1].text.strip() == "合计":
                            _set_cell_text(tbl.rows[9].cells[2], str(tot_g))
                            _set_cell_text(tbl.rows[9].cells[3], str(tot_i))
                        break

    # -- 3.2 法规清单 ---------------------------------------------------
    def _build_policies(self, doc, p):
        idx = _find_para(doc, lambda par: par.text.strip().startswith("3.2"))
        if idx < 0:
            return
        kids = _body_children(doc)
        # '3.2检测依据' 之后先是一个 Normal 说明段「凡是不注日期的引用文件…」，
        # 然后才是连续的「列表段落1」法规清单。所以不能一遇到非列表段就停：
        # 要先跳过前置说明段，找到第一条列表段落，再收集连续的那一批。
        entries = []
        started = False
        for i in range(idx + 1, len(kids)):
            el = kids[i]
            if not _is_p(el):
                if started:
                    break
                continue
            par = Paragraph(el, doc)
            if _style_name(par._p if hasattr(par, "_p") else par, doc) == "列表段落1":
                started = True
                entries.append(el)
            elif started:
                break
        if not entries:
            return
        _norm_pol = lambda s: re.sub(r'[\s"“”\'‘’（）()]+', '', s or '')
        drop_norm = {_norm_pol(x) for x in (p.get("policies_drop") or [])}
        extra = p.get("policies_extra") or []
        # 删除需剔除的条目
        kept = []
        kept_norm = set()
        for el in entries:
            t = Paragraph(el, doc).text.strip()
            nt = _norm_pol(t)
            if nt in drop_norm:
                el.getparent().remove(el)
            else:
                kept.append(el)
                if nt:
                    kept_norm.add(nt)
        # 追加平台专有条目（去重，复制最后一条的格式）
        last = kept[-1] if kept else entries[-1]
        prev = last
        for txt in extra:
            nt = _norm_pol(txt)
            if nt in kept_norm:
                continue
            new = copy.deepcopy(last)
            _set_runs_text(new, doc, txt)
            prev.addnext(new)
            prev = new
            if nt:
                kept_norm.add(nt)

    # -- 检测结果汇总表 --------------------------------------------------
    def _build_summary_table(self, doc, findings, rules_by_no):
        idx = _find_chapter(doc, "summary")
        if idx < 0:
            if self.is_custom_docx:
                return
            raise RuntimeError("模板里找不到「检测结果汇总」标题")
        kids = _body_children(doc)
        tbl_el = None
        for i in range(idx, len(kids)):
            if _is_tbl(kids[i]):
                tbl_el = kids[i]
                break
        if tbl_el is None:
            if self.is_custom_docx:
                return
            raise RuntimeError("「检测结果汇总」后找不到表格")
        tbl = Table(tbl_el, doc)

        cats = [(CAT_POLICY, "隐私政策文本"), (CAT_APP, "应用功能设计"), (CAT_OTHER, "其他问题")]
        counts = {}
        for cat, _ in cats:
            counts[cat] = {"n": 0, "issue": 0, "suggest": 0}
        for f in findings:
            if f.conclusion != NONCONFORM:
                continue
            rule = rules_by_no[f.no]
            c = counts.get(rule.category)
            if c is None:
                c = counts[CAT_OTHER]
            c["n"] += 1
            if rule.priority == PRIO_ISSUE:
                c["issue"] += 1
            else:
                c["suggest"] += 1

        # 表结构：表头 + 3 分类行 + 合计行
        rows = tbl.rows
        assert len(rows) >= 5, "汇总表应为 5 行，实际 %d" % len(rows)
        total = {"n": 0, "issue": 0, "suggest": 0}
        for (cat, label), row in zip(cats, rows[1:4]):
            c = counts[cat]
            # 序号列保持模板原有的 1/2/3
            _set_cell_text(row.cells[1], label)
            _set_cell_text(row.cells[2], str(c["n"]))
            _set_cell_text(row.cells[3], str(c["issue"]))
            _set_cell_text(row.cells[4], str(c["suggest"]))
            for k in total:
                total[k] += c[k]
        row = rows[4]
        _set_cell_text(row.cells[0], "")
        _set_cell_text(row.cells[1], "合计")
        _set_cell_text(row.cells[2], str(total["n"]))
        _set_cell_text(row.cells[3], str(total["issue"]))
        _set_cell_text(row.cells[4], str(total["suggest"]))

    # -- 五、检测详情 ----------------------------------------------------
    def _build_details(self, doc, findings, rules_by_no):
        start = _find_chapter(doc, "details")
        if start < 0:
            if not (self.is_custom_docx or self.is_custom_template):
                raise RuntimeError("模板里找不到「检测详情」章节标题")
            h = doc.add_heading(_xml_safe("检测详情"), level=1)
            start = _body_children(doc).index(h._p)
        kids = _body_children(doc)

        # 找到「检测详情」区域终点（后续 Heading 1/2 或 w:sectPr）
        end_idx = len(kids)
        for i in range(start + 1, len(kids)):
            el = kids[i]
            if el.tag == qn("w:sectPr"):
                end_idx = i
                break
            if _is_p(el) and _style_name(el, doc) in ("Heading 1", "Heading 2", "标题 1", "标题 2"):
                end_idx = i
                break

        # 5.8.5 这类组级标题（Heading 3/4）也带平台词，按 profile 统一措辞。
        for el in kids[start:end_idx]:
            if not _is_p(el):
                continue
            st = _style_name(el, doc)
            if st in ("Heading 3", "Heading 4", "标题 3", "标题 4"):
                t = Paragraph(el, doc).text
                t2 = _sub_platform(self.profile, t)
                if t2 != t:
                    _set_runs_text(el, doc, t2)

        # 收集 (tpl_no, p_el, tbl_el) 对及样式原型
        items = []
        proto_h3 = None
        proto_h4 = None
        proto_h5 = None
        proto_tbl = None
        i = start + 1
        while i < end_idx:
            el = kids[i]
            if _is_p(el):
                st = _style_name(el, doc)
                txt = Paragraph(el, doc).text
                if st in ("Heading 3", "标题 3") and proto_h3 is None:
                    proto_h3 = copy.deepcopy(el)
                elif st in ("Heading 4", "标题 4") and proto_h4 is None:
                    proto_h4 = copy.deepcopy(el)
                is_h5 = st in ("Heading 5", "标题 5")
                m_no = _ITEM_NO_RE.match(txt)
                if is_h5 or m_no:
                    j = i + 1
                    tbl_el = None
                    while j < end_idx:
                        if _is_tbl(kids[j]):
                            tbl_el = kids[j]
                            break
                        if _is_p(kids[j]) and _style_name(kids[j], doc).startswith(("Heading", "标题")):
                            break
                        j += 1
                    is_item_tbl = False
                    if tbl_el is not None:
                        t_obj = Table(tbl_el, doc)
                        if len(t_obj.rows) >= 3 and len(t_obj.rows[0].cells) >= 2:
                            c0 = t_obj.rows[0].cells[0].text.strip()
                            if c0 in ("要求", "检测要求", "评估要求", "检测内容及要求"):
                                is_item_tbl = True
                    if is_h5 or is_item_tbl:
                        tpl_no = m_no.group(1) if m_no else ""
                        if proto_h5 is None:
                            proto_h5 = copy.deepcopy(el)
                        if proto_tbl is None and tbl_el is not None:
                            proto_tbl = copy.deepcopy(tbl_el)
                        items.append((tpl_no, el, tbl_el))
                        i = j + 1
                        continue
            i += 1

        # 快路径：模板项与结果集一一对应（编号唯一且顺序一致）时原位外科手术更新
        tpl_nos = [t for t, _, _ in items]
        res_nos = [f.no for f in findings]
        exact_match = (
            len(items) == len(findings)
            and len(set(tpl_nos)) == len(tpl_nos)
            and tpl_nos == res_nos
        )
        same_set = (
            len(items) == len(findings)
            and len(set(tpl_nos)) == len(tpl_nos)
            and set(tpl_nos) == set(res_nos)
        )
        if exact_match or (same_set and not (self.is_custom_template or self.is_custom_docx)):
            findings_by_no = {f.no: f for f in findings}
            for tpl_no, p_el, tbl_el in items:
                f = findings_by_no[tpl_no]
                rule = rules_by_no[f.no]
                self._set_item_heading(p_el, doc, rule, f)
                if tbl_el is not None:
                    self._fill_item_table(Table(tbl_el, doc), rule, f)
            return

        if not (self.is_custom_template or self.is_custom_docx):
            raise RuntimeError("模板检测项 %d 个，结果 %d 个，不匹配" % (len(items), len(findings)))

        # 自适应同步路径：支持增删改与重排检测项，复用已有节点格式
        existing_by_no = {}
        for tpl_no, p_el, tbl_el in items:
            if tpl_no and tpl_no not in existing_by_no:
                existing_by_no[tpl_no] = (
                    copy.deepcopy(p_el),
                    copy.deepcopy(tbl_el) if tbl_el is not None else None,
                )

        body = doc.element.body
        anchor = kids[end_idx] if end_idx < len(kids) else body.find(qn("w:sectPr"))
        for el in list(kids[start + 1:end_idx]):
            parent = el.getparent()
            if parent is not None:
                parent.remove(el)

        def _insert(node):
            if anchor is not None and anchor.getparent() is body:
                anchor.addprevious(node)
            else:
                body.append(node)

        def _make_heading_el(proto, level, text):
            if proto is not None:
                el_n = copy.deepcopy(proto)
                _set_runs_text(el_n, doc, _sub_platform(self.profile, text))
                return el_n
            p_new = doc.add_heading(_xml_safe(_sub_platform(self.profile, text)), level=level)
            el_n = p_new._p
            el_n.getparent().remove(el_n)
            return el_n

        def _make_default_tbl_el():
            t_new = doc.add_table(rows=5, cols=2)
            for idx_r, lbl in enumerate(("要求", "分类", "标准规范", "测试过程", "整改建议")):
                _set_cell_text(t_new.rows[idx_r].cells[0], lbl)
            el_t = t_new._tbl
            el_t.getparent().remove(el_t)
            return el_t

        cur_sec = None
        cur_grp = None
        for f in findings:
            rule = rules_by_no[f.no]
            sec_t = (rule.section or "").strip()
            grp_t = (rule.group or "").strip()
            if sec_t and sec_t != cur_sec:
                _insert(_make_heading_el(proto_h3, 3, sec_t))
                cur_sec = sec_t
                cur_grp = None
            if grp_t and grp_t != cur_grp:
                _insert(_make_heading_el(proto_h4, 4, grp_t))
                cur_grp = grp_t

            reused = existing_by_no.get(f.no)
            if reused is not None:
                p_el, tbl_el = copy.deepcopy(reused[0]), (
                    copy.deepcopy(reused[1]) if reused[1] is not None else None
                )
            else:
                p_el = _make_heading_el(proto_h5, 5, f.no + " " + rule.title)
                tbl_el = copy.deepcopy(proto_tbl) if proto_tbl is not None else _make_default_tbl_el()

            if tbl_el is None:
                tbl_el = copy.deepcopy(proto_tbl) if proto_tbl is not None else _make_default_tbl_el()
            self._set_item_heading(p_el, doc, rule, f)
            _insert(p_el)
            self._fill_item_table(Table(tbl_el, doc), rule, f)
            _insert(tbl_el)

    def _set_item_heading(self, p_el, doc, rule, f):
        """Heading5 段落整体重写为 '{编号}{空格?}{标题}（结论）（优先级）'。"""
        disp = {PENDING: "待人工核实", NA: "不适用"}.get(f.conclusion, f.conclusion)
        tail = "%s（%s）（%s）" % (rule.title, disp, rule.priority)

        orig = Paragraph(p_el, doc).text
        m = _ITEM_NO_RE.match(orig)
        lead = m.group(2) if m else ""
        _set_runs_text(p_el, doc, f.no + lead + _sub_platform(self.profile, tail))

    def _fill_item_table(self, tbl, rule, f):
        """5x2 表：要求 / 分类 / 标准规范 / 测试过程 / 整改建议"""
        rows = tbl.rows
        if len(rows) < 5:
            return
        sub = lambda s: _sub_platform(self.profile, s)
        # 前 2 行统一平台措辞；标准规范、测试过程、整改建议保留原文（避免误改规范名或用户录入内容）
        _set_cell_text(rows[0].cells[1], sub(_clean(rule.requirement)))
        _set_cell_text(rows[1].cells[1], sub(_clean(rule.classification)))
        _set_cell_text(rows[2].cells[1], _clean(rule.standard))
        _set_cell_text(rows[3].cells[1], (f.process or "").strip())
        _append_images(rows[3].cells[1], getattr(f, "processImages", None))
        _set_cell_text(rows[4].cells[1], (f.advice or "").strip() or "无")
        _append_images(rows[4].cells[1], getattr(f, "adviceImages", None))


def _append_images(cell, images):
    """Append validated PNG/JPEG data URLs to a table cell without mixing fields."""
    if not images:
        return
    try:
        from .images import decode_image
        from docx.shared import Inches
        p = cell.add_paragraph()
        max_w = Inches(4.85)
        max_h = Inches(7.2)
        for value in images:
            raw = decode_image(value)
            pic_stream = io.BytesIO(raw)
            width = max_w
            height = None
            try:
                from PIL import Image
                with Image.open(io.BytesIO(raw)) as im:
                    iw, ih = im.size
                    if iw > 0 and ih > 0:
                        w_fit = max_w
                        h_fit = max(1, int(w_fit * (ih / iw)))
                        if h_fit > max_h:
                            h_fit = max_h
                            w_fit = max(1, int(h_fit * (iw / ih)))
                        width = w_fit
                        height = h_fit
                    # 无 JFIF/Exif 头的 JPEG 或非 RGB JPEG（CMYK/L/RGBA）重编码为标准 RGB JFIF，
                    # 防止 python-docx 解析头部时抛出 UnrecognizedImageError。
                    if im.format == "JPEG" and (im.mode != "RGB" or ("jfif" not in im.info and "exif" not in im.info)):
                        buf = io.BytesIO()
                        im.convert("RGB").save(buf, format="JPEG", quality=92)
                        buf.seek(0)
                        pic_stream = buf
            except ImportError:
                pass
            run = p.add_run()
            if height is not None:
                run.add_picture(pic_stream, width=width, height=height)
            else:
                run.add_picture(pic_stream, width=width)
    except Exception as exc:
        raise ValueError("插入图片失败") from exc


def _run_text(r) -> str:
    return "".join(t.text or "" for t in r.findall(qn("w:t")))


def _clean(s: str) -> str:
    """把模板里的不间断空格保留原样（模板本身保留了 \xa0）。"""
    return s or ""


def _sub_platform(p, s: str) -> str:
    """按 profile 的 text_subs 统一平台措辞（公众号/服务号 → 当前平台词）。"""
    for old, new in p.get("text_subs") or ():
        if old and old in s:
            s = s.replace(old, new)
    return s
