# -*- coding: utf-8 -*-
"""自定义模板与检测项库管理（本地落盘、原子写、支持替换 Word/Excel 模板与导入导出规则）。

存储布局（位于用户侧，绝不修改仓库内置模板与规则）：
  <templates_dir>/<tpl_id>/
    template.json          ← 模板元信息 + 统一检测项与判定逻辑列表
    report_template.docx   ← 可选：用户上传的自定义 Word 报告模板
    summary_template.xlsx  ← 可选：用户上传的自定义 Excel 汇总表模板

路径解析按调用动态读取环境变量（PRIVACY_TEMPLATE_DIR > PRIVACY_STATE_DIR/templates >
~/.privacy-compliance/templates），方便测试完全隔离。
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import docx
from docx.oxml.ns import qn
from docx.table import Table
from docx.text.paragraph import Paragraph
from openpyxl import load_workbook

from .model import (
    CAT_APP,
    CAT_OTHER,
    CAT_POLICY,
    PRIO_ISSUE,
    PRIO_SUGGEST,
    SRC_APP,
    SRC_BOTH,
    SRC_POLICY,
)

_LOCK = threading.RLock()
_TPL_ID_RE = re.compile(r"^ctpl_[a-z0-9]{6,32}$")
_BASE_ID_RE = re.compile(r"^base_[a-z0-9]{6,32}$")
_ITEM_NO_HEAD_RE = re.compile(r"^(\d+(?:\.\d+)+)\s*(.*)$")
_TAIL_CONCL_RE = re.compile(r"(?:（|\()[^（）()]{0,10}(?:符合|核实|适用)[^（）()]{0,10}(?:）|\))\s*$")
_TAIL_PRIO_RE = re.compile(r"(?:（|\()(问题项|建议项)(?:）|\))\s*$")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

MAX_DOCX_BYTES = 32 * 1024 * 1024
MAX_XLSX_BYTES = 16 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_ITEMS = 500
MAX_CHECKS_PER_ITEM = 30

DOCX_FILENAME = "report_template.docx"
XLSX_FILENAME = "summary_template.xlsx"
META_FILENAME = "template.json"
BASES_FILENAME = "bases.json"

DEFAULT_INFO_ROWS_APP: List[List[str]] = [
    ["软件名称", "name"],
    ["类型", "type"],
    ["包名", "package_name"],
    ["软件大小", "app_size"],
    ["软件版本", "version"],
    ["签名信息", "signature"],
]
DEFAULT_INFO_ROWS_SNS: List[List[str]] = [
    ["名称", "name"],
    ["类型", "type"],
    ["微信号", "wechat_id"],
    ["原始ID", "raw_id"],
    ["认证主题", "cert_subject"],
    ["账号类型", "account_type"],
]
VALID_INFO_ROW_KEYS = frozenset({
    "name", "type", "package_name", "app_size", "version", "signature",
    "wechat_id", "raw_id", "cert_subject", "account_type",
})

BUILTIN_PLATFORMS: Tuple[Tuple[str, str], ...] = (
    ("weixin", "微信服务号"),
    ("gzghao", "微信公众号"),
    ("zhifubao", "支付宝生活号"),
    ("miniapp", "微信小程序"),
    ("harmony", "鸿蒙元服务"),
    ("android", "Android 应用"),
    ("ios", "iOS 应用"),
)
BUILTIN_LABEL_MAP = dict(BUILTIN_PLATFORMS)
VALID_BASE_PLATFORMS = frozenset(k for k, _ in BUILTIN_PLATFORMS)
VALID_CATEGORIES = frozenset({CAT_POLICY, CAT_APP, CAT_OTHER})
VALID_SOURCES = frozenset({SRC_POLICY, SRC_APP, SRC_BOTH})
VALID_MODES = frozenset({"policy", "hybrid", "manual"})
VALID_PRIORITIES = frozenset({PRIO_ISSUE, PRIO_SUGGEST})
VALID_CHECK_TYPES = frozenset({"kw_any", "kw_all", "kw_none", "section", "regex"})

_PROFILE_OVERRIDE_KEYS = ("appType", "platformWord", "overviewSuffix", "infoHeading")


def templates_dir() -> str:
    env_tpl = os.environ.get("PRIVACY_TEMPLATE_DIR", "").strip()
    if env_tpl:
        return os.path.abspath(os.path.expanduser(env_tpl))
    env_state = os.environ.get("PRIVACY_STATE_DIR", "").strip()
    if env_state:
        return os.path.join(os.path.abspath(os.path.expanduser(env_state)), "templates")
    return os.path.join(os.path.expanduser("~"), ".privacy-compliance", "templates")


def _now_ms() -> int:
    return int(time.time() * 1000)


def _ensure_root() -> str:
    root = templates_dir()
    os.makedirs(root, exist_ok=True)
    return root


def _validate_id(tpl_id: str) -> str:
    tid = str(tpl_id or "").strip()
    if not _TPL_ID_RE.match(tid):
        raise ValueError("非法模板 ID：%r" % (tpl_id,))
    return tid


def _tpl_dir(tpl_id: str) -> str:
    tid = _validate_id(tpl_id)
    root = os.path.realpath(_ensure_root())
    cand = os.path.realpath(os.path.join(root, tid))
    if not cand.startswith(root + os.sep):
        raise ValueError("非法模板路径")
    return cand


def _tpl_json_path(tpl_id: str) -> str:
    return os.path.join(_tpl_dir(tpl_id), META_FILENAME)


def _write_atomic_bytes(path: str, data: bytes) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.%d.%s.tmp" % (path, os.getpid(), uuid.uuid4().hex[:8])
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _write_atomic_json(path: str, obj: Dict[str, Any]) -> None:
    payload = json.dumps(obj, ensure_ascii=False, indent=1).encode("utf-8")
    _write_atomic_bytes(path, payload)


def is_custom_base_id(platform: Any) -> bool:
    return bool(_BASE_ID_RE.match(str(platform or "").strip()))


def _bases_path() -> str:
    return os.path.join(_ensure_root(), BASES_FILENAME)


def _read_bases_raw() -> Dict[str, Dict[str, Any]]:
    path = os.path.join(templates_dir(), BASES_FILENAME)
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            obj = json.load(f)
    except Exception:
        return {}
    if not isinstance(obj, dict):
        return {}
    bases = obj.get("bases")
    if not isinstance(bases, dict):
        return {}
    return {k: v for k, v in bases.items() if _BASE_ID_RE.match(str(k)) and isinstance(v, dict)}


def _sanitize_info_rows(raw_rows: Any, layout_style: str) -> List[List[str]]:
    default_rows = DEFAULT_INFO_ROWS_SNS if layout_style == "sns" else DEFAULT_INFO_ROWS_APP
    if not raw_rows:
        return [list(r) for r in default_rows]
    out: List[List[str]] = []
    if isinstance(raw_rows, str):
        for ln in raw_rows.splitlines():
            s = ln.strip()
            if not s:
                continue
            parts = re.split(r"[:：]", s, maxsplit=1)
            lbl = _clean_text(parts[0], max_len=40, keep_newline=False)
            key = _clean_text(parts[1] if len(parts) > 1 else "name", max_len=32, keep_newline=False).lower()
            if lbl:
                out.append([lbl, key if key in VALID_INFO_ROW_KEYS else "type"])
    elif isinstance(raw_rows, list):
        for r in raw_rows[:20]:
            if isinstance(r, (list, tuple)) and len(r) >= 2:
                lbl = _clean_text(r[0], max_len=40, keep_newline=False)
                key = _clean_text(r[1], max_len=32, keep_newline=False).lower()
                if lbl:
                    out.append([lbl, key if key in VALID_INFO_ROW_KEYS else "type"])
            elif isinstance(r, dict):
                lbl = _clean_text(r.get("label"), max_len=40, keep_newline=False)
                key = _clean_text(r.get("key"), max_len=32, keep_newline=False).lower()
                if lbl:
                    out.append([lbl, key if key in VALID_INFO_ROW_KEYS else "type"])
    return out or [list(r) for r in default_rows]


def _sanitize_str_list(raw: Any, max_items: int = 30, max_len: int = 120) -> List[str]:
    if isinstance(raw, str):
        vals = [x.strip() for x in raw.splitlines() if x.strip()]
    elif isinstance(raw, list):
        vals = [str(x or "").strip() for x in raw if str(x or "").strip()]
    else:
        vals = []
    out: List[str] = []
    for v in vals[:max_items]:
        cv = _clean_text(v, max_len=max_len, keep_newline=False)
        if cv and cv not in out:
            out.append(cv)
    return out


def list_bases() -> List[Dict[str, Any]]:
    with _LOCK:
        rows = list(_read_bases_raw().values())
        rows.sort(key=lambda r: (r.get("updatedAt") or 0, r.get("name") or ""), reverse=True)
        return rows


def get_base(base_id: str) -> Optional[Dict[str, Any]]:
    bid = str(base_id or "").strip()
    if not _BASE_ID_RE.match(bid):
        return None
    with _LOCK:
        return _read_bases_raw().get(bid)


def save_base(payload: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(payload, dict):
        raise ValueError("基座参数必须是对象")
    with _LOCK:
        bases = _read_bases_raw()
        raw_id = str(payload.get("id") or "").strip()
        now = _now_ms()
        if raw_id:
            if not _BASE_ID_RE.match(raw_id):
                raise ValueError("非法基座 ID：%r" % (raw_id,))
            prev = bases.get(raw_id)
            if prev is None:
                raise FileNotFoundError("自定义基座不存在：%s" % raw_id)
            bid = raw_id
            created_at = prev.get("createdAt") or now
        else:
            bid = "base_" + uuid.uuid4().hex[:10]
            prev = {}
            created_at = now

        name = _clean_text(payload.get("name", prev.get("name")), max_len=60, keep_newline=False)
        if not name:
            raise ValueError("基座名称不能为空")
        layout = str(payload.get("layoutStyle", prev.get("layoutStyle") or "app")).strip().lower()
        if layout not in ("app", "sns"):
            layout = "app"
        default_rule_plat = str(
            payload.get("defaultRulePlatform", prev.get("defaultRulePlatform") or ("weixin" if layout == "sns" else "android"))
        ).strip().lower()
        if default_rule_plat == "app":
            default_rule_plat = "android"
        if default_rule_plat not in VALID_BASE_PLATFORMS:
            default_rule_plat = "weixin" if layout == "sns" else "android"

        short_label = _clean_text(payload.get("shortLabel", prev.get("shortLabel")), max_len=16, keep_newline=False) or name[:8]
        app_type = _clean_text(payload.get("appType", prev.get("appType")), max_len=60, keep_newline=False) or name
        platform_word = _clean_text(payload.get("platformWord", prev.get("platformWord")), max_len=40, keep_newline=False) or name
        overview_suffix = _clean_text(payload.get("overviewSuffix", prev.get("overviewSuffix")), max_len=40, keep_newline=False) or platform_word
        info_heading = _clean_text(payload.get("infoHeading", prev.get("infoHeading")), max_len=60, keep_newline=False) or ("2.1 %s基本信息" % platform_word)
        raw_info_rows = payload["infoRows"] if "infoRows" in payload else prev.get("infoRows")
        info_rows = _sanitize_info_rows(raw_info_rows, layout)
        policies_extra = _sanitize_str_list(payload["policiesExtra"] if "policiesExtra" in payload else prev.get("policiesExtra"))
        policies_drop = _sanitize_str_list(payload["policiesDrop"] if "policiesDrop" in payload else prev.get("policiesDrop"))
        desc = _clean_text(payload.get("description", prev.get("description")), max_len=240)

        rec: Dict[str, Any] = {
            "id": bid,
            "name": name,
            "shortLabel": short_label,
            "appType": app_type,
            "platformWord": platform_word,
            "overviewSuffix": overview_suffix,
            "layoutStyle": layout,
            "defaultRulePlatform": default_rule_plat,
            "infoHeading": info_heading,
            "infoRows": info_rows,
            "policiesExtra": policies_extra,
            "policiesDrop": policies_drop,
            "description": desc,
            "createdAt": created_at,
            "updatedAt": now,
        }
        bases[bid] = rec
        _write_atomic_json(_bases_path(), {"bases": bases})
        return rec


def delete_base(base_id: str) -> bool:
    bid = str(base_id or "").strip()
    if not _BASE_ID_RE.match(bid):
        return False
    with _LOCK:
        bases = _read_bases_raw()
        if bid not in bases:
            return False
        bases.pop(bid, None)
        _write_atomic_json(_bases_path(), {"bases": bases})
        return True


def platform_label(platform: str) -> str:
    p = str(platform or "").strip()
    if p in BUILTIN_LABEL_MAP:
        return BUILTIN_LABEL_MAP[p]
    if is_custom_base_id(p):
        b = get_base(p)
        if b:
            return str(b.get("name") or p)
        return "已删除自定义基座"
    return p


def normalize_base_platform(platform: Any) -> str:
    p = str(platform or "").strip().lower()
    if _BASE_ID_RE.match(p) and get_base(p) is not None:
        return p
    if p == "app":
        return "android"
    if p in VALID_BASE_PLATFORMS:
        return p
    return "weixin"


def _clean_text(val: Any, max_len: int = 4000, keep_newline: bool = True) -> str:
    if val is None:
        return ""
    s = str(val).replace("\r\n", "\n").replace("\r", "\n")
    s = _CTRL_RE.sub("", s)
    if not keep_newline:
        s = s.replace("\n", " ").replace("\t", " ")
    s = s.strip()
    return s[:max_len] if max_len > 0 else s


def _norm_title(t: str) -> str:
    s = re.sub(
        r"(微信服务号|微信公众号|支付宝生活号|微信小程序|鸿蒙元服务|服务号|生活号|公众号|小程序|元服务|Android|iOS|App|APP)",
        "PRODUCT",
        t or "",
    )
    return re.sub(r"[\s“”\"'‘’（）()、，。；：/／]", "", s)


def _guess_category(section: str, title: str) -> str:
    t = title or ""
    if any(k in t for k in ("运营合规", "备案", "制度", "双清单", "内控", "培训")):
        return CAT_OTHER
    if any(k in t for k in ("未提供", "未实现", "未设置", "未响应", "未关闭",
                            "未支持", "未开通", "无法", "未征得", "未取得",
                            "频繁", "强制", "拒绝", "打包", "界面")):
        return CAT_APP
    if any(k in t for k in ("隐私政策", "政策未", "未公开", "未告知", "未说明",
                            "未公示", "未明示", "未列明", "未逐一", "未载明")):
        return CAT_POLICY
    if (section or "").startswith("5.1"):
        return CAT_POLICY
    if (section or "").startswith(("5.6", "5.8")):
        return CAT_OTHER
    return CAT_APP


def _sanitize_profile_overrides(raw: Any) -> Dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    out: Dict[str, str] = {}
    for k in _PROFILE_OVERRIDE_KEYS:
        v = _clean_text(raw.get(k), max_len=80, keep_newline=False)
        if v:
            out[k] = v
    return out


def _sanitize_check(raw: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    ctype = str(raw.get("type") or "kw_any").strip().lower()
    if ctype not in VALID_CHECK_TYPES:
        ctype = "kw_any"
    kws_raw = raw.get("keywords")
    if isinstance(kws_raw, str):
        kws = [x.strip() for x in re.split(r"[,，;\n；]+", kws_raw) if x.strip()]
    elif isinstance(kws_raw, list):
        kws = [_clean_text(x, max_len=160, keep_newline=False) for x in kws_raw if str(x or "").strip()]
    else:
        kws = []
    kws = [k for k in kws if k][:60]
    regex_s = _clean_text(raw.get("regex"), max_len=500, keep_newline=False)
    if ctype == "regex":
        if not regex_s:
            return None
        try:
            re.compile(regex_s)
        except re.error as exc:
            raise ValueError("正则判据语法错误（%s）：%s" % (regex_s[:60], exc))
    elif not kws:
        return None
    try:
        weight = float(raw.get("weight", 1.0))
        if weight <= 0 or weight > 100:
            weight = 1.0
    except (TypeError, ValueError):
        weight = 1.0
    hint = _clean_text(raw.get("hint"), max_len=400, keep_newline=False)
    out: Dict[str, Any] = {
        "type": ctype,
        "keywords": kws if ctype != "regex" else [],
        "regex": regex_s if ctype == "regex" else "",
        "weight": weight,
        "hint": hint,
    }
    return out


def _sanitize_checks_list(raw: Any, item_no: str = "") -> List[Dict[str, Any]]:
    if not isinstance(raw, list):
        return []
    out: List[Dict[str, Any]] = []
    for c in raw[:MAX_CHECKS_PER_ITEM]:
        try:
            sc = _sanitize_check(c)
        except ValueError as exc:
            raise ValueError("检测项 %s：%s" % (item_no, exc)) from exc
        if sc is not None:
            out.append(sc)
    return out


def _sanitize_lenient(raw: Any, item_no: str = "") -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    checks = _sanitize_checks_list(raw.get("checks"), item_no=item_no)
    if not checks:
        return None
    return {
        "checks": checks,
        "pass_note": _clean_text(raw.get("pass_note"), max_len=1000),
        "fail_note": _clean_text(raw.get("fail_note"), max_len=1000),
        "advice": _clean_text(raw.get("advice"), max_len=1000),
    }


def _sanitize_item(raw: Any, idx: int = 0) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("第 %d 个检测项必须是对象" % (idx + 1))
    no = _clean_text(raw.get("no"), max_len=40, keep_newline=False)
    if not no:
        raise ValueError("第 %d 个检测项缺少编号（no）" % (idx + 1))
    if any(ch in no for ch in ("/", "\\", "..")):
        raise ValueError("检测项编号非法：%r" % (no,))
    title = _clean_text(raw.get("title"), max_len=400, keep_newline=False)
    if not title:
        raise ValueError("检测项 %s 缺少检测内容/标题（title）" % no)
    section = _clean_text(raw.get("section"), max_len=120, keep_newline=False)
    group = _clean_text(raw.get("group"), max_len=160, keep_newline=False)
    classification = _clean_text(raw.get("classification"), max_len=80, keep_newline=False) or (
        re.sub(r"^\d+(?:\.\d+)*\s*", "", section) if section else "合规要求"
    )
    priority = _clean_text(raw.get("priority"), max_len=20, keep_newline=False)
    if priority not in VALID_PRIORITIES:
        priority = PRIO_ISSUE
    category = _clean_text(raw.get("category"), max_len=30, keep_newline=False)
    if category not in VALID_CATEGORIES:
        category = _guess_category(section, title)
    source = _clean_text(raw.get("source"), max_len=30, keep_newline=False)
    if source not in VALID_SOURCES:
        source = SRC_POLICY
    mode = _clean_text(raw.get("mode"), max_len=20, keep_newline=False).lower()
    if mode not in VALID_MODES:
        mode = "policy"
    topic_raw = raw.get("topic")
    if isinstance(topic_raw, str):
        topic = [x.strip() for x in re.split(r"[,，;\n；]+", topic_raw) if x.strip()][:20]
    elif isinstance(topic_raw, list):
        topic = [_clean_text(x, max_len=80, keep_newline=False) for x in topic_raw if str(x or "").strip()][:20]
    else:
        topic = []
    enabled = True if raw.get("enabled") is None else bool(raw.get("enabled"))
    checks = _sanitize_checks_list(raw.get("checks"), item_no=no)
    lenient = _sanitize_lenient(raw.get("lenient"), item_no=no)
    return {
        "no": no,
        "title": title,
        "section": section,
        "group": group,
        "requirement": _clean_text(raw.get("requirement"), max_len=4000),
        "classification": classification,
        "standard": _clean_text(raw.get("standard") or raw.get("standardSpec"), max_len=4000),
        "priority": priority,
        "category": category,
        "source": source,
        "mode": mode,
        "capture": bool(raw.get("capture", False)),
        "topic": topic,
        "checks": checks,
        "lenient": lenient,
        "pass_note": _clean_text(raw.get("pass_note"), max_len=1500),
        "fail_note": _clean_text(raw.get("fail_note"), max_len=1500),
        "advice": _clean_text(raw.get("advice"), max_len=1500),
        "advice_pass": _clean_text(raw.get("advice_pass"), max_len=200) or "无",
        "enabled": enabled,
    }


def _validate_items(raw_items: Any, *, require_nonempty: bool = True) -> List[Dict[str, Any]]:
    if not isinstance(raw_items, list):
        raise ValueError("检测项列表（items）必须是数组")
    if len(raw_items) > MAX_ITEMS:
        raise ValueError("检测项数量超过上限（最多 %d 项）" % MAX_ITEMS)
    items = [_sanitize_item(it, i) for i, it in enumerate(raw_items)]
    enabled_nos = set()
    for it in items:
        if not it["enabled"]:
            continue
        if it["no"] in enabled_nos:
            raise ValueError("存在重复的启用检测项编号：%s" % it["no"])
        enabled_nos.add(it["no"])
    if require_nonempty and not enabled_nos:
        raise ValueError("至少需要保留 1 个启用的检测项")
    return items


def _starter_items() -> List[Dict[str, Any]]:
    return [_sanitize_item({
        "no": "1.1.1",
        "title": "自定义检测项示例（隐私政策是否明确说明收集目的）",
        "section": "1.1自定义章节",
        "group": "1.1.1自定义分组",
        "requirement": "请填写本检测项的具体合规检测要求。",
        "classification": "自定义要求",
        "standard": "请填写对应的法规、国标或企业内部规范条款。",
        "priority": PRIO_ISSUE,
        "category": CAT_POLICY,
        "source": SRC_POLICY,
        "mode": "policy",
        "checks": [
            {
                "type": "kw_any",
                "keywords": ["收集目的", "处理目的"],
                "hint": "未明确说明收集使用个人信息的目的",
            }
        ],
        "advice": "请在隐私政策中补充说明收集个人信息的具体目的。",
        "enabled": True,
    })]


def builtin_catalog(platform: str) -> List[Dict[str, Any]]:
    """导出指定内置平台（或自定义基座关联的默认规则基线）的完整检测项清单。"""
    from . import engine as engine_mod
    plat = normalize_base_platform(platform)
    if is_custom_base_id(plat):
        b = get_base(plat)
        plat = str((b or {}).get("defaultRulePlatform") or "android")
    raw_items = engine_mod.load_items(plat)
    overlay = engine_mod.load_overlay(plat)
    out: List[Dict[str, Any]] = []
    for it in raw_items:
        no = str(it.get("no") or "")
        ov = overlay.get(no) if isinstance(overlay.get(no), dict) else {}
        merged = {
            "no": no,
            "title": it.get("title") or "",
            "section": it.get("section") or "",
            "group": it.get("group") or "",
            "requirement": it.get("requirement") or "",
            "classification": it.get("classification") or "",
            "standard": it.get("standard") or "",
            "priority": it.get("priority") or PRIO_ISSUE,
            "category": ov.get("category") or engine_mod._default_category(it),  # noqa: SLF001
            "source": ov.get("source") or SRC_POLICY,
            "mode": ov.get("mode") or "policy",
            "capture": bool(ov.get("capture", False)),
            "topic": ov.get("topic") if isinstance(ov.get("topic"), list) else [],
            "checks": ov.get("checks") if isinstance(ov.get("checks"), list) else [],
            "lenient": ov.get("lenient") if isinstance(ov.get("lenient"), dict) else None,
            "pass_note": ov.get("pass_note") or "",
            "fail_note": ov.get("fail_note") or "",
            "advice": ov.get("advice") or "",
            "advice_pass": ov.get("advice_pass") or "无",
            "enabled": True,
        }
        out.append(_sanitize_item(merged, len(out)))
    return out


def list_builtins() -> List[Dict[str, Any]]:
    from . import docx_writer
    from . import engine as engine_mod
    out: List[Dict[str, Any]] = []
    for plat, label in BUILTIN_PLATFORMS:
        rules = engine_mod.load_rules(plat)
        docx_p, xlsx_p = docx_writer.template_paths(plat)
        out.append({
            "platform": plat,
            "label": label,
            "itemCount": len(rules),
            "withChecksCount": sum(1 for r in rules if r.checks),
            "defaultDocx": os.path.basename(docx_p),
            "defaultXlsx": os.path.basename(xlsx_p),
        })
    return out


def _sync_file_flags(tpl: Dict[str, Any], tpl_id: str) -> Dict[str, Any]:
    d = _tpl_dir(tpl_id)
    docx_ok = os.path.isfile(os.path.join(d, DOCX_FILENAME))
    xlsx_ok = os.path.isfile(os.path.join(d, XLSX_FILENAME))
    tpl["hasCustomDocx"] = docx_ok
    tpl["hasCustomXlsx"] = xlsx_ok
    if not docx_ok:
        tpl["customDocxName"] = ""
    if not xlsx_ok:
        tpl["customXlsxName"] = ""
    return tpl


def _summarize(tpl: Dict[str, Any]) -> Dict[str, Any]:
    items = tpl.get("items") if isinstance(tpl.get("items"), list) else []
    enabled_items = [it for it in items if isinstance(it, dict) and it.get("enabled", True) is not False]
    return {
        "id": tpl.get("id") or "",
        "name": tpl.get("name") or "",
        "description": tpl.get("description") or "",
        "basePlatform": tpl.get("basePlatform") or "weixin",
        "basePlatformLabel": platform_label(tpl.get("basePlatform") or "weixin"),
        "profileOverrides": tpl.get("profileOverrides") or {},
        "itemCount": len(items),
        "enabledCount": len(enabled_items),
        "withChecksCount": sum(1 for it in enabled_items if it.get("checks")),
        "hasCustomDocx": bool(tpl.get("hasCustomDocx")),
        "customDocxName": tpl.get("customDocxName") or "",
        "hasCustomXlsx": bool(tpl.get("hasCustomXlsx")),
        "customXlsxName": tpl.get("customXlsxName") or "",
        "createdAt": tpl.get("createdAt") or 0,
        "updatedAt": tpl.get("updatedAt") or 0,
    }


def list_templates() -> List[Dict[str, Any]]:
    with _LOCK:
        root = templates_dir()
        if not os.path.isdir(root):
            return []
        rows: List[Dict[str, Any]] = []
        for name in os.listdir(root):
            if not _TPL_ID_RE.match(name):
                continue
            jpath = os.path.join(root, name, META_FILENAME)
            if not os.path.isfile(jpath):
                continue
            try:
                with open(jpath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, dict):
                    continue
                data["id"] = name
                _sync_file_flags(data, name)
                rows.append(_summarize(data))
            except Exception:
                continue
        rows.sort(key=lambda r: (r.get("updatedAt") or 0, r.get("name") or ""), reverse=True)
        return rows


def get_template(tpl_id: str) -> Optional[Dict[str, Any]]:
    with _LOCK:
        try:
            jpath = _tpl_json_path(tpl_id)
        except ValueError:
            return None
        if not os.path.isfile(jpath):
            return None
        try:
            with open(jpath, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            return None
        if not isinstance(data, dict):
            return None
        data["id"] = _validate_id(tpl_id)
        raw_bp = str(data.get("basePlatform") or "").strip()
        data["basePlatform"] = raw_bp if is_custom_base_id(raw_bp) else normalize_base_platform(raw_bp)
        data["profileOverrides"] = _sanitize_profile_overrides(data.get("profileOverrides"))
        _sync_file_flags(data, data["id"])
        data.update(_summarize(data))
        return data


def template_stamp(tpl_id: str) -> tuple:
    try:
        jpath = _tpl_json_path(tpl_id)
        st = os.stat(jpath)
        return (jpath, st.st_mtime_ns, st.st_size)
    except (OSError, ValueError):
        return (str(tpl_id or ""), 0, 0)


def _decode_base64_blob(blob: str, max_bytes: int, label: str) -> bytes:
    import base64
    if not blob or not isinstance(blob, str):
        raise ValueError("%s 文件内容为空" % label)
    raw_b64 = blob.split(",", 1)[-1].strip()
    try:
        data = base64.b64decode(raw_b64, validate=False)
    except Exception as exc:
        raise ValueError("%s Base64 解码失败：%s" % (label, exc)) from exc
    if not data:
        raise ValueError("%s 文件内容为空" % label)
    if len(data) > max_bytes:
        raise ValueError("%s 超过大小上限（最大 %.0fMB）" % (label, max_bytes / 1048576.0))
    return data


def _validate_docx_bytes(data: bytes) -> None:
    if len(data) > MAX_DOCX_BYTES:
        raise ValueError("Word 模板超过 32MB 上限")
    try:
        docx.Document(io.BytesIO(data))
    except Exception as exc:
        raise ValueError("不是有效的 .docx Word 模板文件：%s" % exc) from exc


def _validate_xlsx_bytes(data: bytes) -> None:
    if len(data) > MAX_XLSX_BYTES:
        raise ValueError("Excel 模板超过 16MB 上限")
    try:
        wb = load_workbook(io.BytesIO(data), read_only=True)
        wb.close()
    except Exception as exc:
        raise ValueError("不是有效的 .xlsx Excel 模板文件：%s" % exc) from exc


def _inherit_lookup(existing_items: Optional[List[Dict[str, Any]]], base_platform: str):
    by_no: Dict[str, Dict[str, Any]] = {}
    by_title: Dict[str, Dict[str, Any]] = {}
    sources: List[Dict[str, Any]] = []
    if existing_items:
        sources.extend(it for it in existing_items if isinstance(it, dict))
    try:
        sources.extend(builtin_catalog(base_platform))
    except Exception:
        pass
    for src in sources:
        no = str(src.get("no") or "").strip()
        if no and no not in by_no:
            by_no[no] = src
        nt = _norm_title(str(src.get("title") or ""))
        if nt and nt not in by_title:
            by_title[nt] = src
    return by_no, by_title


def _apply_inherited(rec: Dict[str, Any], src: Optional[Dict[str, Any]]) -> bool:
    if not src:
        return False
    for k in ("category", "source", "mode", "capture", "topic",
              "checks", "lenient", "pass_note", "fail_note", "advice", "advice_pass"):
        val = src.get(k)
        if val not in (None, "", []):
            rec[k] = val
    if not rec.get("priority") and src.get("priority"):
        rec["priority"] = src["priority"]
    return bool(src.get("checks") or src.get("mode") == "manual")


def _iter_docx_blocks(doc_obj):
    for el in doc_obj.element.body.iterchildren():
        if el.tag == qn("w:p"):
            yield "p", Paragraph(el, doc_obj)
        elif el.tag == qn("w:tbl"):
            yield "t", Table(el, doc_obj)


def _docx_style_name(par: Paragraph) -> str:
    try:
        return (par.style.name or "") if par.style is not None else ""
    except Exception:
        return ""


def _docx_table_kv(tbl: Table) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for row in tbl.rows:
        cells = [c.text.strip() for c in row.cells]
        if len(cells) >= 2 and cells[0]:
            key = re.sub(r"[\s：:]+$", "", cells[0])
            out[key] = cells[1]
    return out


_REQ_KEYS = ("要求", "检测要求", "评估要求", "检测内容及要求")
_CLS_KEYS = ("分类", "检测分类")
_STD_KEYS = ("标准规范", "检测标准规范", "法规依据", "依据标准")


def extract_items_from_docx(
    data_or_path,
    *,
    base_platform: str = "weixin",
    existing_items: Optional[List[Dict[str, Any]]] = None,
    merge_rules: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """从 Word 模板提取检测项清单（编号 / 标题 / 章节 / 要求 / 分类 / 标准规范 / 优先级）。"""
    src = io.BytesIO(data_or_path) if isinstance(data_or_path, (bytes, bytearray)) else data_or_path
    doc_obj = docx.Document(src)
    blocks = list(_iter_docx_blocks(doc_obj))

    # 若存在「检测详情」章节，从该章节开始扫描（避免把前文的「1.1」目录/概述误当成检测项）
    start_idx = 0
    for i, (kind, blk) in enumerate(blocks):
        if kind == "p":
            st = _docx_style_name(blk).lower()
            t = blk.text.strip()
            if (st.startswith("heading") or st.startswith("标题")) and re.fullmatch(
                r"(?:[一二三四五六七八九十]+\s*[、.．]\s*)?检测详情", t
            ):
                start_idx = i + 1
                break

    by_no, by_title = _inherit_lookup(existing_items, base_platform) if merge_rules else ({}, {})
    cur_sec = ""
    cur_group = ""
    items: List[Dict[str, Any]] = []
    seen_nos = set()
    inherited = 0

    i = start_idx
    while i < len(blocks):
        kind, blk = blocks[i]
        if kind != "p":
            i += 1
            continue
        text = blk.text.strip()
        if not text:
            i += 1
            continue
        st = _docx_style_name(blk)
        st_low = st.lower()
        if st in ("Heading 3", "标题 3") or st_low == "heading 3":
            if re.match(r"^\d+\.\d+", text):
                cur_sec = text
                cur_group = ""
                i += 1
                continue
        if st in ("Heading 4", "标题 4") or st_low == "heading 4":
            if re.match(r"^\d+\.\d+\.\d+", text):
                cur_group = text
                i += 1
                continue

        m = _ITEM_NO_HEAD_RE.match(text)
        if not m:
            i += 1
            continue
        is_h5 = st in ("Heading 5", "标题 5") or st_low == "heading 5"
        # 查找紧随其后的检测项表格
        tbl_kv = None
        next_i = i + 1
        for j in range(i + 1, min(i + 4, len(blocks))):
            jk, jb = blocks[j]
            if jk == "t":
                kv = _docx_table_kv(jb)
                if any(k in kv for k in (_REQ_KEYS + _STD_KEYS)):
                    tbl_kv = kv
                    next_i = j + 1
                break
            if jb.text.strip():
                break

        if not is_h5 and tbl_kv is None:
            i += 1
            continue
        if tbl_kv is None:
            i += 1
            continue

        no = m.group(1)
        rest = m.group(2).strip()
        prio = ""
        pm = _TAIL_PRIO_RE.search(rest)
        if pm:
            prio = pm.group(1)
            rest = rest[:pm.start()].strip()
        cm = _TAIL_CONCL_RE.search(rest)
        if cm:
            rest = rest[:cm.start()].strip()
        # 去掉尾注后再检查一次优先级（兼容「（问题项）（符合）」顺序）
        if not prio:
            pm2 = _TAIL_PRIO_RE.search(rest)
            if pm2:
                prio = pm2.group(1)
                rest = rest[:pm2.start()].strip()
        if no in seen_nos:
            i = next_i
            continue
        seen_nos.add(no)

        req_txt = next((tbl_kv[k] for k in _REQ_KEYS if tbl_kv.get(k)), "")
        cls_txt = next((tbl_kv[k] for k in _CLS_KEYS if tbl_kv.get(k)), "")
        std_txt = next((tbl_kv[k] for k in _STD_KEYS if tbl_kv.get(k)), "")
        adv_txt = tbl_kv.get("整改建议", "")
        if adv_txt == "无":
            adv_txt = ""

        rec: Dict[str, Any] = {
            "no": no,
            "title": rest or no,
            "section": cur_sec,
            "group": cur_group,
            "requirement": req_txt,
            "classification": cls_txt,
            "standard": std_txt,
            "priority": prio or PRIO_ISSUE,
            "category": _guess_category(cur_sec, rest),
            "source": SRC_POLICY,
            "mode": "policy",
            "capture": False,
            "topic": [],
            "checks": [],
            "lenient": None,
            "pass_note": "",
            "fail_note": "",
            "advice": adv_txt,
            "advice_pass": "无",
            "enabled": True,
        }
        if merge_rules:
            src_hit = None
            nt = _norm_title(rest)
            cand = by_no.get(no)
            if cand and (not cand.get("title") or _norm_title(cand["title"]) == nt):
                src_hit = cand
            elif nt and nt in by_title:
                src_hit = by_title[nt]
            if _apply_inherited(rec, src_hit):
                inherited += 1
        items.append(_sanitize_item(rec, len(items)))
        i = next_i

    if not items:
        raise ValueError(
            "未从 Word 模板中识别到检测项。请确认包含形如「5.1.1.1 标题」的段落及紧随其后的「要求 / 分类 / 标准规范」表格。"
        )
    return items, {
        "total": len(items),
        "inheritedRules": inherited,
        "newItems": len(items) - inherited,
    }


def extract_items_from_xlsx(
    data_bytes: bytes,
    *,
    base_platform: str = "weixin",
    existing_items: Optional[List[Dict[str, Any]]] = None,
    merge_rules: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """从 Excel 清单导入检测项。"""
    wb = load_workbook(io.BytesIO(data_bytes), data_only=True)
    ws = wb.active
    col_aliases = {
        "no": ("编号", "检测编号", "规则编号", "序号", "条款编号"),
        "title": ("检测项", "检测内容", "标题", "检测项名称", "问题名称"),
        "section": ("章节", "所属章节", "评估类", "大类"),
        "group": ("子组", "分组", "评估层面"),
        "requirement": ("检测要求", "要求", "评估要求"),
        "classification": ("分类", "检测分类"),
        "standard": ("检测标准规范", "标准规范", "法规依据", "依据标准"),
        "priority": ("优先级", "整改优先级", "级别"),
        "category": ("问题类型", "归类", "问题归类"),
        "mode": ("判定模式", "模式"),
        "keywords": ("关键词", "判据关键词"),
        "advice": ("整改建议", "建议"),
    }
    header_row = -1
    col_map: Dict[str, int] = {}
    for r in range(1, min(6, ws.max_row + 1)):
        found: Dict[str, int] = {}
        for c in range(1, ws.max_column + 1):
            v = str(ws.cell(row=r, column=c).value or "").strip()
            if not v:
                continue
            for key, names in col_aliases.items():
                if key not in found and v in names:
                    found[key] = c
                    break
        if "title" in found and ("requirement" in found or "no" in found):
            header_row = r
            col_map = found
            break
    if header_row < 0:
        raise ValueError("未在 Excel 前 5 行找到表头（至少需包含「检测项/检测内容」与「编号」或「检测要求」列）")

    by_no, by_title = _inherit_lookup(existing_items, base_platform) if merge_rules else ({}, {})
    items: List[Dict[str, Any]] = []
    seen_nos = set()
    inherited = 0
    for r in range(header_row + 1, ws.max_row + 1):
        raw_title = str(ws.cell(row=r, column=col_map["title"]).value or "").strip()
        if not raw_title:
            continue
        raw_no = str(ws.cell(row=r, column=col_map["no"]).value or "").strip() if "no" in col_map else ""
        if not raw_no:
            m = _ITEM_NO_HEAD_RE.match(raw_title)
            if m:
                raw_no = m.group(1)
                raw_title = m.group(2).strip() or raw_no
            else:
                raw_no = "1.1.%d" % (len(items) + 1)
        if raw_no in seen_nos:
            continue
        seen_nos.add(raw_no)

        def _cell(k: str) -> str:
            cidx = col_map.get(k)
            return str(ws.cell(row=r, column=cidx).value or "").strip() if cidx else ""

        raw_cat = _cell("category").replace("问题", "")
        raw_mode = _cell("mode").lower()
        mode_val = raw_mode if raw_mode in VALID_MODES else ("manual" if "人工" in raw_mode else ("hybrid" if "实测" in raw_mode else "policy"))
        kw_raw = _cell("keywords")
        checks = []
        if kw_raw:
            kws = [x.strip() for x in re.split(r"[,，;；、\n]+", kw_raw) if x.strip()]
            if kws:
                checks = [{"type": "kw_any", "keywords": kws, "hint": "未提及" + raw_title}]

        rec: Dict[str, Any] = {
            "no": raw_no,
            "title": raw_title,
            "section": _cell("section"),
            "group": _cell("group"),
            "requirement": _cell("requirement"),
            "classification": _cell("classification"),
            "standard": _cell("standard"),
            "priority": _cell("priority") if _cell("priority") in VALID_PRIORITIES else PRIO_ISSUE,
            "category": raw_cat if raw_cat in VALID_CATEGORIES else _guess_category(_cell("section"), raw_title),
            "source": SRC_APP if mode_val == "manual" else (SRC_BOTH if mode_val == "hybrid" else SRC_POLICY),
            "mode": mode_val,
            "checks": checks,
            "advice": _cell("advice"),
            "enabled": True,
        }
        if merge_rules and not checks:
            nt = _norm_title(raw_title)
            src_hit = by_no.get(raw_no) or (by_title.get(nt) if nt else None)
            if _apply_inherited(rec, src_hit):
                inherited += 1
        items.append(_sanitize_item(rec, len(items)))

    if not items:
        raise ValueError("Excel 文件中未读取到有效检测项行")
    return items, {
        "total": len(items),
        "inheritedRules": inherited,
        "newItems": len(items) - inherited,
    }


def parse_imported_items(
    file_name: str,
    raw_bytes: bytes,
    *,
    base_platform: str = "weixin",
    existing_items: Optional[List[Dict[str, Any]]] = None,
    merge_rules: bool = True,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """按文件扩展名解析导入的检测项（.docx / .xlsx / .json）。"""
    ext = os.path.splitext(os.path.basename(file_name or ""))[1].lower()
    if ext == ".docx":
        return extract_items_from_docx(
            raw_bytes, base_platform=base_platform,
            existing_items=existing_items, merge_rules=merge_rules,
        )
    if ext == ".xlsx":
        return extract_items_from_xlsx(
            raw_bytes, base_platform=base_platform,
            existing_items=existing_items, merge_rules=merge_rules,
        )
    if ext == ".json":
        if len(raw_bytes) > MAX_JSON_BYTES:
            raise ValueError("JSON 规则包超过 16MB 上限")
        try:
            obj = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise ValueError("JSON 解析失败：%s" % exc) from exc
        if isinstance(obj, dict) and isinstance(obj.get("items"), list):
            items = _validate_items(obj["items"], require_nonempty=True)
            return items, {"total": len(items), "inheritedRules": 0, "newItems": len(items)}
        if isinstance(obj, list):
            items = _validate_items(obj, require_nonempty=True)
            return items, {"total": len(items), "inheritedRules": 0, "newItems": len(items)}
        if isinstance(obj, dict):
            # 兼容 overlay_*.json 格式：按编号合并到既有清单或内置平台清单
            base = list(existing_items) if existing_items else builtin_catalog(base_platform)
            merged_count = 0
            out = []
            for it in base:
                no = it["no"]
                ov = obj.get(no)
                if isinstance(ov, dict):
                    rec = dict(it)
                    for k in ("title", "requirement", "standard", "priority", "category",
                              "source", "mode", "capture", "topic", "checks", "lenient",
                              "pass_note", "fail_note", "advice", "advice_pass"):
                        if k in ov and ov[k] is not None:
                            rec[k] = ov[k]
                    out.append(_sanitize_item(rec, len(out)))
                    merged_count += 1
                else:
                    out.append(it)
            if merged_count == 0:
                raise ValueError("JSON 对象既不含 items 数组，也没有匹配当前清单编号的 overlay 规则")
            return out, {"total": len(out), "inheritedRules": merged_count, "newItems": 0}
        raise ValueError("不支持的 JSON 结构，请提供自定义模板导出的 JSON 或 overlay JSON")
    raise ValueError("不支持的导入格式 %s（支持 .docx / .xlsx / .json）" % (ext or "(无扩展名)"))


def save_template(payload: Dict[str, Any]) -> Dict[str, Any]:
    """新建或更新自定义模板。"""
    if not isinstance(payload, dict):
        raise ValueError("模板参数必须是对象")
    with _LOCK:
        _ensure_root()
        raw_id = str(payload.get("id") or "").strip()
        is_new = not raw_id
        now = _now_ms()

        if is_new:
            tpl_id = "ctpl_" + uuid.uuid4().hex[:10]
            base_plat = normalize_base_platform(payload.get("basePlatform"))
            name = _clean_text(payload.get("name"), max_len=80, keep_newline=False) or (
                platform_label(base_plat) + " 自定义模板"
            )
            desc = _clean_text(payload.get("description"), max_len=300)
            prof_ov = _sanitize_profile_overrides(payload.get("profileOverrides"))
            init_from = str(payload.get("initFrom") or "builtin").strip().lower()
            clone_id = str(payload.get("cloneFromId") or "").strip()

            clone_src = None
            if init_from == "clone" and clone_id:
                clone_src = get_template(clone_id)
                if clone_src is None:
                    raise ValueError("要复制的源模板不存在：%s" % clone_id)
                base_plat = normalize_base_platform(payload.get("basePlatform") or clone_src.get("basePlatform"))
                if "profileOverrides" not in payload:
                    prof_ov = dict(clone_src.get("profileOverrides") or {})

            if "items" in payload and payload.get("items") is not None:
                items = _validate_items(payload["items"], require_nonempty=True)
            elif clone_src is not None:
                items = _validate_items(clone_src.get("items") or [], require_nonempty=True)
            elif init_from == "empty":
                items = _starter_items()
            else:
                items = builtin_catalog(base_plat)

            tpl_dir = _tpl_dir(tpl_id)
            os.makedirs(tpl_dir, exist_ok=True)
            record: Dict[str, Any] = {
                "id": tpl_id,
                "name": name,
                "description": desc,
                "basePlatform": base_plat,
                "profileOverrides": prof_ov,
                "items": items,
                "hasCustomDocx": False,
                "customDocxName": "",
                "hasCustomXlsx": False,
                "customXlsxName": "",
                "createdAt": now,
                "updatedAt": now,
            }
            if clone_src is not None:
                src_dir = _tpl_dir(clone_id)
                for fname, flag_k, name_k in (
                    (DOCX_FILENAME, "hasCustomDocx", "customDocxName"),
                    (XLSX_FILENAME, "hasCustomXlsx", "customXlsxName"),
                ):
                    sp = os.path.join(src_dir, fname)
                    if os.path.isfile(sp):
                        shutil.copy2(sp, os.path.join(tpl_dir, fname))
                        record[flag_k] = True
                        record[name_k] = clone_src.get(name_k) or fname
            _write_atomic_json(os.path.join(tpl_dir, META_FILENAME), record)

            # 创建时允许一步上传 Word/Excel 模板文件
            if payload.get("docxBase64"):
                raw_d = _decode_base64_blob(str(payload["docxBase64"]), MAX_DOCX_BYTES, "Word 模板")
                upload_template_file(
                    tpl_id, "docx", str(payload.get("docxFileName") or DOCX_FILENAME),
                    raw_d, sync_items=bool(payload.get("syncItemsFromDocx")),
                )
            if payload.get("xlsxBase64"):
                raw_x = _decode_base64_blob(str(payload["xlsxBase64"]), MAX_XLSX_BYTES, "Excel 模板")
                upload_template_file(
                    tpl_id, "xlsx", str(payload.get("xlsxFileName") or XLSX_FILENAME), raw_x,
                )
            return get_template(tpl_id) or record

        # 更新已有模板
        tpl_id = _validate_id(raw_id)
        existing = get_template(tpl_id)
        if existing is None:
            raise FileNotFoundError("自定义模板不存在：%s" % tpl_id)
        if "name" in payload:
            nm = _clean_text(payload.get("name"), max_len=80, keep_newline=False)
            if not nm:
                raise ValueError("模板名称不能为空")
            existing["name"] = nm
        if "description" in payload:
            existing["description"] = _clean_text(payload.get("description"), max_len=300)
        if "basePlatform" in payload and payload.get("basePlatform"):
            existing["basePlatform"] = normalize_base_platform(payload.get("basePlatform"))
        if "profileOverrides" in payload:
            existing["profileOverrides"] = _sanitize_profile_overrides(payload.get("profileOverrides"))
        if "items" in payload and payload.get("items") is not None:
            existing["items"] = _validate_items(payload["items"], require_nonempty=True)
        existing["updatedAt"] = now
        _sync_file_flags(existing, tpl_id)
        _write_atomic_json(_tpl_json_path(tpl_id), existing)
        return get_template(tpl_id) or existing


def delete_template(tpl_id: str) -> bool:
    with _LOCK:
        try:
            d = _tpl_dir(tpl_id)
        except ValueError:
            return False
        if not os.path.isdir(d):
            return False
        shutil.rmtree(d, ignore_errors=False)
        return True


def upload_template_file(
    tpl_id: str,
    kind: str,
    file_name: str,
    raw_bytes: bytes,
    *,
    sync_items: bool = False,
    merge_rules: bool = True,
) -> Dict[str, Any]:
    """保存自定义 Word (.docx) 或 Excel (.xlsx) 模板文件到指定模板目录。"""
    k = str(kind or "").strip().lower()
    if k not in ("docx", "xlsx"):
        raise ValueError("文件类型仅支持 docx 或 xlsx")
    tid = _validate_id(tpl_id)
    with _LOCK:
        tpl = get_template(tid)
        if tpl is None:
            raise FileNotFoundError("自定义模板不存在：%s" % tid)
        d = _tpl_dir(tid)
        safe_fn = os.path.basename(str(file_name or "")).strip() or (DOCX_FILENAME if k == "docx" else XLSX_FILENAME)
        import_stats = None
        if k == "docx":
            _validate_docx_bytes(raw_bytes)
            _write_atomic_bytes(os.path.join(d, DOCX_FILENAME), raw_bytes)
            tpl["hasCustomDocx"] = True
            tpl["customDocxName"] = safe_fn[:120]
            if sync_items:
                items, import_stats = extract_items_from_docx(
                    raw_bytes,
                    base_platform=tpl["basePlatform"],
                    existing_items=tpl.get("items"),
                    merge_rules=merge_rules,
                )
                tpl["items"] = items
        else:
            _validate_xlsx_bytes(raw_bytes)
            _write_atomic_bytes(os.path.join(d, XLSX_FILENAME), raw_bytes)
            tpl["hasCustomXlsx"] = True
            tpl["customXlsxName"] = safe_fn[:120]
        tpl["updatedAt"] = _now_ms()
        _write_atomic_json(_tpl_json_path(tid), tpl)
        out = get_template(tid) or tpl
        if import_stats is not None:
            out["importStats"] = import_stats
        return out


def reset_template_file(tpl_id: str, kind: str) -> Dict[str, Any]:
    k = str(kind or "").strip().lower()
    if k not in ("docx", "xlsx"):
        raise ValueError("文件类型仅支持 docx 或 xlsx")
    tid = _validate_id(tpl_id)
    with _LOCK:
        tpl = get_template(tid)
        if tpl is None:
            raise FileNotFoundError("自定义模板不存在：%s" % tid)
        target = os.path.join(_tpl_dir(tid), DOCX_FILENAME if k == "docx" else XLSX_FILENAME)
        if os.path.isfile(target):
            os.remove(target)
        if k == "docx":
            tpl["hasCustomDocx"] = False
            tpl["customDocxName"] = ""
        else:
            tpl["hasCustomXlsx"] = False
            tpl["customXlsxName"] = ""
        tpl["updatedAt"] = _now_ms()
        _write_atomic_json(_tpl_json_path(tid), tpl)
        return get_template(tid) or tpl


def resolve_export_templates(platform: str, template_id: str = "") -> Dict[str, Any]:
    """解析导出报告应使用的 docx/xlsx 模板路径及 profileOverrides。"""
    from . import docx_writer
    tid = str(template_id or "").strip()
    if not tid:
        docx_p, xlsx_p = docx_writer.template_paths(platform)
        return {
            "docxPath": docx_p,
            "xlsxPath": xlsx_p,
            "profileOverrides": {},
            "isCustomTemplate": False,
            "isCustomDocx": False,
            "isCustomXlsx": False,
            "basePlatform": platform,
            "templateName": "",
        }
    tpl = get_template(tid)
    if tpl is None:
        raise ValueError("自定义模板不存在或已被删除：%s" % tid)
    base_plat = normalize_base_platform(tpl.get("basePlatform") or platform)
    default_docx, default_xlsx = docx_writer.template_paths(base_plat)
    d = _tpl_dir(tid)
    custom_docx = os.path.join(d, DOCX_FILENAME)
    custom_xlsx = os.path.join(d, XLSX_FILENAME)
    is_c_docx = os.path.isfile(custom_docx)
    is_c_xlsx = os.path.isfile(custom_xlsx)
    return {
        "docxPath": custom_docx if is_c_docx else default_docx,
        "xlsxPath": custom_xlsx if is_c_xlsx else default_xlsx,
        "profileOverrides": tpl.get("profileOverrides") or {},
        "isCustomTemplate": True,
        "isCustomDocx": is_c_docx,
        "isCustomXlsx": is_c_xlsx,
        "basePlatform": base_plat,
        "templateName": tpl.get("name") or "",
    }


def resolve_download_file(tpl_id: str = "", platform: str = "", kind: str = "docx") -> Tuple[str, str]:
    """安全解析供下载的模板文件路径，返回 (abs_path, download_filename)。"""
    from . import docx_writer
    k = str(kind or "").strip().lower()
    if k not in ("docx", "xlsx"):
        raise ValueError("下载类型仅支持 docx / xlsx / json")
    if tpl_id:
        tpl = get_template(tpl_id)
        if tpl is None:
            raise FileNotFoundError("自定义模板不存在：%s" % tpl_id)
        info = resolve_export_templates(tpl["basePlatform"], tpl_id)
        path = info["docxPath"] if k == "docx" else info["xlsxPath"]
        is_custom = info["isCustomDocx"] if k == "docx" else info["isCustomXlsx"]
        if is_custom:
            fn = tpl.get("customDocxName" if k == "docx" else "customXlsxName") or os.path.basename(path)
        else:
            fn = os.path.basename(path)
        allowed_roots = [
            os.path.realpath(_ensure_root()),
            os.path.realpath(docx_writer._TPL_DIR),  # noqa: SLF001
        ]
    else:
        plat = normalize_base_platform(platform or "weixin")
        docx_p, xlsx_p = docx_writer.template_paths(plat)
        path = docx_p if k == "docx" else xlsx_p
        fn = os.path.basename(path)
        allowed_roots = [os.path.realpath(docx_writer._TPL_DIR)]  # noqa: SLF001
    real = os.path.realpath(path)
    if not any(real.startswith(r + os.sep) for r in allowed_roots):
        raise PermissionError("拒绝访问模板目录外的文件")
    if not os.path.isfile(real):
        raise FileNotFoundError("模板文件不存在：%s" % fn)
    return real, fn


__all__ = [
    "templates_dir",
    "is_custom_base_id",
    "platform_label",
    "list_bases",
    "get_base",
    "save_base",
    "delete_base",
    "normalize_base_platform",
    "builtin_catalog",
    "list_builtins",
    "list_templates",
    "get_template",
    "template_stamp",
    "save_template",
    "delete_template",
    "upload_template_file",
    "reset_template_file",
    "parse_imported_items",
    "extract_items_from_docx",
    "extract_items_from_xlsx",
    "resolve_export_templates",
    "resolve_download_file",
]
