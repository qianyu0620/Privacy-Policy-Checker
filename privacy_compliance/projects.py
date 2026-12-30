# -*- coding: utf-8 -*-
"""项目库：把每一次检测当成一个可恢复的项目，自动落盘、随时回来接着做。

为什么要它
----------
用户原话：「给工具里面可以输入内容后随时自动保存进度的功能，而不是不小心退出页面/
关闭工具就找不回来了，然后列个项目栏去可以回顾历史创建的任务和进度」。

设计要点
--------
- **不进浏览器 localStorage**：localStorage 换浏览器/清缓存就没了，而且体积上限 5MB
  （97 行结论 + 政策全文轻松超）。落盘到 `~/.privacy-compliance/projects/`。
- **一次写入 = 一个 JSON 文件**，文件名用项目 id，避免并发写同一个大文件。
- **原子写**：先写 `.tmp` 再 `os.replace`，断电也不会留下半截 JSON。
- **每项目只存必要状态**：政策原文 / 元信息 / 判定标准 / 覆盖项 / 导出记录。
  分析结果 `rows` 不落盘（可由政策重新算出来），只存用户手改的 `overrides`，
  这样单个项目文件在几百 KB 量级，恢复时再重算一次即可。
- **自动清理**：只保留最近 `MAX_PROJECTS` 个，超出按 `updatedAt` 淘汰。
"""
import datetime
import json
import math
import os
import re
import threading
import time
import uuid
from typing import Dict, List, Optional

DIR = os.environ.get("PRIVACY_PROJECT_DIR") or os.path.join(
    os.path.expanduser("~"), ".privacy-compliance", "projects")
MAX_PROJECTS = 200
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,40}$")
_STORE_LOCK = threading.RLock()

# 项目里允许持久化的字段（白名单，防止将来误把 apiKey 之类写进去）
FIELDS = ("id", "name", "platform", "templateId", "standard", "productName", "info",
          "serviceType", "sdkUrl", "sdkText", "betaWxid",
          "policyText", "policyName", "policySummary", "policyHyperlinks", "overrides",
          "exported", "stats", "createdAt", "updatedAt", "aiUsed",
          "groupDate", "folder")


def _now():
    return int(time.time() * 1000)


def _ensure_dir():
    os.makedirs(DIR, exist_ok=True)


def _path(pid: str) -> str:
    if not isinstance(pid, str) or not _ID_RE.match(pid.strip()):
        raise ValueError("非法项目 id")
    return os.path.join(DIR, pid.strip() + ".json")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


def _catalog_group(plat) -> str:
    p = str(plat or "").strip().lower()
    if p in ("app", "android"):
        return "app"
    return p


def _finite_ts(val) -> float:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        return float(val)
    return 0.0


def _opt_str_field(val) -> str:
    return val if isinstance(val, str) else ""


_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _normalize_group_date(val) -> str:
    if val is None or val == "":
        return ""
    if not isinstance(val, str):
        raise ValueError("非法日期格式，需为 YYYY-MM-DD")
    s = val.strip()
    if not s:
        return ""
    if not _DATE_RE.match(s):
        raise ValueError("非法日期格式，需为 YYYY-MM-DD")
    try:
        datetime.date.fromisoformat(s)
    except ValueError:
        raise ValueError("非法日期格式，需为 YYYY-MM-DD")
    return s


def _normalize_folder(val) -> str:
    if val is None or val == "":
        return ""
    if not isinstance(val, str):
        raise ValueError("分组名称必须是字符串")
    cleaned = "".join(" " if (ord(c) < 32 or ord(c) == 127) else c for c in val)
    s = re.sub(r"\s+", " ", cleaned).strip()
    if len(s) > 40:
        raise ValueError("分组名称过长（最多 40 字）")
    return s


def _write_atomic(path: str, payload: str):
    tmp = "%s.%d.%s.tmp" % (path, os.getpid(), uuid.uuid4().hex[:8])
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def save(project: Dict) -> Dict:
    """整存一个项目，返回补好 id/时间戳的副本。"""
    with _STORE_LOCK:
        _ensure_dir()
        if not isinstance(project, dict):
            raise ValueError("项目数据必须是对象")
        rec = {k: project.get(k) for k in FIELDS if k in project}
        if "groupDate" in rec:
            rec["groupDate"] = _normalize_group_date(rec.get("groupDate"))
        if "folder" in rec:
            rec["folder"] = _normalize_folder(rec.get("folder"))
        ov_raw = rec.get("overrides")
        if ov_raw is not None and not isinstance(ov_raw, dict):
            raise ValueError("overrides 必须是对象")
        if isinstance(ov_raw, dict):
            for ok, ov in ov_raw.items():
                if ov is not None and not isinstance(ov, dict):
                    raise ValueError("overrides 条目 %s 必须是对象" % ok)
        from .images import validate_images
        validate_images(list((ov_raw or {}).values()))
        raw_id = rec.get("id")
        if raw_id is None or (isinstance(raw_id, str) and not raw_id.strip()):
            pid = new_id()
        elif isinstance(raw_id, str):
            pid = raw_id.strip()
        else:
            raise ValueError("非法项目 id")
        if not _ID_RE.match(pid):
            raise ValueError("非法项目 id")
        rec["id"] = pid
        now = _now()
        rec["createdAt"] = rec.get("createdAt") or now
        rec["updatedAt"] = now
        _write_atomic(_path(pid), json.dumps(rec, ensure_ascii=False))
        _prune()
        return rec


def patch(pid: str, changes: Dict) -> Dict:
    """局部更新（自动保存走这条，前端每次只发改动的字段）。"""
    with _STORE_LOCK:
        if not isinstance(pid, str):
            raise ValueError("非法项目 id")
        pid = pid.strip()
        rec = load(pid)
        if rec is None:
            rec = {"id": pid}
            rec["createdAt"] = _now()
        changes = changes if isinstance(changes, dict) else {}
        new_plat = changes.get("platform")
        plat_changed = bool(
            isinstance(new_plat, str) and new_plat.strip()
            and rec.get("platform")
            and _catalog_group(new_plat) != _catalog_group(rec.get("platform"))
        )
        new_tpl = changes.get("templateId")
        tpl_changed = bool(
            "templateId" in changes
            and str(new_tpl or "").strip() != str(rec.get("templateId") or "").strip()
        )
        replace_overrides = bool(changes.get("replaceOverrides"))
        if (plat_changed or tpl_changed) and "overrides" not in changes:
            rec["overrides"] = {}
        for k, v in changes.items():
            if k not in FIELDS or k in ("id", "createdAt"):
                continue
            if k == "overrides" and isinstance(v, dict):
                if plat_changed or tpl_changed or len(v) == 0 or replace_overrides:
                    rec[k] = {ok: ov for ok, ov in v.items() if ov is not None}
                else:
                    merged = dict(rec.get("overrides") or {})
                    for ok, ov in v.items():
                        if ov is None:
                            merged.pop(ok, None)
                        else:
                            merged[ok] = ov
                    rec[k] = merged
            else:
                rec[k] = v
        return save(rec)


def load(pid: str) -> Optional[Dict]:
    try:
        p = _path(pid)
    except ValueError:
        return None
    if not os.path.exists(p):
        return None
    try:
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def delete(pid: str) -> bool:
    with _STORE_LOCK:
        try:
            p = _path(pid)
        except ValueError:
            return False
        if os.path.exists(p):
            os.remove(p)
            return True
        return False


def batch_delete(pids: List[str]) -> Dict:
    """批量删除多个项目，返回删除/未找到/非法 id 统计。"""
    with _STORE_LOCK:
        _ensure_dir()
        deleted: List[str] = []
        not_found: List[str] = []
        failed: List[str] = []
        seen = set()
        for raw in (pids or []):
            key = raw.strip() if isinstance(raw, str) else repr(raw)
            if key in seen:
                continue
            seen.add(key)
            if not isinstance(raw, str):
                failed.append(key)
                continue
            pid = raw.strip()
            try:
                p = _path(pid)
            except ValueError:
                failed.append(pid)
                continue
            if os.path.exists(p):
                os.remove(p)
                deleted.append(pid)
            else:
                not_found.append(pid)
        return {
            "deleted": deleted,
            "notFound": not_found,
            "failed": failed,
            "count": len(deleted),
        }


def batch_move(
    pids: List[str],
    *,
    group_date: Optional[str] = None,
    folder: Optional[str] = None,
) -> Dict:
    """批量移动项目到指定日期大类或分组标签，不修改 createdAt/updatedAt。"""
    if group_date is None and folder is None:
        raise ValueError("请至少指定目标日期或目标分组")
    norm_date = _normalize_group_date(group_date) if group_date is not None else None
    norm_folder = _normalize_folder(folder) if folder is not None else None
    with _STORE_LOCK:
        _ensure_dir()
        moved: List[str] = []
        not_found: List[str] = []
        failed: List[str] = []
        seen = set()
        for raw in (pids or []):
            key = raw.strip() if isinstance(raw, str) else repr(raw)
            if key in seen:
                continue
            seen.add(key)
            if not isinstance(raw, str):
                failed.append(key)
                continue
            pid = raw.strip()
            try:
                p = _path(pid)
            except ValueError:
                failed.append(pid)
                continue
            if not os.path.exists(p):
                not_found.append(pid)
                continue
            try:
                with open(p, encoding="utf-8") as f:
                    rec = json.load(f)
                if not isinstance(rec, dict):
                    failed.append(pid)
                    continue
                if norm_date is not None:
                    rec["groupDate"] = norm_date
                if norm_folder is not None:
                    rec["folder"] = norm_folder
                _write_atomic(p, json.dumps(rec, ensure_ascii=False))
                moved.append(pid)
            except Exception:
                failed.append(pid)
        return {
            "moved": moved,
            "notFound": not_found,
            "failed": failed,
            "count": len(moved),
            "groupDate": norm_date,
            "folder": norm_folder,
        }


def list_projects(limit: int = 200) -> List[Dict]:
    """项目栏数据：按最近更新倒序，只回列表需要的字段（不回政策全文）。"""
    _ensure_dir()
    out = []
    for fn in os.listdir(DIR):
        if not fn.endswith(".json"):
            continue
        try:
            with open(os.path.join(DIR, fn), encoding="utf-8") as f:
                rec = json.load(f)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        st = rec.get("stats") if isinstance(rec.get("stats"), dict) else {}
        ov = rec.get("overrides") if isinstance(rec.get("overrides"), dict) else {}
        pt = rec.get("policyText")
        out.append({
            "id": rec.get("id") if isinstance(rec.get("id"), str) else "",
            "name": _opt_str_field(rec.get("name")),
            "platform": _opt_str_field(rec.get("platform")),
            "templateId": _opt_str_field(rec.get("templateId")),
            "standard": _opt_str_field(rec.get("standard")) or "strict",
            "productName": _opt_str_field(rec.get("productName")),
            "policyName": _opt_str_field(rec.get("policyName")),
            "policyChars": len(pt) if isinstance(pt, str) else 0,
            "overrides": len(ov),
            "stats": {k: st.get(k) for k in ("total", "conform", "nonconform", "pending", "na", "issue", "suggest")},
            "exported": bool(rec.get("exported")),
            "aiUsed": bool(rec.get("aiUsed")),
            "groupDate": _opt_str_field(rec.get("groupDate")),
            "folder": _opt_str_field(rec.get("folder")),
            "createdAt": _finite_ts(rec.get("createdAt")),
            "updatedAt": _finite_ts(rec.get("updatedAt")),
        })
    out.sort(key=lambda r: _finite_ts(r.get("updatedAt")), reverse=True)
    return out[:limit]


def _prune():
    """超出上限时按 updatedAt 淘汰最旧的（损坏文件优先淘汰）。"""
    with _STORE_LOCK:
        files = [fn for fn in os.listdir(DIR) if fn.endswith(".json")]
        if len(files) <= MAX_PROJECTS:
            return
        scored = []
        for fn in files:
            p = os.path.join(DIR, fn)
            ts = -1
            try:
                with open(p, encoding="utf-8") as f:
                    rec = json.load(f)
                if isinstance(rec, dict) and isinstance(rec.get("updatedAt"), (int, float)) and not isinstance(rec.get("updatedAt"), bool) and math.isfinite(rec.get("updatedAt")):
                    ts = rec["updatedAt"]
                elif isinstance(rec, dict):
                    ts = os.path.getmtime(p)
            except Exception:
                ts = -1
            scored.append((ts, p))
        scored.sort(key=lambda x: x[0])
        for _mt, p in scored[: max(0, len(scored) - MAX_PROJECTS)]:
            try:
                os.remove(p)
            except OSError:
                pass
