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
import json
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
FIELDS = ("id", "name", "platform", "standard", "productName", "info",
          "serviceType", "sdkText",
          "policyText", "policyName", "policySummary", "policyHyperlinks", "overrides",
          "exported", "stats", "createdAt", "updatedAt", "aiUsed")


def _now():
    return int(time.time() * 1000)


def _ensure_dir():
    os.makedirs(DIR, exist_ok=True)


def _path(pid: str) -> str:
    if not _ID_RE.match(pid or ""):
        raise ValueError("非法项目 id")
    return os.path.join(DIR, pid + ".json")


def new_id() -> str:
    return uuid.uuid4().hex[:12]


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
        rec = {k: project.get(k) for k in FIELDS if k in project}
        from .images import validate_images
        validate_images(list((rec.get('overrides') or {}).values()))
        pid = rec.get("id") or new_id()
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
        rec = load(pid)
        if rec is None:
            rec = {"id": pid}
            rec["createdAt"] = _now()
        changes = changes or {}
        plat_changed = bool(
            "platform" in changes and rec.get("platform") and changes["platform"] != rec.get("platform")
        )
        replace_overrides = bool(changes.get("replaceOverrides"))
        if plat_changed and "overrides" not in changes:
            rec["overrides"] = {}
        for k, v in changes.items():
            if k not in FIELDS or k in ("id", "createdAt"):
                continue
            # overrides：切换平台 / 传空对象 / 显式 replaceOverrides 时整表替换，防止旧平台覆盖项僵尸复活；
            # 同平台下的局部更新仍按编号合并。
            if k == "overrides" and isinstance(v, dict):
                if plat_changed or len(v) == 0 or replace_overrides:
                    rec[k] = dict(v)
                else:
                    merged = dict(rec.get("overrides") or {})
                    merged.update(v)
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
            return json.load(f)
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


def list_projects(limit: int = 100) -> List[Dict]:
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
        st = rec.get("stats") or {}
        out.append({
            "id": rec.get("id"),
            "name": rec.get("name") or "",
            "platform": rec.get("platform") or "",
            "standard": rec.get("standard") or "strict",
            "productName": rec.get("productName") or "",
            "policyName": rec.get("policyName") or "",
            "policyChars": len(rec.get("policyText") or ""),
            "overrides": len(rec.get("overrides") or {}),
            "stats": {k: st.get(k) for k in ("total", "conform", "nonconform", "pending", "na", "issue", "suggest")},
            "exported": bool(rec.get("exported")),
            "aiUsed": bool(rec.get("aiUsed")),
            "createdAt": rec.get("createdAt") or 0,
            "updatedAt": rec.get("updatedAt") or 0,
        })
    out.sort(key=lambda r: r["updatedAt"], reverse=True)
    return out[:limit]


def _prune():
    """超出上限时按 updatedAt 淘汰最旧的。"""
    with _STORE_LOCK:
        files = [fn for fn in os.listdir(DIR) if fn.endswith(".json")]
        if len(files) <= MAX_PROJECTS:
            return
        scored = []
        for fn in files:
            p = os.path.join(DIR, fn)
            try:
                scored.append((os.path.getmtime(p), p))
            except OSError:
                pass
        scored.sort()
        for _mt, p in scored[: max(0, len(scored) - MAX_PROJECTS)]:
            try:
                os.remove(p)
            except OSError:
                pass
