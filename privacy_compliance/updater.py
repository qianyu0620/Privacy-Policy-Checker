# -*- coding: utf-8 -*-
"""GitHub 仓库新版本自动检查（纯标准库，只读匿名 GET，带本地缓存）。

设计约束：
  * 严格白名单：仅允许访问 api.github.com 与 raw.githubusercontent.com 的固定 HTTPS 路径，
    不接受外部传入 URL，不发送任何用户隐私政策、项目或 API Key 数据；
  * 离线友好：无网、超时或触发限流时一律平滑返回 ok=True, checked=False, hasUpdate=False，
    绝不抛出未捕获异常或影响主流程启动；
  * 本地缓存：默认缓存 6 小时至 ~/.privacy-compliance/update_cache.json（随 PRIVACY_STATE_DIR 切换）；
    设置环境变量 PRIVACY_DISABLE_UPDATE_CHECK=1 可禁用自动检查（手动 force=True 仍可执行）。
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_REPO = "qianyu0620/Privacy-Policy-Checker"
CACHE_TTL_SEC = 6 * 3600
_MAX_RESP_BYTES = 512 * 1024
_ALLOWED_HOSTS = frozenset({"api.github.com", "raw.githubusercontent.com"})
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_VER_RE = re.compile(r"^[vV]?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_CACHE_LOCK = threading.Lock()

STATE_DIR = os.environ.get("PRIVACY_STATE_DIR") or os.path.join(
    os.path.expanduser("~"), ".privacy-compliance")
CACHE_FILE = os.path.join(STATE_DIR, "update_cache.json")
_DEFAULT_CACHE_FILE = CACHE_FILE


def _cache_path() -> Tuple[str, str]:
    if CACHE_FILE != _DEFAULT_CACHE_FILE:
        return os.path.dirname(CACHE_FILE) or ".", CACHE_FILE
    env_dir = os.environ.get("PRIVACY_STATE_DIR")
    if env_dir:
        return env_dir, os.path.join(env_dir, "update_cache.json")
    return STATE_DIR, CACHE_FILE


def _extract_repo(raw_url: str) -> str:
    s = str(raw_url or "").strip()
    if not s:
        return DEFAULT_REPO
    s = re.sub(r"^git\+", "", s)
    s = re.sub(r"\.git$", "", s)
    m = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", s)
    cand = m.group(1) if m else s
    cand = cand.strip("/")
    if _REPO_RE.match(cand) and ".." not in cand:
        return cand
    return DEFAULT_REPO


def _read_package_meta(root: Optional[str] = None) -> Tuple[str, str]:
    base = root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pkg_path = os.path.join(base, "package.json")
    version = "0.0.0"
    repo = DEFAULT_REPO
    try:
        with open(pkg_path, encoding="utf-8") as f:
            pkg = json.load(f)
        if isinstance(pkg, dict):
            if isinstance(pkg.get("version"), str) and pkg["version"].strip():
                version = pkg["version"].strip()
            repo_field = pkg.get("repository")
            if isinstance(repo_field, dict):
                repo = _extract_repo(repo_field.get("url") or "")
            elif isinstance(repo_field, str):
                repo = _extract_repo(repo_field)
    except Exception:
        pass
    return version, repo


def parse_version(raw: str) -> Optional[Tuple[Tuple[int, int, int], Tuple[Tuple[int, Any], ...]]]:
    """解析 SemVer 字符串为可比较元组；非法版本返回 None。"""
    s = str(raw or "").strip()
    m = _VER_RE.match(s)
    if not m:
        return None
    core = (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0))
    pre_raw = m.group(4) or ""
    if not pre_raw:
        return core, ()
    parts: List[Tuple[int, Any]] = []
    for tok in pre_raw.split("."):
        if not tok:
            continue
        if tok.isdigit():
            # SemVer 2.0：数字标识优先级低于字符标识
            parts.append((0, int(tok)))
        else:
            parts.append((1, tok.lower()))
    return core, tuple(parts)


def compare_versions(current: str, latest: str) -> int:
    """比较版本号：current < latest 返回 -1，相等或不可解析返回 0，大于返回 1。"""
    pc = parse_version(current)
    pl = parse_version(latest)
    if pc is None or pl is None:
        return 0
    core_c, pre_c = pc
    core_l, pre_l = pl
    if core_c != core_l:
        return -1 if core_c < core_l else 1
    if not pre_c and not pre_l:
        return 0
    # 正式版高于同主次补丁号的预发布版
    if not pre_c:
        return 1
    if not pre_l:
        return -1
    for a, b in zip(pre_c, pre_l):
        if a != b:
            return -1 if a < b else 1
    if len(pre_c) != len(pre_l):
        return -1 if len(pre_c) < len(pre_l) else 1
    return 0


def _validate_github_url(url: str) -> None:
    parsed = urllib.parse.urlparse(str(url or ""))
    if parsed.scheme != "https":
        raise ValueError("仅允许 HTTPS GitHub 地址")
    host = (parsed.hostname or "").lower()
    if host not in _ALLOWED_HOSTS:
        raise ValueError("不允许的主机：%s" % (host or "?"))


class _StrictGitHubRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_github_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get_json(url: str, timeout: int = 6, user_agent: str = "Privacy-Policy-Checker") -> Any:
    _validate_github_url(url)
    opener = urllib.request.build_opener(_StrictGitHubRedirectHandler())
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": user_agent,
        },
        method="GET",
    )
    with opener.open(req, timeout=max(1, min(30, int(timeout)))) as resp:
        raw = resp.read(_MAX_RESP_BYTES + 1)
    if len(raw) > _MAX_RESP_BYTES:
        raise ValueError("响应体积超出上限")
    return json.loads(raw.decode("utf-8"))


def _trim_notes(body: Any, limit: int = 240) -> str:
    txt = str(body or "").replace("\r\n", "\n").strip()
    lines = [ln.strip() for ln in txt.split("\n") if ln.strip()]
    joined = " · ".join(lines[:4])
    if len(joined) > limit:
        joined = joined[: limit - 1].rstrip() + "…"
    return joined


def _safe_release_url(url: Any, fallback: str) -> str:
    s = str(url or "").strip()
    try:
        p = urllib.parse.urlparse(s)
        if p.scheme == "https" and (p.hostname or "").lower() == "github.com":
            return s
    except Exception:
        pass
    return fallback


def _fetch_latest_from_github(repo: str, current_version: str, timeout: int = 6) -> Dict[str, Any]:
    if not _REPO_RE.match(repo) or ".." in repo:
        raise ValueError("非法仓库标识")
    ua = "Privacy-Policy-Checker/%s" % (current_version or "0.0.0")
    fallback_url = "https://github.com/%s/releases" % repo

    # Tier 1: releases/latest
    try:
        rel = _http_get_json("https://api.github.com/repos/%s/releases/latest" % repo, timeout, ua)
        if isinstance(rel, dict) and rel.get("tag_name"):
            tag = str(rel.get("tag_name")).strip()
            return {
                "latestVersion": tag.lstrip("vV"),
                "releaseName": str(rel.get("name") or tag).strip(),
                "releaseNotes": _trim_notes(rel.get("body")),
                "releaseUrl": _safe_release_url(rel.get("html_url"), fallback_url),
                "publishedAt": str(rel.get("published_at") or "").strip(),
                "source": "release",
            }
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            # Tier 2: pre-releases -> tags
            try:
                rels = _http_get_json("https://api.github.com/repos/%s/releases?per_page=1" % repo, timeout, ua)
                if isinstance(rels, list) and rels and isinstance(rels[0], dict) and rels[0].get("tag_name"):
                    r0 = rels[0]
                    tag = str(r0.get("tag_name")).strip()
                    return {
                        "latestVersion": tag.lstrip("vV"),
                        "releaseName": str(r0.get("name") or tag).strip(),
                        "releaseNotes": _trim_notes(r0.get("body")),
                        "releaseUrl": _safe_release_url(r0.get("html_url"), fallback_url),
                        "publishedAt": str(r0.get("published_at") or "").strip(),
                        "source": "prerelease",
                    }
            except urllib.error.HTTPError as exc2:
                if exc2.code not in (403, 404, 429):
                    raise
            try:
                tags = _http_get_json("https://api.github.com/repos/%s/tags?per_page=5" % repo, timeout, ua)
                if isinstance(tags, list):
                    best = ""
                    for item in tags:
                        name = str(item.get("name") or "").strip() if isinstance(item, dict) else ""
                        if parse_version(name) is None:
                            continue
                        if not best or compare_versions(best, name) < 0:
                            best = name
                    if best:
                        return {
                            "latestVersion": best.lstrip("vV"),
                            "releaseName": best,
                            "releaseNotes": "",
                            "releaseUrl": "https://github.com/%s/tags" % repo,
                            "publishedAt": "",
                            "source": "tag",
                        }
            except urllib.error.HTTPError as exc3:
                if exc3.code not in (403, 404, 429):
                    raise
        elif exc.code not in (403, 429):
            raise

    # Tier 3: raw package.json fallback（无 release/tag 或 API 限流）
    pkg = _http_get_json("https://raw.githubusercontent.com/%s/main/package.json" % repo, timeout, ua)
    if isinstance(pkg, dict) and isinstance(pkg.get("version"), str) and pkg["version"].strip():
        ver = pkg["version"].strip()
        return {
            "latestVersion": ver.lstrip("vV"),
            "releaseName": "v" + ver.lstrip("vV"),
            "releaseNotes": "",
            "releaseUrl": "https://github.com/%s" % repo,
            "publishedAt": "",
            "source": "package_json",
        }
    raise ValueError("未能从 GitHub 解析有效版本号")


def _read_cache() -> Optional[Dict[str, Any]]:
    _d, fp = _cache_path()
    try:
        with open(fp, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _write_cache(data: Dict[str, Any]) -> None:
    d, fp = _cache_path()
    with _CACHE_LOCK:
        os.makedirs(d, exist_ok=True)
        tmp = "%s.%d.%s.tmp" % (fp, os.getpid(), uuid.uuid4().hex[:8])
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, fp)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass


def check_update(
    force: bool = False,
    *,
    root: Optional[str] = None,
    timeout: int = 6,
) -> Dict[str, Any]:
    """检查 GitHub 仓库是否有新版本。永不抛网络异常，离线时平滑降级。"""
    cur_ver, repo = _read_package_meta(root)
    fallback_url = "https://github.com/%s/releases" % repo

    if os.environ.get("PRIVACY_DISABLE_UPDATE_CHECK") == "1" and not force:
        return {
            "ok": True,
            "checked": False,
            "disabled": True,
            "cached": False,
            "hasUpdate": False,
            "currentVersion": cur_ver,
            "latestVersion": "",
            "releaseUrl": fallback_url,
            "repo": repo,
            "error": "",
        }

    now = time.time()
    if not force:
        cached = _read_cache()
        if (
            cached
            and cached.get("repo") == repo
            and isinstance(cached.get("checkedAt"), (int, float))
            and 0 <= (now - float(cached["checkedAt"])) < CACHE_TTL_SEC
            and cached.get("latestVersion")
        ):
            latest = str(cached["latestVersion"]).strip()
            has_upd = compare_versions(cur_ver, latest) < 0
            return {
                "ok": True,
                "checked": True,
                "cached": True,
                "hasUpdate": has_upd,
                "currentVersion": cur_ver,
                "latestVersion": latest,
                "releaseName": str(cached.get("releaseName") or ""),
                "releaseNotes": str(cached.get("releaseNotes") or ""),
                "releaseUrl": _safe_release_url(cached.get("releaseUrl"), fallback_url),
                "publishedAt": str(cached.get("publishedAt") or ""),
                "repo": repo,
                "source": str(cached.get("source") or "cache"),
                "checkedAt": int(cached["checkedAt"]),
                "error": "",
            }

    try:
        info = _fetch_latest_from_github(repo, cur_ver, timeout=timeout)
        latest = str(info["latestVersion"]).strip()
        checked_at = int(now)
        res = {
            "ok": True,
            "checked": True,
            "cached": False,
            "hasUpdate": compare_versions(cur_ver, latest) < 0,
            "currentVersion": cur_ver,
            "latestVersion": latest,
            "releaseName": str(info.get("releaseName") or ""),
            "releaseNotes": str(info.get("releaseNotes") or ""),
            "releaseUrl": _safe_release_url(info.get("releaseUrl"), fallback_url),
            "publishedAt": str(info.get("publishedAt") or ""),
            "repo": repo,
            "source": str(info.get("source") or "release"),
            "checkedAt": checked_at,
            "error": "",
        }
        try:
            _write_cache(res)
        except Exception:
            pass
        return res
    except Exception as exc:
        return {
            "ok": True,
            "checked": False,
            "cached": False,
            "hasUpdate": False,
            "currentVersion": cur_ver,
            "latestVersion": "",
            "releaseName": "",
            "releaseNotes": "",
            "releaseUrl": fallback_url,
            "publishedAt": "",
            "repo": repo,
            "source": "",
            "checkedAt": int(now),
            "error": str(exc)[:180],
        }


__all__ = ["parse_version", "compare_versions", "check_update", "DEFAULT_REPO", "CACHE_TTL_SEC"]
