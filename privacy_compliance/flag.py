"""Beta 包解析的开关存储。

开关要能在**不重启插件**的情况下生效，所以状态放磁盘而不是放插件进程的内存里：
  - DSH 插件与本地 Web 服务是两个独立进程，内存变量各存一份，用户在面板里
    切了开关、另一侧看到的还是旧值；
  - 路由若按开关状态条件注册，切完开关必须重启才生效（这正是原来的毛病）。

因此这里只做一件事：把布尔状态落到 ~/.privacy-compliance/beta.json，
读取时永远现读磁盘、不缓存。判定入口 is_enabled() 被 api 路由每次请求调用。

优先级（从高到低）：
  1. 磁盘状态文件（用户在前台的显式开关）
  2. 环境变量 BETA_PACKAGE_ANALYSIS_ENABLED（部署层面的强制/兜底）
  3. 默认关闭

磁盘写坏了（手改 JSON、写了一半）不抛异常，退回下一优先级并在返回值里
带 degraded 标记，避免一个坏文件让整个 Beta 功能起不来。
"""
from __future__ import annotations

import json
import os
import threading
import uuid

STATE_DIR = os.environ.get("PRIVACY_STATE_DIR") or os.path.join(
    os.path.expanduser("~"), ".privacy-compliance")
STATE_FILE = os.path.join(STATE_DIR, "beta.json")
_DEFAULT_STATE_FILE = STATE_FILE
ENV_VAR = "BETA_PACKAGE_ANALYSIS_ENABLED"
_FLAG_LOCK = threading.Lock()


def _state_path():
    if STATE_FILE != _DEFAULT_STATE_FILE:
        return os.path.dirname(STATE_FILE) or ".", STATE_FILE
    env_dir = os.environ.get("PRIVACY_STATE_DIR")
    if env_dir:
        return env_dir, os.path.join(env_dir, "beta.json")
    return STATE_DIR, STATE_FILE

_TRUE = {"1", "true", "yes", "on", "启用", "开"}


def _from_env():
    raw = os.getenv(ENV_VAR)
    if raw is None or str(raw).strip() == "":
        return None
    return str(raw).strip().lower() in _TRUE


def _read_state():
    """返回 (bool|None, degraded: bool)。"""
    _, state_file = _state_path()
    try:
        with open(state_file, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return None, False
    except (OSError, ValueError):
        # 文件坏了：不抛，退回环境变量，同时如实告诉调用方
        return None, True
    if not isinstance(data, dict):
        return None, True
    val = data.get("enabled")
    if isinstance(val, bool):
        return val, False
    if isinstance(val, str):
        return val.strip().lower() in _TRUE, False
    return None, True


def is_enabled(config: dict | None = None) -> dict:
    """当前 Beta 开关状态。

    返回 {"enabled": bool, "source": "state"|"env"|"default", "degraded": bool,
          "updatedAt": str|None}，source 说明这个值是谁定的，便于前端提示。
    """
    updated = None
    _, state_file = _state_path()
    try:
        if os.path.exists(state_file):
            updated = _mtime(state_file)
    except OSError:
        pass

    val, degraded = _read_state()
    if val is not None:
        return {"enabled": val, "source": "state", "degraded": degraded,
                "updatedAt": updated}

    env = _from_env()
    if env is not None:
        return {"enabled": env, "source": "env", "degraded": degraded,
                "updatedAt": updated}

    return {"enabled": False, "source": "default", "degraded": degraded,
            "updatedAt": updated}


def set_enabled(value) -> dict:
    """写入开关状态并回读，保证「写了什么」与「读到什么」一致。"""
    if isinstance(value, str):
        value = value.strip().lower() in _TRUE
    else:
        value = bool(value)
    with _FLAG_LOCK:
        state_dir, state_file = _state_path()
        os.makedirs(state_dir, exist_ok=True)
        tmp = "%s.%d.%s.tmp" % (state_file, os.getpid(), uuid.uuid4().hex[:8])
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"enabled": value, "envVar": ENV_VAR,
                           "note": "由隐私合规检测工作台写入，勿手改结构"},
                          f, ensure_ascii=False, indent=1)
            os.replace(tmp, state_file)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        return is_enabled()


def _mtime(path: str):
    from datetime import datetime
    ts = os.path.getmtime(path)
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")