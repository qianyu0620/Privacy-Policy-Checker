# -*- coding: utf-8 -*-
"""本地 Web 服务：把 97 项检测引擎包成浏览器可用的工作台。

为什么是本地服务而不是纯前端
--------------------------
判定引擎、模板渲染、docx/xlsx 生成全在 Python 里，浏览器跑不了。
所以这里起一个只监听 127.0.0.1 的 HTTP 服务：静态页给浏览器，/api/* 走引擎。

零第三方依赖（除 openpyxl/python-docx/lxml 这三个生成 Office 文件必须的库），
只用标准库 http.server —— 用户下载解压、`python launcher.py` 就能跑，
不需要装 Flask/FastAPI，也不会有端口冲突之外的意外。

设计要点
--------
1. **只监听回环地址**。政策原文和检测结果都是客户资料，不能出现在局域网里。
   显式绑定 127.0.0.1，不提供 0.0.0.0 选项。
2. **导出目录在用户侧**。默认 ~/.privacy-compliance/out，可用 --out 覆盖；
   下载接口只允许读该目录内的文件（防路径穿越）。
3. **模型供应商可切换**。任何 OpenAI 兼容接口（DeepSeek / Kimi / 通义 /
   GLM / OpenAI / 本地 vLLM·Ollama）都只需三样：baseUrl、apiKey、model。
   供应商预设只是把常见组合填进去，用户随时可以手改。
"""
import argparse
import json
import mimetypes
import os
import socket
import sys
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import privacy_cli  # noqa: E402
from privacy_compliance import projects as project_store  # noqa: E402  （复用插件那套命令实现，避免两份逻辑漂移）

WEB_DIR = os.path.join(HERE, "static")
DEFAULT_OUT = os.path.join(os.path.expanduser("~"), ".privacy-compliance", "out")

MAX_BODY = 64 * 1024 * 1024  # 64MB：够放下任意长度的 docx 政策
ALLOWED_UPLOAD_EXT = (".docx", ".pdf", ".txt", ".md")


# ---------------------------------------------------------------------------
# 供应商预设：只是把常见组合填好，用户随时能手改任何一项
# ---------------------------------------------------------------------------

PROVIDERS = {
    "deepseek": {
        "label": "DeepSeek",
        "baseUrl": "https://api.deepseek.com",
        "models": ["deepseek-chat", "deepseek-reasoner"],
        "note": "在国内直连最稳，价格低；deepseek-chat 足够做本工具的逐项研判。",
    },
    "openai": {
        "label": "OpenAI",
        "baseUrl": "https://api.openai.com/v1",
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini"],
        "note": "需要海外网络；模型名以你有权限的为准。",
    },
    "moonshot": {
        "label": "Kimi（月之暗面）",
        "baseUrl": "https://api.moonshot.cn/v1",
        "models": ["moonshot-v1-8k", "moonshot-v1-32k", "kimi-k2-0905-preview"],
        "note": "长上下文版本适合把整段政策一起送进去。",
    },
    "dashscope": {
        "label": "通义千问（阿里云百炼）",
        "baseUrl": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "models": ["qwen-plus", "qwen-max", "qwen-turbo"],
        "note": "走百炼的 OpenAI 兼容模式。",
    },
    "zhipu": {
        "label": "智谱 GLM",
        "baseUrl": "https://open.bigmodel.cn/api/paas/v4",
        "models": ["glm-4-plus", "glm-4-air", "glm-4-flash"],
        "note": "glm-4-flash 便宜，适合先跑通流程。",
    },
    "siliconflow": {
        "label": "硅基流动",
        "baseUrl": "https://api.siliconflow.cn/v1",
        "models": ["deepseek-ai/DeepSeek-V3", "Qwen/Qwen2.5-72B-Instruct"],
        "note": "聚合平台，模型名带组织前缀。",
    },
    "ollama": {
        "label": "本地 Ollama",
        "baseUrl": "http://127.0.0.1:11434/v1",
        "models": ["qwen2.5:14b", "deepseek-r1:14b", "llama3.1:8b"],
        "note": "本机跑模型，政策不出内网；需要先 ollama serve。",
    },
    "custom": {
        "label": "自定义（OpenAI 兼容）",
        "baseUrl": "",
        "models": [],
        "note": "填任意 OpenAI 兼容网关的 baseUrl（到 /v1 为止）与模型名。",
    },
}


# ---------------------------------------------------------------------------
# 请求处理
# ---------------------------------------------------------------------------

# 导出串行化用的互斥量（见 _handle_command）
_EXPORT_LOCK = threading.Lock()
# 静态资源缓存：(abs_path, mtime_ns, size) → (body, content_type)
_STATIC_CACHE: dict = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "PrivacyCompliance/1.1"
    protocol_version = "HTTP/1.1"

    # -- 基础设施 --------------------------------------------------------
    def log_message(self, fmt, *args):  # 默认会往 stderr 刷每条请求，太吵
        pass

    def _send(self, status, body, content_type="application/json; charset=utf-8",
              extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, status=200):
        self._send(status, json.dumps(obj, ensure_ascii=False))

    def _error(self, message, status=400, detail=None):
        self._json({"ok": False, "error": message, "detail": detail}, status)

    def _read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY:
            raise ValueError("请求体过大（%d 字节），拒绝处理" % length)
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    # -- 路由 ------------------------------------------------------------
    def do_GET(self):
        try:
            self._route_get()
        except Exception:
            self._error("服务端异常", 500, traceback.format_exc()[-1500:])

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        try:
            self._route_post()
        except json.JSONDecodeError as exc:
            self._error("请求不是合法 JSON：" + str(exc), 400)
        except FileNotFoundError as exc:
            self._error(str(exc), 404)
        except PermissionError as exc:
            self._error(str(exc), 403)
        except Exception:
            self._error("服务端异常", 500, traceback.format_exc()[-1500:])

    def _route_get(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            return self._serve_static("index.html")
        if path == "/api/health":
            return self._json({
                "ok": True,
                "version": VERSION,
                "python": sys.version.split()[0],
                "root": ROOT,
                "outDir": OUT_DIR,
                "providers": PROVIDERS,
            })
        if path == "/api/probe":
            return self._json(privacy_cli.cmd_probe({}))
        if path == "/api/projects":
            return self._json({"ok": True, "dir": project_store.DIR,
                               "projects": project_store.list_projects()})
        if path.startswith("/api/projects/"):
            pid = path[len("/api/projects/"):]
            rec = project_store.load(pid)
            if rec is None:
                return self._error("项目不存在", 404)
            return self._json({"ok": True, "project": rec})
        if path == "/api/download":
            return self._serve_download()
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        return self._error("未知路径：" + path, 404)

    def _route_post(self):
        path = urlparse(self.path).path
        if path in ("/api/analyze", "/api/export", "/api/policy", "/api/upload"):
            req = self._read_json()
            return self._handle_command(path[len("/api/"):], req)
        if path == "/api/test-model":
            return self._handle_test_model(self._read_json())
        if path in ("/api/projects", "/api/projects/save"):
            return self._handle_project_save(self._read_json())
        if path.startswith("/api/projects/") and path.endswith("/delete"):
            pid = path[len("/api/projects/"):-len("/delete")]
            return self._json({"ok": True, "deleted": project_store.delete(pid)})
        return self._error("未知接口：" + path, 404)

    # -- 具体处理 --------------------------------------------------------
    def _handle_command(self, command, req):
        if command == "upload":
            return self._handle_upload(req)
        if command == "export":
            # 导出目录由服务端决定，前端传什么都不算数——避免写到任意路径
            req["outDir"] = OUT_DIR
        fn = privacy_cli.COMMANDS.get(command)
        if fn is None:
            return self._error("未知命令：" + command, 404)
        # 导出是纯 CPU 的重活（deepcopy 模板 + 写 5 万行 XML），而且会写同名文件；
        # 同一进程里并发跑只会互相拖慢并争抢输出路径，串行反而更快更稳。
        if command == "export":
            with _EXPORT_LOCK:
                result = fn(req)
        else:
            result = fn(req)
        # privacy_cli 的命令返回 dict；失败时 ok=False
        return self._json(result, 200 if result.get("ok", True) else 400)

    def _handle_upload(self, req):
        """浏览器上传的 base64 政策文件落到临时目录，交给引擎按扩展名解析。"""
        import base64
        import tempfile

        name = os.path.basename(req.get("fileName") or "policy.docx")
        ext = os.path.splitext(name)[1].lower()
        if ext not in ALLOWED_UPLOAD_EXT:
            return self._error("不支持的文件格式 %s，请上传 %s"
                               % (ext or "(无扩展名)", " / ".join(ALLOWED_UPLOAD_EXT)), 400)
        blob = req.get("fileBase64") or ""
        if not blob:
            return self._error("文件内容为空", 400)
        try:
            data = base64.b64decode(blob.split(",")[-1])
        except Exception as exc:
            return self._error("文件解码失败：" + str(exc), 400)

        tmpdir = os.path.join(tempfile.gettempdir(), "privacy-compliance-upload")
        os.makedirs(tmpdir, exist_ok=True)
        safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in name)
        path = os.path.join(tmpdir, safe)
        with open(path, "wb") as f:
            f.write(data)
        summary = privacy_cli.cmd_policy({"path": path})
        summary["path"] = path
        return self._json(summary)

    def _handle_project_save(self, req):
        """自动保存：前端每改一次就发一次，只带改动字段。"""
        pid = (req.get("id") or "").strip()
        rec = project_store.patch(pid, req) if pid else project_store.save(req)
        return self._json({"ok": True, "id": rec["id"], "updatedAt": rec["updatedAt"]})

    def _handle_test_model(self, req):
        """探一下 baseUrl + apiKey + model 能不能通，返回一条真实回复。"""
        base_url = (req.get("baseUrl") or "").strip().rstrip("/")
        api_key = (req.get("apiKey") or "").strip()
        model = (req.get("model") or "").strip()
        if not base_url:
            return self._error("请先填 baseUrl（例如 https://api.deepseek.com）", 400)
        if not model:
            return self._error("请先填模型名", 400)
        try:
            from privacy_compliance.ai import DeepSeekClient, AiError
        except Exception as exc:
            return self._error("AI 模块不可用：" + str(exc), 500)
        client = DeepSeekClient(base_url=base_url, api_key=api_key, model=model, timeout=40)
        try:
            reply = client.chat(
                [{"role": "user", "content": "只回四个字：连接正常"}],
                max_tokens=32, json_mode=False,
            )
        except AiError as exc:
            return self._json({"ok": False, "error": str(exc)}, 400)
        except Exception as exc:
            return self._json({"ok": False, "error": str(exc)[:400]}, 400)
        return self._json({"ok": True, "model": model, "baseUrl": base_url,
                           "reply": (reply or "").strip()[:120]})

    # -- 静态与下载 ------------------------------------------------------
    def _serve_static(self, rel):
        rel = rel.replace("\\", "/").lstrip("/")
        if ".." in rel.split("/"):
            return self._error("非法路径", 403)
        # 浏览器会把路径里的 .. 规范化成 /server.py 才发过来，
        # 那不一定还在静态目录里——必须用 realpath 再确认一次。
        real = os.path.realpath(os.path.join(WEB_DIR, rel))
        if not (real == os.path.realpath(WEB_DIR)
                or real.startswith(os.path.realpath(WEB_DIR) + os.sep)):
            return self._error("非法路径", 403)
        full = os.path.join(WEB_DIR, rel)
        if not os.path.isfile(full):
            return self._error("找不到文件：" + rel, 404)
        # 静态资源按 (mtime, size) 缓存：开发时改了文件仍会重新读，
        # 但每次刷新页面不用把 app.js/style.css 再从磁盘搬一遍。
        st = os.stat(full)
        key = (full, st.st_mtime_ns, st.st_size)
        hit = _STATIC_CACHE.get(key)
        if hit is None:
            ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
            if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                ctype += "; charset=utf-8"
            with open(full, "rb") as f:
                body = f.read()
            if len(_STATIC_CACHE) > 64:
                _STATIC_CACHE.clear()
            hit = (body, ctype)
            _STATIC_CACHE[key] = hit
        body, ctype = hit
        return self._send(200, body, ctype,
                          {"ETag": 'W/"%x-%x"' % (st.st_mtime_ns, st.st_size)})

    def _serve_download(self):
        qs = parse_qs(urlparse(self.path).query)
        target = unquote((qs.get("path") or [""])[0]).strip()
        if not target:
            return self._error("缺少 path 参数", 400)
        real = os.path.realpath(target)
        out_real = os.path.realpath(OUT_DIR)
        if not (real == out_real or real.startswith(out_real + os.sep)):
            return self._error("只允许下载导出目录内的文件", 403)
        if not os.path.isfile(real):
            return self._error("文件不存在：" + real, 404)
        with open(real, "rb") as f:
            body = f.read()
        name = os.path.basename(real)
        from urllib.parse import quote
        disp = "attachment; filename*=UTF-8''" + quote(name)
        ctype = mimetypes.guess_type(real)[0] or "application/octet-stream"
        return self._send(200, body, ctype, {"Content-Disposition": disp})


VERSION = "1.2.0"
OUT_DIR = DEFAULT_OUT


# ---------------------------------------------------------------------------
# 启动
# ---------------------------------------------------------------------------

def _pick_port(preferred):
    """端口被占用时向后找空闲端口，而不是让用户去改命令行参数。"""
    for port in range(preferred, preferred + 20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit("8080-8099 全部被占用，请用 --port 指定其他端口")


def main(argv=None):
    global OUT_DIR
    ap = argparse.ArgumentParser(
        prog="privacy-compliance-web",
        description="隐私合规检测工作台（本地 Web 版）",
    )
    ap.add_argument("--port", type=int, default=8765, help="监听端口，默认 8765")
    ap.add_argument("--out", default=DEFAULT_OUT, help="导出目录，默认 %s" % DEFAULT_OUT)
    ap.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    args = ap.parse_args(argv)

    OUT_DIR = os.path.abspath(os.path.expanduser(args.out))
    os.makedirs(OUT_DIR, exist_ok=True)

    port = _pick_port(args.port)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = "http://127.0.0.1:%d/" % port

    print("")
    print("  隐私合规检测工作台")
    print("  ────────────────────────────────────────────")
    print("  地址     %s" % url)
    print("  导出目录 %s" % OUT_DIR)
    print("  只监听 127.0.0.1：政策原文与检测结果不会离开这台机器")
    print("  按 Ctrl+C 退出")
    print("")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n  已停止。")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
