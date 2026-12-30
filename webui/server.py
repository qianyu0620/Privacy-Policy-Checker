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
import ipaddress
import json
import mimetypes
import os
import select
import socket
import struct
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
from privacy_compliance import projects as project_store
from privacy_compliance.providers import PROVIDERS  # noqa: E402  （复用插件那套命令实现，避免两份逻辑漂移）

WEB_DIR = os.path.join(HERE, "static")
DEFAULT_OUT = os.path.join(os.path.expanduser("~"), ".privacy-compliance", "out")

# 64MB 足够放任意长度的 docx 政策正文。
# 但包解析不能走这个上限：安装包要 base64 后传输，体积涨 4/3，
# 一个 50MB 的 APK 就是 67MB 请求体 —— 正好卡在这条线上被拒，
# 而拒绝发生在读 body 之前（直接断开连接），前端只能看到网络错误。
# 所以 /api/artifact/parse 单独放宽，见 ARTIFACT_MAX_BODY 与 _read_json 的参数。
MAX_BODY = 64 * 1024 * 1024
# 与前端 BETA_MAX（200MiB 原文件）对齐：200MiB 原文件 → base64 约 267MB。
# 留到 300MB，超过仍拒（不静默截断）。
ARTIFACT_MAX_BODY = 300 * 1024 * 1024
# 流式通路（/api/artifact/parse-stream）按原文件字节计上限，不 base64，与前端 BETA_MAX 一致。
ARTIFACT_MAX_BYTES = 600 * 1024 * 1024
ARTIFACT_OPTIONS_MAX = 8 * 1024 * 1024
ALLOWED_UPLOAD_EXT = (".docx", ".pdf", ".txt", ".md")


# ---------------------------------------------------------------------------
# 供应商预设：只是把常见组合填好，用户随时能手改任何一项
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# 请求处理
# ---------------------------------------------------------------------------

# 导出串行化用的互斥量（见 _handle_command）
_EXPORT_LOCK = threading.Lock()
# 静态资源缓存：(abs_path, mtime_ns, size) → (body, content_type)
_STATIC_CACHE: dict = {}


def _load_pkg_version():
    """从仓库根 package.json 读取单一版本号，避免多处硬编码漂移。"""
    try:
        with open(os.path.join(ROOT, "package.json"), "r", encoding="utf-8") as f:
            ver = json.load(f).get("version")
            if isinstance(ver, str) and ver.strip():
                return ver.strip()
    except Exception:
        pass
    return "2.0.4-beta"


VERSION = _load_pkg_version()


def _is_loopback_host(h):
    host = (h or "").strip().lower()
    if host in ("localhost", "[::1]", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            return mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


class PayloadTooLargeError(ValueError):
    """HTTP 请求体超过接口上限（应回 413）。"""


class Handler(BaseHTTPRequestHandler):
    server_version = "PrivacyCompliance/" + VERSION
    protocol_version = "HTTP/1.1"

    # -- 基础设施 --------------------------------------------------------
    def log_message(self, fmt, *args):  # 默认会往 stderr 刷每条请求，太吵
        pass

    def _check_same_origin_loopback(self):
        """只接受本机同源请求，防御 CSRF 与 DNS Rebinding。"""
        addr = (self.client_address[0] if self.client_address else "") or ""
        if not _is_loopback_host(addr):
            return False
        if (self.headers.get("X-Forwarded-For")
                or self.headers.get("CF-Connecting-IP")
                or self.headers.get("Forwarded")):
            return False
        hosts = self.headers.get_all("Host") or []
        if len(hosts) != 1:
            return False
        host = (hosts[0] or "").strip()
        if not host or any(ch in host for ch in "@/?#\\ \t\r\n"):
            return False
        try:
            host_parsed = urlparse("http://" + host)
            if (host_parsed.username is not None
                    or host_parsed.password is not None
                    or (host_parsed.path or "") != ""
                    or not _is_loopback_host(host_parsed.hostname)):
                return False
            host_port = host_parsed.port or 80
        except Exception:
            return False
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs == "cross-site":
            return False
        origins = self.headers.get_all("Origin")
        if origins:
            if len(origins) != 1:
                return False
            orig_s = (origins[0] or "").strip()
            if not orig_s or orig_s.lower() == "null" or any(ch in orig_s for ch in "@ \t\r\n"):
                return False
            try:
                orig_parsed = urlparse(orig_s)
                if orig_parsed.scheme not in ("http", "https"):
                    return False
                if (orig_parsed.username is not None
                        or orig_parsed.password is not None
                        or (orig_parsed.path or "") not in ("", "/")
                        or not _is_loopback_host(orig_parsed.hostname)):
                    return False
                orig_port = orig_parsed.port or (443 if orig_parsed.scheme == "https" else 80)
                if (orig_parsed.hostname or "").lower() != (host_parsed.hostname or "").lower():
                    return False
                if orig_port != host_port:
                    return False
            except Exception:
                return False
        return True

    def _send(self, status, body, content_type="application/json; charset=utf-8",
              extra_headers=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        extra = extra_headers or {}
        for k, v in extra.items():
            self.send_header(k, v)
        if getattr(self, "close_connection", False) and "connection" not in {k.lower() for k in extra}:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, obj, status=200):
        self._send(status, json.dumps(obj, ensure_ascii=False))

    def _error(self, message, status=400, detail=None):
        self._json({"ok": False, "error": message, "detail": detail}, status)

    def _discard(self, length, max_drain=8 * 1024 * 1024):
        """把 length 字节从连接上读掉扔掉，避免回错时客户端撞上 Broken pipe。"""
        if length <= 0:
            return
        if length > max_drain:
            self.close_connection = True
            return
        left = length
        while left > 0:
            chunk = self.rfile.read(min(left, 1 << 16))
            if not chunk:
                self.close_connection = True
                break
            left -= len(chunk)

    def _read_exact(self, length, *, as_bytearray=False):
        """读满 length 字节（rfile.read 可能短读）。

        as_bytearray=True 时预分配单块 bytearray 并用 readinto 原地填充，
        消除大包流式上传时 list + b''.join() 产生的双倍峰值内存。
        """
        if as_bytearray:
            if length <= 0:
                return bytearray()
            readinto = getattr(self.rfile, "readinto", None)
            if callable(readinto):
                buf = bytearray(length)
                mv = memoryview(buf)
                got = 0
                try:
                    while got < length:
                        end = min(length, got + (1 << 20))
                        n = readinto(mv[got:end])
                        if not n:
                            break
                        got += n
                finally:
                    mv.release()
                if got < length:
                    del buf[got:]
                return buf
            buf = bytearray()
            left = length
            while left > 0:
                chunk = self.rfile.read(min(left, 1 << 20))
                if not chunk:
                    break
                buf.extend(chunk)
                left -= len(chunk)
            return buf
        chunks = []
        left = length
        while left > 0:
            chunk = self.rfile.read(min(left, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            left -= len(chunk)
        return b"".join(chunks)

    def _parse_content_length(self):
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            raise ValueError("不支持 Transfer-Encoding，请提供 Content-Length")
        cl_headers = self.headers.get_all("Content-Length") or []
        if len(cl_headers) > 1 or (cl_headers and "," in cl_headers[0]):
            self.close_connection = True
            raise ValueError("非法重复 Content-Length")
        raw_cl = (cl_headers[0] if cl_headers else "").strip()
        if not raw_cl:
            return 0
        try:
            length = int(raw_cl)
        except ValueError:
            self.close_connection = True
            raise ValueError("非法 Content-Length")
        if length < 0:
            self.close_connection = True
            raise ValueError("非法 Content-Length")
        return length

    def _read_json(self, limit=None):
        """读并解析请求体。limit 用于需要更大体积的路由（如安装包解析）。"""
        cap = MAX_BODY if limit is None else limit
        length = self._parse_content_length()
        if length == 0:
            return {}
        if length > cap:
            # 必须先把小/中体积 body 读掉再回错；超大声明则直接关连接防 DoS。
            self._discard(length)
            raise PayloadTooLargeError(
                "请求体过大（%.1fMB），本接口上限 %.0fMB。"
                "安装包会 base64 后传输，体积约为原文件的 1.33 倍，"
                "请换小一点的包或先精简包内容再试。"
                % (length / 1048576.0, cap / 1048576.0))
        raw = self._read_exact(length)
        if len(raw) < length:
            self.close_connection = True
            raise ValueError("请求体不完整")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("请求体不是合法 UTF-8")
        parsed = json.loads(text)
        if not isinstance(parsed, dict):
            raise ValueError("请求体必须是 JSON 对象")
        return parsed

    # -- 路由 ------------------------------------------------------------
    def do_GET(self):
        if not self._check_same_origin_loopback():
            return self._error("拒绝跨站或非本机请求", 403)
        try:
            self._route_get()
        except Exception:
            self._error("服务端异常", 500, traceback.format_exc()[-1500:])

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        if not self._check_same_origin_loopback():
            try:
                length = self._parse_content_length()
            except ValueError:
                length = -1
            if 0 < length <= 1024 * 1024:
                self._discard(length)
            elif length != 0:
                self.close_connection = True
            return self._error("拒绝跨站或非本机请求", 403)
        try:
            self._route_post()
        except PayloadTooLargeError as exc:
            self._error(str(exc), 413)
        except json.JSONDecodeError as exc:
            self._error("请求不是合法 JSON：" + str(exc), 400)
        except (ValueError, RuntimeError) as exc:
            # 必填字段缺失、非法帧头、缺失 PDF 解析器等都在这里：客户端可理解的错误
            self._error(str(exc), 400)
        except FileNotFoundError as exc:
            self._error(str(exc), 404)
        except PermissionError as exc:
            self._error(str(exc), 403)
        except Exception:
            self._error("服务端异常", 500, traceback.format_exc()[-1500:])

    def _route_get(self):
        path = unquote(urlparse(self.path).path)
        if path in ("/", "/index.html"):
            return self._serve_static("index.html")
        if path == "/api/health":
            return self._json(privacy_cli.cmd_health({"outDir": OUT_DIR}))
        if path == "/api/probe":
            return self._json(privacy_cli.cmd_probe({}))
        if path == "/api/beta":
            return self._json(privacy_cli.cmd_beta({}))
        if path == "/api/check-update":
            qs = parse_qs(urlparse(self.path).query)
            force_raw = ((qs.get("force") or [""])[0]).strip().lower()
            force = force_raw in ("1", "true", "yes")
            return self._json(privacy_cli.cmd_check_update({"force": force}))
        if path == "/api/projects":
            # ?id=xxx 取单个项目，不带 id 就是列表（两种宿主同一套 URL）
            pid = (parse_qs(urlparse(self.path).query).get("id") or [""])[0].strip()
            if pid:
                result = privacy_cli.cmd_project_get({"id": pid})
                return self._json(result, 200 if result.get("ok", True) else 404)
            return self._json(privacy_cli.cmd_projects({}))
        if path.startswith("/api/projects/"):
            pid = path[len("/api/projects/"):]
            rec = project_store.load(pid)
            if rec is None:
                return self._error("项目不存在", 404)
            return self._json({"ok": True, "project": rec})
        if path == "/api/templates":
            qs = parse_qs(urlparse(self.path).query)
            tid = (qs.get("id") or [""])[0].strip()
            builtin = (qs.get("builtin") or [""])[0].strip()
            if tid:
                result = privacy_cli.cmd_template_get({"id": tid})
                return self._json(result, 200 if result.get("ok", True) else 404)
            if builtin:
                result = privacy_cli.cmd_template_get({"builtin": builtin})
                return self._json(result, 200 if result.get("ok", True) else 400)
            return self._json(privacy_cli.cmd_templates({}))
        if path == "/api/templates/download":
            return self._serve_template_download()
        if path == "/api/download":
            return self._serve_download()
        if path.startswith("/static/"):
            return self._serve_static(path[len("/static/"):])
        return self._error("未知路径：" + path, 404)

    def _route_post(self):
        path = unquote(urlparse(self.path).path)
        if path in ("/api/analyze", "/api/export", "/api/policy", "/api/upload"):
            req = self._read_json()
            return self._handle_command(path[len("/api/"):], req)
        if path == "/api/artifact/parse":
            # Beta 包解析。开关状态在命令内部判定，路由恒注册——
            # 用户在面板里切开关立刻生效，不用重启本地服务。
            return self._handle_artifact_parse(
                self._read_json(limit=ARTIFACT_MAX_BODY))
        if path == "/api/artifact/parse-stream":
            # 安装包流式解析：帧格式 = 4 字节大端选项长度 + 选项 JSON + 文件原始字节。
            # 与 /api/artifact/parse 同一个解析器、同一个开关判定，只是不经过 base64。
            return self._handle_artifact_stream()
        if path == "/api/artifact/ai":
            # 补跑包侧 AI：让「先解析包、后导入政策」也能交叉核对。
            # body 里带着整个 artifact（findings 可达数百条），沿用大包上限。
            return self._handle_artifact_ai(self._read_json(limit=ARTIFACT_MAX_BODY))
        if path == "/api/fetch-url":
            # 第三方 SDK 清单网址：模型不能上网，由本机抓成纯文本再交给模型。
            return self._handle_command("fetch_url", self._read_json())
        if path == "/api/probe-links":
            # 主动探测政策内含 SDK / 应用链接并分析对端隐私政策。
            return self._handle_command("probe_links", self._read_json())
        if path == "/api/test-model":
            return self._handle_test_model(self._read_json())
        if path == "/api/models":
            # 拉服务商当前可用的模型，供下拉选择；拉不到会退回预置列表。
            return self._handle_command("list_models", self._read_json())
        if path == "/api/beta":
            # Beta 包解析开关：读（不带 body）/ 写（带 {"enabled": bool}）。
            # 状态在 privacy_compliance/flag.py 里落磁盘，两个宿主进程共享。
            return self._handle_command("beta", self._read_json())
        if path in ("/api/projects", "/api/projects/save"):
            return self._handle_project_save(self._read_json())
        if path == "/api/projects/batch-delete":
            result = privacy_cli.cmd_project_batch_delete(self._read_json())
            return self._json(result, 200 if result.get("ok", True) else 400)
        if path == "/api/projects/batch-move":
            result = privacy_cli.cmd_project_batch_move(self._read_json())
            return self._json(result, 200 if result.get("ok", True) else 400)
        if path == "/api/projects/delete" or (
            path.startswith("/api/projects/") and path.endswith("/delete")
        ):
            raw_body = self._read_json()
            body = dict(raw_body)
            if not body.get("id"):
                body["id"] = path[len("/api/projects/"):-len("/delete")] if path != "/api/projects/delete" else ""
            result = privacy_cli.cmd_project_delete(body)
            return self._json(result, 200 if result.get("ok", True) else 400)
        if path == "/api/templates/save":
            result = privacy_cli.cmd_template_save(self._read_json())
            status = 200 if result.get("ok", True) else (404 if result.get("code") == "not-found" else 400)
            return self._json(result, status)
        if path == "/api/templates/delete":
            result = privacy_cli.cmd_template_delete(self._read_json())
            return self._json(result, 200 if result.get("ok", True) else 400)
        if path == "/api/templates/base-save":
            result = privacy_cli.cmd_template_base_save(self._read_json())
            status = 200 if result.get("ok", True) else (404 if result.get("code") == "not-found" else 400)
            return self._json(result, status)
        if path == "/api/templates/base-delete":
            result = privacy_cli.cmd_template_base_delete(self._read_json())
            return self._json(result, 200 if result.get("ok", True) else 400)
        if path == "/api/templates/upload-file":
            result = privacy_cli.cmd_template_upload_file(self._read_json(limit=MAX_BODY))
            status = 200 if result.get("ok", True) else (404 if result.get("code") == "not-found" else 400)
            return self._json(result, status)
        if path == "/api/templates/reset-file":
            result = privacy_cli.cmd_template_reset_file(self._read_json())
            status = 200 if result.get("ok", True) else (404 if result.get("code") == "not-found" else 400)
            return self._json(result, status)
        try:
            length = self._parse_content_length()
        except ValueError:
            length = -1
        if 0 < length <= 1024 * 1024:
            self._discard(length)
        elif length != 0:
            self.close_connection = True
        return self._error("未知接口：" + path, 404)

    # -- 具体处理 --------------------------------------------------------
    def _wants_ndjson(self):
        if parse_qs(urlparse(self.path).query).get("stream") == ["1"]:
            return True
        return "application/x-ndjson" in (self.headers.get("Accept") or "").lower()

    def _run_ndjson_stream(self, fn):
        """以 HTTP/1.1 chunked NDJSON 推送实时进度，客户端断开时立即置位 cancel_event。"""
        cancel_event = threading.Event()
        stream_done = threading.Event()
        write_lock = threading.Lock()
        closed = False
        eof_closed = False

        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        if self.command == "HEAD":
            return

        conn_sock = getattr(self, "connection", None)

        def _watch_disconnect():
            nonlocal eof_closed
            if conn_sock is None:
                return
            while not stream_done.is_set() and not cancel_event.is_set():
                try:
                    rlist, _, _ = select.select([conn_sock], [], [], 0.15)
                    if not rlist or stream_done.is_set():
                        continue
                    peek = conn_sock.recv(1, socket.MSG_PEEK)
                    if peek == b"":
                        eof_closed = True
                        cancel_event.set()
                        return
                    stream_done.wait(0.15)
                except BlockingIOError:
                    continue
                except (ConnectionResetError, BrokenPipeError, OSError):
                    eof_closed = True
                    cancel_event.set()
                    return

        watcher = threading.Thread(target=_watch_disconnect, daemon=True)
        watcher.start()

        def _send_event(obj):
            nonlocal closed
            with write_lock:
                if closed or eof_closed:
                    return
                try:
                    line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
                    self.wfile.write(("%x\r\n" % len(line)).encode("ascii") + line + b"\r\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    closed = True
                    cancel_event.set()

        def _progress(evt):
            _send_event({"type": "progress", **(evt or {})})

        try:
            result = fn(_progress, cancel_event)
            _send_event({"type": "result", "data": result})
        except (ValueError, FileNotFoundError) as exc:
            _send_event({"type": "result", "data": {"ok": False, "code": "bad-request", "error": str(exc)}})
        except Exception:
            _send_event({
                "type": "result",
                "data": {"ok": False, "code": "internal", "error": "服务端异常",
                         "detail": traceback.format_exc()[-1000:]},
            })
        finally:
            stream_done.set()
            watcher.join(timeout=0.5)
            with write_lock:
                if not closed and not eof_closed:
                    try:
                        self.wfile.write(b"0\r\n\r\n")
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        closed = True
                if closed or eof_closed:
                    self.close_connection = True

    def _handle_command(self, command, req):
        if command == "upload":
            return self._handle_upload(req)
        if command == "analyze" and self._wants_ndjson():
            return self._run_ndjson_stream(
                lambda cb, ev: privacy_cli.cmd_analyze(req, progress_cb=cb, cancel_event=ev)
            )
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
        """上传落盘与解析都在 privacy_cli.cmd_upload 里，插件与本地版共用一份。"""
        result = privacy_cli.cmd_upload(req)
        return self._json(result, 200 if result.get("ok", True) else 400)

    def _handle_project_save(self, req):
        """自动保存：前端每改一次就发一次，只带改动字段。"""
        result = privacy_cli.cmd_project_save(req)
        return self._json(result, 200 if result.get("ok", True) else 400)

    def _handle_test_model(self, req):
        """探 baseUrl + apiKey + model 是否连通（实现见 privacy_cli.cmd_test_model）。"""
        result = privacy_cli.cmd_test_model(req)
        return self._json(result, 200 if result.get("ok", True) else 400)

    def _handle_artifact_parse(self, req):
        """Beta 包解析：APK / WXAPKG 只读解析，不落盘执行。

        解析器在 beta_package_analysis 里，纯标准库、不联网。
        入口先查开关：没开就回 beta-disabled，前端据此提示用户去开。
        """
        from privacy_compliance import flag as flag_mod
        state = flag_mod.is_enabled()
        if not state.get("enabled"):
            return self._json({
                "ok": False, "code": "beta-disabled", "enabled": False,
                "error": "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关",
            }, 404)
        if not (req.get("path") or req.get("dataBase64")):
            return self._error("path 或 dataBase64 至少要给一个")
        try:
            result = privacy_cli.cmd_artifact_parse(req)
        except ValueError as exc:
            # 超限、格式不识别、文件不存在都属于用户可理解的输入问题
            return self._json({"ok": False, "code": "parse-failed",
                               "error": str(exc)}, 400)
        except Exception:
            return self._json({"ok": False, "code": "parse-failed",
                               "error": "解析失败",
                               "detail": traceback.format_exc()[-800:]}, 500)
        return self._json(result, 200 if result.get("ok", True) else 400)

    def _handle_artifact_ai(self, req):
        """对已解析的安装包补跑 AI 研判（实现见 privacy_cli.cmd_artifact_ai）。

        与 /api/artifact/parse 同一个 Beta 开关判定：包解析本身是 Beta 能力，
        拿着包结果反复研判同样不该在开关关掉时可用。
        """
        from privacy_compliance import flag as flag_mod
        state = flag_mod.is_enabled()
        if not state.get("enabled"):
            return self._json({
                "ok": False, "code": "beta-disabled", "enabled": False,
                "error": "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关",
            }, 404)
        if self._wants_ndjson():
            return self._run_ndjson_stream(
                lambda cb, ev: privacy_cli.cmd_artifact_ai(req, progress_cb=cb, cancel_event=ev)
            )
        try:
            result = privacy_cli.cmd_artifact_ai(req)
        except ValueError as exc:
            return self._json({"ok": False, "code": "ai-failed", "error": str(exc)}, 400)
        except Exception:
            return self._json({"ok": False, "code": "ai-failed",
                               "error": "AI 研判失败",
                               "detail": traceback.format_exc()[-800:]}, 500)
        return self._json(result, 200 if result.get("ok", True) else 400)

    def _handle_artifact_stream(self):
        """安装包流式解析：不 base64、不落盘，字节读进内存后直接交给解析器。

        为什么单独开一条：169MB 的银行 APK base64 后 226MB，走 JSON 的话
        json.loads 会同时持有字节串、解码后的 str 和解析结果三份内存，
        峰值上 GB；这里只留一份原始字节。
        """
        from privacy_compliance import flag as flag_mod
        try:
            length = self._parse_content_length()
        except ValueError as exc:
            self.close_connection = True
            return self._json({
                "ok": False, "code": "bad-request",
                "error": str(exc),
            }, 400)
        state = flag_mod.is_enabled()
        if not state.get("enabled"):
            self._discard(max(0, length))
            return self._json({
                "ok": False, "code": "beta-disabled", "enabled": False,
                "error": "Beta 包解析未开启，请在设置里打开「Beta 包解析」开关",
            }, 404)
        if length <= 0:
            return self._error("空的上传")
        if length < 4:
            self._discard(length)
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "缺少 4 字节帧头",
            }, 400)
        if length > ARTIFACT_MAX_BYTES + ARTIFACT_OPTIONS_MAX + 4:
            # 先把 body 读掉再回错，否则浏览器只看到 Failed to fetch。
            self._discard(length)
            return self._json({
                "ok": False, "code": "too-large",
                "error": "安装包超过 %dMB 上限，已拒绝解析" % (ARTIFACT_MAX_BYTES // 1048576),
            }, 413)
        head = self._read_exact(4)
        if len(head) < 4:
            self.close_connection = True
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "缺少 4 字节帧头",
            }, 400)
        n = struct.unpack(">I", head)[0]
        if n > ARTIFACT_OPTIONS_MAX:
            self._discard(max(0, length - 4))
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "选项区超过 %dMB 上限" % (ARTIFACT_OPTIONS_MAX // 1048576),
            }, 400)
        if 4 + n > length:
            self._discard(max(0, length - 4))
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "选项长度超出请求体总长度",
            }, 400)
        rem = length - 4 - n
        if rem > ARTIFACT_MAX_BYTES:
            self._discard(max(0, length - 4))
            return self._json({
                "ok": False, "code": "too-large",
                "error": "安装包超过 %dMB 上限，已拒绝解析" % (ARTIFACT_MAX_BYTES // 1048576),
            }, 413)
        raw_opts = self._read_exact(n)
        if len(raw_opts) < n:
            self.close_connection = True
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "选项区不完整",
            }, 400)
        try:
            req = json.loads(raw_opts.decode("utf-8"))
        except Exception as exc:
            self._discard(rem)
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "选项不是合法 JSON：%s" % exc,
            }, 400)
        if not isinstance(req, dict):
            self._discard(rem)
            return self._json({
                "ok": False, "code": "bad-request",
                "error": "选项必须是 JSON 对象",
            }, 400)
        data = self._read_exact(rem, as_bytearray=True)
        if len(data) < rem:
            data.clear()
            self.close_connection = True
            return self._json({
                "ok": False, "code": "truncated",
                "error": "上传不完整：声明 %d 字节，实际收到 %d 字节，请重新选择安装包再解析" % (rem, len(data)),
            }, 400)
        if len(data) > ARTIFACT_MAX_BYTES:
            data.clear()
            return self._json({
                "ok": False, "code": "too-large",
                "error": "安装包超过 %dMB 上限，已拒绝解析" % (ARTIFACT_MAX_BYTES // 1048576),
            }, 413)
        if self._wants_ndjson():
            def _run_stream(cb, ev):
                try:
                    return privacy_cli.cmd_artifact_parse(
                        req, raw=data, progress_cb=cb, cancel_event=ev, release_raw=True
                    )
                finally:
                    if isinstance(data, bytearray):
                        data.clear()
            return self._run_ndjson_stream(_run_stream)
        try:
            result = privacy_cli.cmd_artifact_parse(req, raw=data, release_raw=True)
        except ValueError as exc:
            return self._json({"ok": False, "code": "parse-failed", "error": str(exc)}, 400)
        except Exception:
            return self._json({"ok": False, "code": "parse-failed", "error": "解析失败",
                               "detail": traceback.format_exc()[-800:]}, 500)
        finally:
            if isinstance(data, bytearray):
                data.clear()
        return self._json(result, 200 if result.get("ok", True) else 400)

    # -- 静态与下载 ------------------------------------------------------
    def _serve_static(self, rel):
        rel = rel.replace("\\", "/").lstrip("/")
        parts = [p for p in rel.split("/") if p]
        if any(p == ".." or p.startswith(".") or p.startswith("_") for p in parts):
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

    def _serve_template_download(self):
        from urllib.parse import quote
        qs = parse_qs(urlparse(self.path).query)
        tid = ((qs.get("id") or [""])[0]).strip()
        platform = ((qs.get("platform") or [""])[0]).strip()
        kind = (((qs.get("kind") or ["docx"])[0]).strip().lower())
        result = privacy_cli.cmd_template_export({"id": tid, "platform": platform, "kind": kind})
        if not result.get("ok"):
            code = result.get("code")
            st = 404 if code == "not-found" else (403 if code == "forbidden" else 400)
            return self._json(result, st)
        fn = result.get("fileName") or ("template." + kind)
        disp = "attachment; filename*=UTF-8''" + quote(fn)
        if result.get("kind") == "json":
            body = json.dumps(result.get("data") or {}, ensure_ascii=False, indent=1).encode("utf-8")
            return self._send(200, body, "application/json; charset=utf-8", {"Content-Disposition": disp})
        real = result.get("path") or ""
        if not real or not os.path.isfile(real):
            return self._error("模板文件不存在", 404)
        with open(real, "rb") as f:
            body = f.read()
        ctype = (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            if kind == "docx"
            else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )
        return self._send(200, body, ctype, {"Content-Disposition": disp})

    def _serve_download(self):
        qs = parse_qs(urlparse(self.path).query)
        target = ((qs.get("path") or [""])[0]).strip()
        if not target:
            return self._error("缺少 path 参数", 400)
        real = os.path.realpath(target)
        out_real = os.path.realpath(OUT_DIR)
        if not real.startswith(out_real + os.sep):
            return self._error("只允许下载导出目录内的文件", 403)
        if os.path.splitext(real)[1].lower() not in (".docx", ".xlsx"):
            return self._error("只允许下载 .docx / .xlsx 报告文件", 403)
        if not os.path.isfile(real):
            return self._error("文件不存在：" + real, 404)
        with open(real, "rb") as f:
            body = f.read()
        name = os.path.basename(real)
        from urllib.parse import quote
        disp = "attachment; filename*=UTF-8''" + quote(name)
        ctype = mimetypes.guess_type(real)[0] or "application/octet-stream"
        return self._send(200, body, ctype, {"Content-Disposition": disp})


OUT_DIR = DEFAULT_OUT


# ---------------------------------------------------------------------------
# 启动
# ---------------------------------------------------------------------------

def _pick_port(preferred):
    """端口被占用时向后找空闲端口，而不是让用户去改命令行参数。"""
    if not isinstance(preferred, int) or isinstance(preferred, bool) or not (1 <= preferred <= 65535):
        raise SystemExit("端口号必须在 1-65535 之间：%s" % (preferred,))
    end_port = min(65535, preferred + 19)
    for port in range(preferred, end_port + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.05)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                continue
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise SystemExit("%d-%d 全部被占用，请用 --port 指定其他端口" % (preferred, end_port))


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
