# -*- coding: utf-8 -*-
"""抓取一个网页并转成纯文本（用于「第三方 SDK 清单」网址）。

模型本身不能上网：由本机把网页抓下来、去标签，再把正文交给模型研判。
只放行公网 http/https：内网地址、回环、链路本地一律拒绝，防止把本机服务暴露给提示词。
"""
import http.client
import io
import ipaddress
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import zlib
from html.parser import HTMLParser
from typing import Dict, Tuple
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

MAX_BYTES = 2 * 1024 * 1024
MAX_PROBE_TEXT = 80000
TIMEOUT = 15
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) PrivacyPolicyChecker/2.0"

_POLICY_KEYWORDS = (
    "隐私政策", "隐私权", "隐私声明", "个人信息", "数据安全",
    "收集", "使用目的", "SDK", "第三方", "共享", "权限", "注销", "撤回",
    "privacy", "personal information",
)


class _Text(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "template"}
    BLOCK = {"p", "div", "li", "tr", "br", "h1", "h2", "h3", "h4", "h5", "h6",
             "section", "table", "ul", "ol", "article"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip = 0
        self.title = ""
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in self.SKIP:
            self.skip += 1
        elif tag == "title" and not self.skip:
            self._in_title = True
        if tag in self.BLOCK:
            self.parts.append("\n")
        if tag in ("td", "th"):
            self.parts.append(" | ")

    def handle_endtag(self, tag):
        if tag in self.SKIP and self.skip:
            self.skip -= 1
        if tag == "title":
            self._in_title = False

    def handle_startendtag(self, tag, attrs):
        if tag in self.SKIP:
            return
        if tag in self.BLOCK:
            self.parts.append("\n")
        if tag in ("td", "th"):
            self.parts.append(" | ")

    def close(self):
        self._in_title = False
        super().close()

    def handle_data(self, data):
        if self.skip:
            return
        if getattr(self, "_in_title", False):
            self.title += data
            return
        self.parts.append(data)

    def text(self) -> str:
        t = "".join(self.parts)
        t = re.sub(r"[ \t\u00a0]+", " ", t)
        t = re.sub(r"\n\s*\n+", "\n", t)
        return t.strip()


_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_6TO4_RELAY_NET = ipaddress.ip_network("192.88.99.0/24")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")


def _is_public_ip(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if getattr(ip, "is_site_local", False):
            return False
        if ip in _NAT64_LOCAL_NET:
            return False
        # 弃用的 IPv4 兼容 IPv6 地址 ::w.x.y.z（不含 :: 和 ::1）
        ip_int = int(ip)
        if (ip_int >> 32) == 0:
            return False
        embedded = []
        if ip.ipv4_mapped is not None:
            embedded.append(ip.ipv4_mapped)
        if ip.sixtofour is not None:
            embedded.append(ip.sixtofour)
        if ip.teredo is not None:
            embedded.extend(ip.teredo)
        if ip in _NAT64_NET:
            embedded.append(ipaddress.IPv4Address(ip_int & 0xFFFFFFFF))
        for emb in embedded:
            if not _is_public_ip(emb):
                return False
    elif isinstance(ip, ipaddress.IPv4Address):
        if ip in _6TO4_RELAY_NET or ip in _BENCHMARK_NET:
            return False
    return bool(ip.is_global) and not (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def _is_public(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError("域名无法解析：%s" % host) from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not _is_public_ip(ip):
            return False
    return bool(infos)


_DEFAULT_IS_PUBLIC = _is_public


def _normalize_http_url(url: str) -> str:
    """规范化 IRI（中文域名转 IDNA，非 ASCII 路径/查询参数百分号编码）。"""
    u_str = (url or "").strip()
    if not re.match(r"^https?://", u_str, re.I):
        raise ValueError("只支持 http:// 或 https:// 网址")
    sp = urlsplit(u_str)
    host = (sp.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("不允许访问本机或内网地址")
    try:
        port = sp.port
    except ValueError as exc:
        raise ValueError("网址端口无效") from exc
    try:
        host_ascii = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("域名无法解析：%s" % host) from exc
    netloc = "[%s]" % host_ascii if ":" in host_ascii else host_ascii
    if port is not None:
        netloc = "%s:%d" % (netloc, port)
    path = quote(sp.path or "", safe="/:@!$&'()*+,;=-._~%")
    query = quote(sp.query or "", safe="=/:@!$&'()*+,;?-._~%")
    fragment = quote(sp.fragment or "", safe="=/:@!$&'()*+,;?-._~%")
    return urlunsplit((sp.scheme.lower(), netloc, path, query, fragment))


def _validate_public_url(url: str) -> str:
    """校验 URL 为公网 http/https 并完成 ASCII 规范化；失败抛 ValueError。"""
    norm_url = _normalize_http_url(url)
    host = (urlsplit(norm_url).hostname or "").lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise ValueError("不允许访问本机或内网地址")
    if not _is_public(host):
        raise ValueError("不允许访问本机或内网地址")
    return norm_url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """每一跳重定向发包前都校验目标是否为公网 http/https，防 SSRF 绕过。"""
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urljoin(req.full_url, newurl or "")
        target = _validate_public_url(target)
        return super().redirect_request(req, fp, code, msg, headers, target)


def _connect_public_socket(host: str, port: int, timeout, source_address=None):
    """解析一次 DNS 并校验目标 IP 为公网后直连该 IP，消除 DNS rebinding TOCTOU。"""
    clean_host = (host or "").strip().strip("[]").lower().rstrip(".")
    if not clean_host or clean_host in ("localhost", "localhost.localdomain") or clean_host.endswith(".local"):
        raise ValueError("不允许访问本机或内网地址")
    try:
        infos = socket.getaddrinfo(clean_host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("域名无法解析：%s" % clean_host) from exc
    if not infos:
        raise ValueError("域名无法解析：%s" % clean_host)
    if _is_public is not _DEFAULT_IS_PUBLIC:
        if not _is_public(clean_host):
            raise ValueError("不允许访问本机或内网地址")
    else:
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not _is_public_ip(ip):
                raise ValueError("不允许访问本机或内网地址")
    last_err = None
    for af, socktype, proto, _canonname, sa in infos:
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                sock.close()
    if last_err is not None:
        raise last_err
    raise OSError("无法连接目标地址")


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = _connect_public_socket(self.host, self.port, self.timeout, self.source_address)
        if self._tunnel_host:
            self._tunnel()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        raw_sock = _connect_public_socket(self.host, self.port, self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = raw_sock
            self._tunnel()
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


def _read_bounded_deadline(resp, max_bytes: int, timeout: float) -> bytes:
    """按字节上限与总墙钟超时读取响应体，防止慢滴攻击拖死工作线程。"""
    deadline = time.monotonic() + max(1.0, float(timeout or TIMEOUT))
    chunks = []
    total = 0
    while total < max_bytes:
        if time.monotonic() > deadline:
            raise TimeoutError("读取网页正文超时")
        part = resp.read(min(65536, max_bytes - total))
        if not part:
            break
        chunks.append(part)
        total += len(part)
    return b"".join(chunks)


def _make_opener():
    return urllib.request.build_opener(
        _PinnedHTTPHandler(),
        _PinnedHTTPSHandler(context=ssl.create_default_context()),
        _SafeRedirectHandler(),
    )


def _decompress_raw(raw: bytes, headers) -> Tuple[bytes, str]:
    ctype = (headers.get("Content-Type", "") if headers else "") or ""
    cenc = (headers.get("Content-Encoding", "") if headers else "").lower().strip()
    data = raw or b""
    if "gzip" in cenc or data[:2] == b"\x1f\x8b":
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data, MAX_BYTES + 1)
            if decomp:
                data = decomp
        except Exception:
            pass
    elif "deflate" in cenc:
        try:
            data = zlib.decompressobj().decompress(data, MAX_BYTES + 1)
        except Exception:
            try:
                data = zlib.decompressobj(-zlib.MAX_WBITS).decompress(data, MAX_BYTES + 1)
            except Exception:
                pass
    if len(data) > MAX_BYTES:
        data = data[:MAX_BYTES]
    return data, ctype


_BINARY_CTYPES = (
    "image/", "audio/", "video/", "font/",
    "application/octet-stream", "application/zip",
    "application/gzip", "application/x-gzip", "application/x-tar",
    "application/x-7z-compressed",
    "application/x-rar", "application/vnd.android.package-archive",
)


def _is_pdf_bytes(data: bytes, ctype: str) -> bool:
    return ("application/pdf" in (ctype or "").lower()) or data.startswith(b"%PDF-")


def _is_binary_bytes(data: bytes, ctype: str) -> bool:
    low_ct = (ctype or "").lower().strip()
    if any(low_ct.startswith(p) for p in _BINARY_CTYPES):
        return True
    if (data.startswith(b"\x89PNG\r\n\x1a\n")
            or data.startswith(b"\xff\xd8\xff")
            or data.startswith((b"GIF87a", b"GIF89a"))
            or data.startswith(b"PK\x03\x04")):
        return True
    return False


def _extract_pdf_bytes(data: bytes) -> str:
    try:
        import pypdf  # type: ignore
        reader = pypdf.PdfReader(io.BytesIO(data))
        return "\n".join((pg.extract_text() or "") for pg in reader.pages).strip()
    except Exception:
        pass
    try:
        import fitz  # type: ignore
        doc = fitz.open(stream=data, filetype="pdf")
        return "\n".join(pg.get_text() for pg in doc).strip()
    except Exception:
        pass
    return ""


def _decode_body(raw: bytes, headers, *, decompress: bool = True) -> Tuple[str, str]:
    """解压 gzip/deflate（带 2MB 上限）并探测真实字符集（gb2312/gbk → gb18030）。"""
    if decompress:
        data, ctype = _decompress_raw(raw, headers)
    else:
        data = raw or b""
        ctype = (headers.get("Content-Type", "") if headers else "") or ""

    enc = ""
    m = re.search(r"charset\s*=\s*['\"]?([\w-]+)", ctype, re.I)
    if m:
        enc = m.group(1).lower()
    else:
        head_latin = data[:16384].decode("latin-1", errors="ignore")
        m2 = re.search(r"<meta[^>]+charset\s*=\s*['\"]?\s*([\w-]+)", head_latin, re.I)
        if m2:
            enc = m2.group(1).lower()
    if enc in ("gb2312", "gbk", "gb-2312"):
        enc = "gb18030"
    if not enc:
        if data.startswith(b"\xef\xbb\xbf"):
            enc = "utf-8-sig"
        elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
            enc = "utf-16"
        else:
            is_utf8 = False
            for trim in (0, 1, 2, 3):
                if len(data) < trim:
                    continue
                sample = data[:len(data) - trim] if trim else data
                try:
                    sample.decode("utf-8")
                    is_utf8 = True
                    break
                except UnicodeDecodeError:
                    continue
            enc = "utf-8" if is_utf8 else "gb18030"
    try:
        decoded = data.decode(enc, errors="replace")
    except LookupError:
        decoded = data.decode("utf-8", errors="replace")
    return decoded, ctype


def _parse_html(decoded: str, ctype: str) -> Tuple[str, str, bool]:
    is_html = ("html" in (ctype or "").lower()) or ("<html" in decoded[:2000].lower())
    if not is_html:
        return decoded.strip(), "", False
    p = _Text()
    p.feed(decoded)
    return p.text(), p.title.strip(), True


def fetch_text(url: str, timeout: int = TIMEOUT) -> Dict:
    """返回 {ok, url, title, text, chars}；失败抛 ValueError。"""
    url = _validate_public_url(url)
    host = (urlsplit(url).hostname or "").lower()
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        },
    )
    opener = _make_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = _read_bounded_deadline(resp, MAX_BYTES, timeout)
            headers = resp.headers
            final = resp.geturl()
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        raise ValueError("网页返回 HTTP %s" % code) from exc
    except urllib.error.URLError as exc:
        raise ValueError("网页无法访问：%s" % getattr(exc, "reason", exc)) from exc
    except (TimeoutError, socket.timeout, http.client.HTTPException, OSError, UnicodeError) as exc:
        raise ValueError("网页无法访问：%s" % exc) from exc
    # 回跳到内网的跳转兜底再查一次
    fh = (urlsplit(final).hostname or "").lower()
    if fh and fh != host and not _is_public(fh):
        raise ValueError("网页跳转到了本机或内网地址，已拒绝")
    data, ctype = _decompress_raw(raw, headers)
    if _is_pdf_bytes(data, ctype):
        text = _extract_pdf_bytes(data)
        if not text:
            raise ValueError("PDF 网页无法提取正文，请下载后上传")
        return {"ok": True, "url": final, "title": "PDF",
                "text": text[:200000], "chars": len(text)}
    if _is_binary_bytes(data, ctype):
        raise ValueError("不支持非文本网页内容")
    decoded, ctype = _decode_body(data, {"Content-Type": ctype}, decompress=False)
    text, title, _ = _parse_html(decoded, ctype)
    if not text:
        raise ValueError("网页里没有可读取的正文")
    return {"ok": True, "url": final, "title": title[:120],
            "text": text[:200000], "chars": len(text)}


def probe_url(url: str, timeout: int = 8) -> Dict:
    """探测单个政策内链接的可达性与对端正文（永不抛异常）。

    返回字段：url, finalUrl, isHttps, httpStatus, reachable, status, statusLabel,
    title, chars, text, error。
    """
    orig = (url or "").strip()
    is_https = orig.lower().startswith("https://")
    base = {
        "url": orig,
        "finalUrl": orig,
        "isHttps": is_https,
        "httpStatus": None,
        "reachable": False,
        "status": "broken",
        "statusLabel": "无法访问",
        "title": "",
        "chars": 0,
        "text": "",
        "error": "",
    }
    try:
        checked = _validate_public_url(orig)
    except ValueError as exc:
        msg = str(exc)
        if "本机或内网" in msg or "只支持" in msg:
            base.update(status="blocked_local", statusLabel="已拦截（非公网地址）", error=msg[:200])
        else:
            base.update(status="broken", statusLabel="无法解析域名", error=msg[:200])
        return base

    req = urllib.request.Request(
        checked,
        headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,text/plain,*/*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        },
    )
    opener = _make_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            http_status = getattr(resp, "status", None) or getattr(resp, "code", 200)
            raw = _read_bounded_deadline(resp, MAX_BYTES, timeout)
            headers = resp.headers
            final = resp.geturl() or checked
    except ValueError as exc:
        msg = str(exc)
        if "本机或内网" in msg or "只支持" in msg:
            base.update(status="blocked_local", statusLabel="跳转至非公网地址，已拦截", error=msg[:200])
        else:
            base.update(status="broken", statusLabel="无法访问", error=msg[:200])
        return base
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        final = getattr(exc, "url", None) or checked
        try:
            exc.close()
        except Exception:
            pass
        base["finalUrl"] = final
        base["isHttps"] = final.lower().startswith("https://")
        base["httpStatus"] = code
        if code in (401, 403, 429):
            base.update(
                reachable=None,
                status="restricted",
                statusLabel="访问受限（HTTP %d，需浏览器复核）" % code,
                error="HTTP %d" % code,
            )
        else:
            base.update(
                reachable=False,
                status="broken",
                statusLabel="无法访问（HTTP %d）" % code,
                error="HTTP %d" % code,
            )
        return base
    except (TimeoutError, socket.timeout) as exc:
        base.update(status="timeout", statusLabel="访问超时", error=str(exc)[:200] or "timeout")
        return base
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            base.update(status="timeout", statusLabel="访问超时", error=str(reason)[:200])
        elif isinstance(reason, ValueError) and "本机或内网" in str(reason):
            base.update(status="blocked_local", statusLabel="已拦截（非公网地址）", error=str(reason)[:200])
        else:
            base.update(status="broken", statusLabel="无法访问", error=str(reason)[:200])
        return base
    except Exception as exc:
        base.update(status="broken", statusLabel="无法访问", error=str(exc)[:200])
        return base

    # 跳转目标最终兜底校验 + 解码（确保永不抛异常）
    try:
        fh = (urlsplit(final).hostname or "").lower()
        if fh and not _is_public(fh):
            base.update(
                finalUrl=final,
                isHttps=final.lower().startswith("https://"),
                status="blocked_local",
                statusLabel="跳转至非公网地址，已拦截",
                error="跳转目标为非公网地址",
            )
            return base
        data, ctype = _decompress_raw(raw, headers)
        if _is_pdf_bytes(data, ctype):
            pdf_text = _extract_pdf_bytes(data)
            base["finalUrl"] = final
            base["isHttps"] = final.lower().startswith("https://")
            base["httpStatus"] = int(http_status) if http_status is not None else 200
            base["title"] = "PDF"
            base["reachable"] = True
            if pdf_text:
                base["chars"] = len(pdf_text)
                base["text"] = pdf_text[:MAX_PROBE_TEXT]
                sample = pdf_text[:15000].lower()
                hits = sum(1 for kw in _POLICY_KEYWORDS if kw.lower() in sample)
                base.update(
                    status="ok_policy" if hits >= 2 else "ok_other",
                    statusLabel="可访问（PDF政策/声明）" if hits >= 2 else "可访问（PDF文档）",
                )
            else:
                base.update(status="ok_other", statusLabel="PDF文件（需浏览器复核）", chars=0, text="")
            return base
        if _is_binary_bytes(data, ctype):
            base["finalUrl"] = final
            base["isHttps"] = final.lower().startswith("https://")
            base["httpStatus"] = int(http_status) if http_status is not None else 200
            base.update(reachable=True, status="ok_other", statusLabel="非网页二进制资源", chars=0, text="")
            return base
        decoded, ctype = _decode_body(data, {"Content-Type": ctype}, decompress=False)
        text, title, is_html = _parse_html(decoded, ctype)
    except Exception as exc:
        msg = str(exc)[:200]
        if "本机或内网" in msg:
            base.update(status="blocked_local", statusLabel="跳转至非公网地址，已拦截", error=msg)
        else:
            base.update(status="broken", statusLabel="无法访问", error=msg)
        return base
    base["finalUrl"] = final
    base["isHttps"] = final.lower().startswith("https://")
    base["httpStatus"] = int(http_status) if http_status is not None else 200
    base["title"] = title[:120]
    base["chars"] = len(text)
    base["text"] = text[:MAX_PROBE_TEXT]
    base["reachable"] = True

    if is_html and len(text.strip()) < 80 and "<script" in decoded.lower():
        base.update(status="ok_spa", statusLabel="页面需JS渲染（需浏览器复核）")
        return base

    sample = (title + "\n" + text[:15000]).lower()
    hits = sum(1 for kw in _POLICY_KEYWORDS if kw.lower() in sample)
    if hits >= 2:
        base.update(status="ok_policy", statusLabel="可访问（政策/声明）")
    else:
        base.update(status="ok_other", statusLabel="可访问（非典型政策页）")
    return base
