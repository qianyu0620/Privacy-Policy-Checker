# -*- coding: utf-8 -*-
"""抓取一个网页并转成纯文本（用于「第三方 SDK 清单」网址）。

模型本身不能上网：由本机把网页抓下来、去标签，再把正文交给模型研判。
只放行公网 http/https：内网地址、回环、链路本地一律拒绝，防止把本机服务暴露给提示词。
"""
import ipaddress
import re
import socket
import urllib.error
import urllib.request
from html.parser import HTMLParser
from typing import Dict

MAX_BYTES = 2 * 1024 * 1024
TIMEOUT = 15
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) PrivacyPolicyChecker/1.4"


class _Text(HTMLParser):
    SKIP = {"script", "style", "noscript", "svg", "head", "template"}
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

    def handle_data(self, data):
        if self.skip:
            return
        self.parts.append(data)
        if getattr(self, "_in_title", False):
            self.title += data

    def text(self) -> str:
        t = "".join(self.parts)
        t = re.sub(r"[ \t\u00a0]+", " ", t)
        t = re.sub(r"\n\s*\n+", "\n", t)
        return t.strip()


def _is_public(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError("域名无法解析：%s" % host) from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False
    return bool(infos)


def fetch_text(url: str, timeout: int = TIMEOUT) -> Dict:
    """返回 {ok, url, title, text, chars}；失败抛 ValueError。"""
    url = (url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        raise ValueError("只支持 http:// 或 https:// 网址")
    from urllib.parse import urlsplit
    u = urlsplit(url)
    host = (u.hostname or "").lower()
    if not host or host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise ValueError("不允许访问本机或内网地址")
    if not _is_public(host):
        raise ValueError("不允许访问本机或内网地址")
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BYTES)
            ctype = resp.headers.get("Content-Type", "")
            final = resp.geturl()
    except urllib.error.HTTPError as exc:
        raise ValueError("网页返回 HTTP %s" % exc.code) from exc
    except urllib.error.URLError as exc:
        raise ValueError("网页无法访问：%s" % getattr(exc, "reason", exc)) from exc
    # 回跳到内网的跳转也要拦
    fh = urlsplit(final).hostname or ""
    if fh and fh != host and not _is_public(fh):
        raise ValueError("网页跳转到了本机或内网地址，已拒绝")
    m = re.search(r"charset=([\w-]+)", ctype)
    enc = (m.group(1) if m else "utf-8").lower()
    try:
        html = raw.decode(enc, errors="replace")
    except LookupError:
        html = raw.decode("utf-8", errors="replace")
    if "html" not in ctype and "<html" not in html[:2000].lower():
        text = html
        title = ""
    else:
        p = _Text()
        p.feed(html)
        text, title = p.text(), p.title.strip()
    if not text:
        raise ValueError("网页里没有可读取的正文")
    return {"ok": True, "url": final, "title": title[:120],
            "text": text[:200000], "chars": len(text)}
