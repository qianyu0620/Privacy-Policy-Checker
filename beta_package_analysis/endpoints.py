# -*- coding: utf-8 -*-
"""包内 HTTP/HTTPS 网络端点与域名提取器（纯标准库，只读）。"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from typing import Any, Dict, Iterable, List
from urllib.parse import urlsplit

_URL_BYTES_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,240}")
_URL_STR_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,240}")
_GLUED_URL_SPLIT_RE = re.compile(r"[;,|]+(?=https?://)", re.I)

_BOILERPLATE_DOMAINS = frozenset({
    "schemas.android.com",
    "schemas.xmlsoap.org",
    "xmlns.jcp.org",
    "java.sun.com",
    "openjdk.java.net",
    "jaxb.dev.java.net",
    "mybatis.org",
    "www.mybatis.org",
    "springframework.org",
    "www.springframework.org",
    "hibernate.org",
    "www.hibernate.org",
    "jboss.org",
    "www.jboss.org",
    "codehaus.org",
    "www.codehaus.org",
    "qos.ch",
    "www.qos.ch",
    "joda.org",
    "www.joda.org",
    "reactivex.io",
    "developer.android.com",
    "source.android.com",
    "developers.google.com",
    "connectivitycheck.gstatic.com",
    "clients3.google.com",
    "captive.apple.com",
    "github.com",
    "raw.githubusercontent.com",
    "gitee.com",
    "npmjs.org",
    "www.npmjs.org",
    "npmjs.com",
    "reactjs.org",
    "vuejs.org",
    "angular.io",
    "nodejs.org",
    "python.org",
    "www.python.org",
    "iana.org",
    "www.iana.org",
    "unicode.org",
    "www.unicode.org",
    "mit.edu",
    "www.w3.org",
    "w3.org",
    "ns.adobe.com",
    "xml.org",
    "www.xml.org",
    "xmlns.com",
    "purl.org",
    "openxmlformats.org",
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "apache.org",
    "www.apache.org",
    "maven.apache.org",
    "opensource.org",
    "www.opensource.org",
    "gnu.org",
    "www.gnu.org",
    "creativecommons.org",
    "eclipse.org",
    "www.eclipse.org",
    "mozilla.org",
    "www.mozilla.org",
    "slf4j.org",
    "www.slf4j.org",
    "loopj.com",
    "ietf.org",
    "tools.ietf.org",
    "rfc-editor.org",
    "www.apple.com",
    "apple.com",
    "developer.apple.com",
    "itunes.apple.com",
    "ocsp.apple.com",
    "crl.apple.com",
    "www.example.com",
    "example.com",
    "example.org",
    "example.net",
})

_NON_GLOBAL_NETS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_TEMPLATE_URL_RE = re.compile(r"(?:%[sdifuxX]|%\{|\$\{|\{\{|\{0\}|\{\d+\})")
_STATIC_ASSET_EXT_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|eot|css|map)(?:$|\?)", re.I)

_DOC_URL_SUBSTRINGS = (
    "lbs.amap.com/api/android-location-sdk/guide/",
    "lbs.amap.com/api/",
    "lbsyun.baidu.com/",
    "lbs.qq.com/",
    "developer.huawei.com/",
    "developers.weixin.qq.com/",
    "open.weixin.qq.com/cgi-bin/showdocument",
)

_TRAILING_TRIM = ".,;:!?)>]}'\"\\`"
MAX_URLS = 120
MAX_DOMAINS = 80


def _clean_url(raw: str) -> str:
    u = (raw or "").strip()
    while u and u[-1] in _TRAILING_TRIM:
        # 保留成对括号里的路径参数
        if u[-1] == ")" and u.count("(") >= u.count(")"):
            break
        u = u[:-1]
    return u


def _valid_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if not h or len(h) > 253:
        return False
    if any(ch in h for ch in ("%", "{", "}", "$", "*", "\\", "'", '"')):
        return False
    if h in ("localhost", "localhost.localdomain", "0.0.0.0") or h.endswith(".local"):
        return False
    if h in _BOILERPLATE_DOMAINS:
        return False
    if any(h.endswith("." + b) for b in (
        "schemas.android.com", "schemas.xmlsoap.org", "w3.org", "ns.adobe.com",
        "openxmlformats.org", "schemas.microsoft.com", "apple.com", "apache.org",
        "gnu.org", "ietf.org", "springframework.org", "hibernate.org", "eclipse.org",
    )):
        return False
    try:
        ip = ipaddress.ip_address(h)
        if not getattr(ip, "is_global", True):
            return False
        if (ip.is_private or ip.is_loopback or ip.is_unspecified
                or ip.is_link_local or ip.is_multicast or ip.is_reserved):
            return False
        if isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _NON_GLOBAL_NETS):
            return False
        return True
    except ValueError:
        pass
    # 域名至少含一个点且字符合法
    if "." not in h or ".." in h:
        return False
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", h):
        return False
    tld = h.rsplit(".", 1)[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    # 拦截明显非域名的代码/资源片段（如 .js/.xml/.json/.png）
    if tld in ("js", "ts", "css", "html", "htm", "xml", "json", "png", "jpg", "jpeg", "gif", "svg", "webp", "so", "dex", "class", "java"):
        return False
    return True


def extract_endpoints(items: Iterable[Any], *, max_urls: int = MAX_URLS, max_domains: int = MAX_DOMAINS) -> Dict[str, List[str]]:
    """从字符串或字节流迭代中提取去重后的 URL、明文 HTTP URL 与域名频率列表。"""
    urls_seen = set()
    urls: List[str] = []
    https_urls: List[str] = []
    http_urls: List[str] = []
    domain_counts: Counter[str] = Counter()

    for item in items:
        if not item:
            continue
        if isinstance(item, (bytes, bytearray)):
            cands = (m.group(0).decode("ascii", "ignore") for m in _URL_BYTES_RE.finditer(item))
        elif isinstance(item, str):
            cands = (m.group(0) for m in _URL_STR_RE.finditer(item))
        else:
            continue
        for raw_cand in cands:
            for cand in _GLUED_URL_SPLIT_RE.split(raw_cand):
                u = _clean_url(cand)
                if len(u) < 10:
                    continue
                if _TEMPLATE_URL_RE.search(u):
                    continue
                if any(doc_s in u.lower() for doc_s in _DOC_URL_SUBSTRINGS):
                    continue
                try:
                    sp = urlsplit(u)
                except ValueError:
                    continue
                scheme = (sp.scheme or "").lower()
                if scheme not in ("http", "https"):
                    continue
                host = (sp.hostname or "").strip().lower().rstrip(".")
                if not _valid_host(host):
                    continue
                domain_counts[host] += 1
                if u not in urls_seen and len(urls) < max_urls:
                    urls_seen.add(u)
                    urls.append(u)
                    if scheme == "https":
                        https_urls.append(u)
                    elif not _STATIC_ASSET_EXT_RE.search(sp.path or ""):
                        http_urls.append(u)

    domains = [d for d, _ in domain_counts.most_common(max_domains)]
    return {
        "urls": urls,
        "httpsUrls": https_urls,
        "httpUrls": http_urls,
        "domains": domains,
    }


def merge_endpoints(*reports: Dict[str, Any]) -> Dict[str, List[str]]:
    """合并多个 extract_endpoints 返回值。"""
    urls_seen = set()
    urls: List[str] = []
    https_urls: List[str] = []
    http_urls: List[str] = []
    domain_counts: Counter[str] = Counter()
    for rep in reports:
        if not isinstance(rep, dict):
            continue
        for u in rep.get("urls") or []:
            if not isinstance(u, str) or u in urls_seen:
                continue
            if len(urls) < MAX_URLS:
                urls_seen.add(u)
                urls.append(u)
                if u.lower().startswith("https://"):
                    https_urls.append(u)
                elif u.lower().startswith("http://"):
                    http_urls.append(u)
        for d in rep.get("domains") or []:
            if isinstance(d, str) and d:
                domain_counts[d.lower()] += 1
    return {
        "urls": urls,
        "httpsUrls": https_urls,
        "httpUrls": http_urls,
        "domains": [d for d, _ in domain_counts.most_common(MAX_DOMAINS)],
    }


__all__ = ["extract_endpoints", "merge_endpoints", "MAX_URLS", "MAX_DOMAINS"]
