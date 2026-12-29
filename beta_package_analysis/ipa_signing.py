# -*- coding: utf-8 -*-
"""iOS 侧基本信息：证书主题与体积。

报告 2.1 表 iOS 那份要的「签名信息」在真实产出里写的是
`C=China,ST=Liaoning,L=Dalian,O=mibd,OU=eucp,CN=lsy` —— 注意与 Android 那份
（`CN=lsy, OU=eucp, ..., C=China`）**顺序相反、且逗号后不带空格**。
作者是从 keytool/DER 口直接贴的 DER 顺序。这里按各自口径输出，不强行统一。

证书来源只有一处：`Payload/<App>.app/embedded.mobileprovision`
（一个 CMS/PKCS#7 容器，中间夹着 XML plist，`DeveloperCertificates` 里是
一串 DER 证书）。**没有它就没有签名信息** —— App Store 下发的包已经剥离了
描述文件，这种情况留空，不猜。
"""

from __future__ import annotations

import plistlib
import re
import zipfile
from typing import Any, Dict, List, Optional

from .asn1 import DerError, parse_certificate
from .limits import ZIP_ERRORS, read_zip_member
from .safety import safe_name
# 自签名/过期/人话说明的判定与 Android 侧共用一套，避免两边口径漂移。
from .signing import _is_expired, _is_self_signed, _summary


def _plist_from_mobileprovision(blob: bytes) -> Optional[Dict[str, Any]]:
    """从 CMS 容器里抠出那段 XML plist。"""
    start = blob.find(b"<?xml")
    end = blob.find(b"</plist>")
    if start < 0 or end < 0 or end <= start:
        return None
    try:
        out = plistlib.loads(blob[start:end + len(b"</plist>")])
        return out if isinstance(out, dict) else None
    except Exception:  # plist 损坏/非 XML 编码，都只是「没读到」
        return None


def _find_mobileprovision(names: List[str]) -> str:
    """找主 App 的描述文件。extension / watch 等子 target 的会排在后面。"""
    cands = [n for n in names
             if safe_name(n) and n.startswith("Payload/") and n.endswith(".app/embedded.mobileprovision")]
    if not cands:
        return ""
    # 路径层级最浅的就是主 App（Payload/X.app/embedded.mobileprovision）
    cands.sort(key=lambda s: (s.count("/"), len(s)))
    return cands[0]


def _dn_no_space(cert: Dict[str, Any]) -> str:
    """iOS 报告口径：DER 顺序（C 在前）、逗号后不留空格。

    优先使用 asn1.parse_certificate 提供的结构化 subjectPairs，
    避免组织名含逗号（如 O=Example, Inc.）被拆散颠倒。
    """
    pairs = cert.get("subjectPairs")
    if isinstance(pairs, list) and pairs:
        return ",".join("%s=%s" % (k, v) for k, v in pairs)
    subject = cert.get("subject") or ""
    if not subject:
        return ""
    parts = [p.strip() for p in re.split(
        r",\s*(?=[A-Za-z][A-Za-z0-9.]*=|\d+(?:\.\d+)+=)", subject
    ) if p.strip()]
    parts.reverse()
    return ",".join(parts)


def extract_signature_ipa(zf: zipfile.ZipFile) -> Dict[str, Any]:
    """返回 {signatureInfo, certs, primary, teamName, expiration, selfSigned,
    expired, summary, error}。

    `selfSigned / expired / summary` 与 Android 侧同源同判（signing.py），
    报告 2.1 信息清单两边都要求填。
    """
    out: Dict[str, Any] = {
        "signatureInfo": "",
        "certs": [],
        "primary": None,
        "teamName": "",
        "expiration": "",
        "selfSigned": None,
        "expired": None,
        "summary": "",
        "error": "",
    }
    name = _find_mobileprovision(zf.namelist())
    if not name:
        # App Store 包没有描述文件：这不是错误，是本就读不到
        out["error"] = "包里没有 embedded.mobileprovision（App Store 版本通常已剥离），无法读出签名证书"
        return out
    try:
        blob = read_zip_member(zf, name, 16 * 1024 * 1024)
    except (KeyError, *ZIP_ERRORS) as exc:
        out["error"] = "读取描述文件失败：%s" % exc
        return out

    pl = _plist_from_mobileprovision(blob)
    if not pl:
        out["error"] = "描述文件里找不到 plist（可能不是标准 mobileprovision）"
        return out

    out["teamName"] = str(pl.get("TeamName") or "")
    exp = pl.get("ExpirationDate")
    if exp is not None:
        try:
            out["expiration"] = exp.strftime("%Y-%m-%d")
        except AttributeError:
            out["expiration"] = str(exp)

    certs_raw = pl.get("DeveloperCertificates")
    if isinstance(certs_raw, list):
        for der in certs_raw:
            if not isinstance(der, (bytes, bytearray)):
                continue
            try:
                info = parse_certificate(der)
            except DerError:
                continue
            out["certs"].append(info)

    if out["certs"]:
        # 多张证书时取第一张（描述文件里主开发者证书排在最前）
        out["primary"] = out["certs"][0]
        out["signatureInfo"] = _dn_no_space(out["primary"])
    else:
        out["error"] = "描述文件里没有可解析的开发者证书"

    out["selfSigned"] = _is_self_signed(out["primary"])
    out["expired"] = _is_expired(out["primary"])
    out["summary"] = _summary(out)
    if out["teamName"]:
        out["summary"] = (out["summary"] + " · " if out["summary"] else "") + \
            "团队 " + out["teamName"]
    return out
