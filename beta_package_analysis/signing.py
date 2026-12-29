# -*- coding: utf-8 -*-
"""APK 签名信息提取：签名方案、证书主题、指纹。

报告 2.1 表的「签名信息」在真实产出里填的是证书主题全名
（`CN=lsy, OU=eucp, O=mibd, L=Dalian, ST=Liaoning, C=China`），
本模块就是为这一格服务。顺带给出签名方案、证书指纹和密钥长度，
因为它们决定了「换证书重打包会不会被安装器挡住」这类实务判断。

三种签名方案的证书来源不同，**优先级从高到低**：
  v3/v2 —— APK Signing Block 里（Android 7+ 主用，改 zip 内容不影响它）
  v1     —— META-INF/*.RSA|DSA|EC（PKCS#7，老方案，改内容必须重签 MANIFEST.MF）
取第一个读得出证书的，并如实记下是哪一种。

**不做验签**。证书里写的任何东西都可能是伪造的；本模块只负责「证书里
写了什么」，sigValid 一栏恒为 None，交给人用 apksigner 判定。
"""

from __future__ import annotations

import struct
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .asn1 import DerError, children, parse_certificate, read_tlv
from .limits import ZIP_ERRORS, read_zip_member
from .safety import safe_name

# APK Signing Block 的魔数，位于块尾 16 字节
_MAGIC = b"APK Sig Block 42"

# 块内各 ID → 方案名
_BLOCK_IDS = {
    0x7109871A: "v2",
    0xF05368C0: "v3",
    0x1B93AD61: "v3.1",
}

# v1 签名文件后缀（PKCS#7 容器）
_V1_SUFFIXES = (".RSA", ".DSA", ".EC")


def _read_signing_block(zf: zipfile.ZipFile) -> Optional[bytes]:
    """从 APK 里捞出 APK Signing Block 的原始字节，没有则 None。

    结构：[uint64 size][pairs...][uint64 size][16 字节魔数]
    块紧贴在中央目录之前，所以要靠 EOCD 反推位置，不能顺序扫。
    """
    try:
        # zipfile 把中央目录的起始偏移记在 start_dir 上；签名块就贴在它前面。
        # 不能顺序扫文件头——签名块在包尾部，且长度可达数 MB。
        eocd_off = getattr(zf, "start_dir", None)
        if not eocd_off or eocd_off < 32:
            return None
        # 魔数在中央目录起点前 16 字节
        zf.fp.seek(eocd_off - 16)
        if zf.fp.read(16) != _MAGIC:
            return None
        zf.fp.seek(eocd_off - 24)
        (blk_size,) = struct.unpack("<Q", zf.fp.read(8))
        if blk_size < 24 or blk_size > 16 * 1024 * 1024:
            return None
        start = eocd_off - blk_size - 8
        if start < 0:
            return None
        zf.fp.seek(start)
        return zf.fp.read(blk_size + 8)
    except (OSError, struct.error, AttributeError, ValueError):
        return None


def _certs_from_block(blob: bytes) -> List[Dict[str, Any]]:
    """从 APK Signing Block 里按 ID 取出各方案的证书链。"""
    out: List[Dict[str, Any]] = []
    if len(blob) < 24:
        return out
    # 首尾各有一个 uint64 长度，中间是若干 (len, id, value)
    pos = 8
    end = len(blob) - 24
    while pos + 12 <= end:
        try:
            (ln,) = struct.unpack("<Q", blob[pos:pos + 8])
        except struct.error:
            break
        if ln < 4 or pos + 8 + ln > len(blob):
            break
        (pid,) = struct.unpack("<I", blob[pos + 8:pos + 12])
        value = blob[pos + 12:pos + 8 + ln]
        scheme = _BLOCK_IDS.get(pid)
        if scheme:
            for cert in _certs_from_scheme_value(value):
                out.append({"scheme": scheme, "cert": cert})
        pos += 8 + ln
    return out


def _lp(buf: bytes) -> List[bytes]:
    """切「uint32 小端长度 + 内容」序列。APK v2/v3 每一步都是这个形状。"""
    out: List[bytes] = []
    i = 0
    while i + 4 <= len(buf):
        (ln,) = struct.unpack("<I", buf[i:i + 4])
        if ln > len(buf) - i - 4:
            break
        out.append(buf[i + 4:i + 4 + ln])
        i += 4 + ln
    return out


def _certs_from_scheme_value(value: bytes) -> List[bytes]:
    """v2/v3 的 scheme value → 证书 DER 列表。

    嵌套层次（少剥/多剥一层都会拿到空列表，实测踩过）：
        value          = lp( signers )
        signers        = lp( signer )
        signer         = u32 len + signed_data + u32 len + signatures + u32 len + publicKey
        signed_data    = lp( digests, certificates, additionalAttributes )
        certificates   = lp( 每张证书的 DER )
    """
    certs: List[bytes] = []
    for signers in _lp(value):
        for signer in _lp(signers):
            # signer 不是纯 lp 序列：第一个字段才是 signed_data，
            # 后面两个（signatures / publicKey）与证书无关，剥到第一个就够。
            if len(signer) < 4:
                continue
            (sd_len,) = struct.unpack("<I", signer[:4])
            if sd_len > len(signer) - 4:
                continue
            signed_data = signer[4:4 + sd_len]
            sections = _lp(signed_data)
            # sections[0]=digests、sections[1]=certificates、sections[2]=attributes
            if len(sections) < 2:
                continue
            for der in _lp(sections[1]):
                if der[:1] == b"\x30":
                    certs.append(der)
    return certs


def _certs_from_v1(zf: zipfile.ZipFile) -> List[bytes]:
    """从 META-INF 的 PKCS#7 签名文件里取证书。"""
    out: List[bytes] = []
    for name in zf.namelist():
        if not safe_name(name):
            continue
        if not name.startswith("META-INF/"):
            continue
        if not name.upper().endswith(_V1_SUFFIXES):
            continue
        try:
            blob = read_zip_member(zf, name, 8 * 1024 * 1024)
        except (KeyError, *ZIP_ERRORS):
            continue
        out.extend(_certs_from_pkcs7(blob))
        if out:
            break                                 # 一个签名者的就够了
    return out


def _certs_from_pkcs7(blob: bytes) -> List[bytes]:
    """PKCS#7 SignedData → 证书 DER 列表。"""
    try:
        outer, _ = read_tlv(blob, 0)
        kids = children(blob, outer)
        content = [k for k in kids if k.tag == 0xA0]
        if not content:
            return []
        signed = children(blob, content[0])
        if not signed:
            return []
        parts = children(blob, signed[0])
        # SignedData ::= version, digestAlgorithms, contentInfo, [0] certificates, [1] crls, signerInfos
        for p in parts:
            if p.tag == 0xA0:
                return [blob[c.start:c.cend] for c in children(blob, p)
                        if c.tag == 0x30]
    except (DerError, IndexError):
        return []
    return []


def _is_self_signed(cert: Optional[Dict[str, Any]]) -> Optional[bool]:
    """证书的 subject 与 issuer 完全一致即「自签名」。

    这只是证书里写的字面事实，不等于「真由自己签发」——本模块不验签，
    所以拿不到两边 DN 时返回 None（未知），不要猜成 False。
    """
    if not cert:
        return None
    subject = (cert.get("subject") or "").strip()
    issuer = (cert.get("issuer") or "").strip()
    if not subject or not issuer:
        return None
    return subject == issuer


def _is_expired(cert: Optional[Dict[str, Any]]) -> Optional[bool]:
    """notAfter 早于当前 UTC 时间即已过期；读不到时间返回 None。"""
    if not cert:
        return None
    not_after = (cert.get("notAfter") or "").strip()
    if not not_after:
        return None
    try:
        until = datetime.strptime(not_after, "%Y-%m-%d %H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except ValueError:
        return None
    return until < datetime.now(timezone.utc)


def _summary(out: Dict[str, Any]) -> str:
    """给「报告 2.1 表信息」里签名那一格配一行人话说明。

    报告里那格只写证书主题（与真实产出一致），自签名/密钥位数/有效期放在
    这一行里展示，免得使用者以为「解析没拿到签名」。
    """
    cert = out.get("primary") or {}
    parts: List[str] = []
    if out.get("selfSigned") is True:
        parts.append("自签名证书")
    elif out.get("selfSigned") is False:
        parts.append("CA 签发")
    alg = cert.get("keyAlgorithm")
    bits = cert.get("keyBits")
    if alg:
        parts.append("%s %s 位" % (alg, bits) if bits else str(alg))
    nb, na = cert.get("notBefore"), cert.get("notAfter")
    if nb and na:
        parts.append("有效期 %s 至 %s" % (nb[:10], na[:10]))
    if out.get("expired") is True:
        parts.append("已过期")
    if out.get("schemes"):
        parts.append("签名方案 " + "/".join(out["schemes"]))
    return " · ".join(parts)


def _empty() -> Dict[str, Any]:
    return {
        "schemes": [],
        "certs": [],
        "primary": None,
        # 报告 2.1 表「签名信息」直接写这一格；读不到就留空，不要编
        "signatureInfo": "",
        "sigValid": None,      # 刻意恒为 None：本工具不验签
        "selfSigned": None,    # True/False/None(未知)，见 _is_self_signed
        "expired": None,       # True/False/None(未知)，见 _is_expired
        "summary": "",         # 人话说明，给信息清单与解析结果展示用
        "error": "",
    }


def extract_signature(data: bytes) -> Dict[str, Any]:
    """从 APK 字节里提签名信息。任何一步失败都只记 error，不抛。"""
    try:
        zf = zipfile.ZipFile(_wrap(data))
    except ZIP_ERRORS as exc:
        out = _empty()
        out["error"] = "不是有效 zip：%s" % exc
        return out
    with zf:
        return extract_signature_zip(zf)


def extract_signature_zip(zf: zipfile.ZipFile) -> Dict[str, Any]:
    """已经是打开状态的 ZipFile 时走这条，避免把整个包再读一遍。"""
    out = _empty()
    seen: Dict[str, Dict[str, Any]] = {}

    def _add(der: bytes, scheme: str) -> None:
        """同一张证书在 v2/v3/v1 里会重复出现，按 SHA-256 去重。"""
        try:
            info = parse_certificate(der)
        except DerError:
            return
        digest = info.get("sha256") or ""
        if not digest:
            return
        # 方案名先登记：同一张证书常同时被 v2 和 v1 签，
        # 若放在去重之后，v1 会从 schemes 里消失，看不出双签。
        if scheme and scheme not in out["schemes"]:
            out["schemes"].append(scheme)
        if digest in seen:
            # 已经记过：只补方案名，证书内容不重复展示
            if scheme and scheme not in seen[digest]["schemes"]:
                seen[digest]["schemes"].append(scheme)
            return
        info["schemes"] = [scheme] if scheme else []
        seen[digest] = info

    block = _read_signing_block(zf)
    if block:
        for item in _certs_from_block(block):
            _add(item["cert"], item["scheme"])

    for der in _certs_from_v1(zf):
        _add(der, "v1")

    out["certs"] = list(seen.values())
    if out["certs"]:
        # 报告只填一个主题名，取第一张（新方案优先）
        out["primary"] = out["certs"][0]
        out["signatureInfo"] = out["primary"].get("subject") or ""
    out["selfSigned"] = _is_self_signed(out["primary"])
    out["expired"] = _is_expired(out["primary"])
    out["summary"] = _summary(out)
    return out


def _wrap(data: bytes):
    """zipfile 只吃文件对象；统一包一层 BytesIO，调用方不必关心类型。"""
    import io
    return io.BytesIO(data)


def guess_certificate_name(data: bytes) -> str:
    """便捷函数：只要「签名信息」那一格。"""
    return extract_signature(data).get("signatureInfo") or ""
