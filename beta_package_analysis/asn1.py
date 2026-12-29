# -*- coding: utf-8 -*-
"""极简 DER / ASN.1 读结构器（只用标准库）。

为什么要自己写：报告 2.1 表要填「签名信息」，真实产出里写的是证书主题全名
（`CN=lsy, OU=eucp, O=mibd, L=Dalian, ST=Liaoning, C=China`）。但项目不引第三方
加密库（requirements.txt 只有 docx / openpyxl / lxml），而包解析又要在任何装了
Python 的机器上都能跑，所以这里只实现「把证书里的字段读出来」这一半。

**刻意不做验签**。本模块只如实抽取证书里写着的字段供报告引用，不对签名是否
有效下任何结论——那件事交给 apksigner / jarsigner，工具不冒充它们。
"""

from __future__ import annotations

import hashlib
from typing import List, Tuple


class DerError(ValueError):
    """DER 结构不合法（截断、不定长、tag 超出支持范围等）。"""


class Tlv:
    """一个 TLV。

    `start` 是含 tag 与长度头的起点，`cstart`/`cend` 是内容的起止。
    要把某个子节点单独拎出来当证书解析时，必须用 `start:cend`
    ——只取内容会丢掉头，再喂给 parse_certificate 就是一张烂证书。
    """

    __slots__ = ("tag", "start", "cstart", "cend")

    def __init__(self, tag: int, start: int, cstart: int, cend: int):
        self.tag = tag
        self.start = start
        self.cstart = cstart
        self.cend = cend

    def __repr__(self) -> str:  # pragma: no cover - 仅调试用
        return "Tlv(tag=0x%02X, [%d,%d))" % (self.tag, self.start, self.cend)


def read_tlv(buf: bytes, pos: int = 0) -> Tuple[Tlv, int]:
    """读一个 TLV，返回 (节点, 下一个 TLV 的起始偏移)。"""
    n = len(buf)
    if pos >= n:
        raise DerError("越界：偏移 %d 已到末尾" % pos)
    tag = buf[pos]
    p = pos + 1
    # 多字节 tag（tag & 0x1F == 0x1F）在证书里只出现在某些扩展中，本项目用不到。
    # 拒绝而不是硬猜，免得把后续字节误当长度，解出一堆垃圾字段。
    if tag & 0x1F == 0x1F:
        raise DerError("暂不支持多字节 tag（偏移 %d）" % pos)
    if p >= n:
        raise DerError("截断：缺长度字节")

    b = buf[p]
    p += 1
    if b == 0x80:
        raise DerError("DER 不允许不定长编码")
    if b < 0x80:
        ln = b
    else:
        k = b & 0x7F
        if k > 4:
            raise DerError("长度域过长：%d 字节" % k)
        if p + k > n:
            raise DerError("截断：长度域")
        ln = int.from_bytes(buf[p:p + k], "big")
        p += k

    cend = p + ln
    if cend > n:
        raise DerError("截断：声明长度 %d 超出剩余 %d 字节" % (ln, n - p))
    return Tlv(tag, pos, p, cend), cend


def children(buf: bytes, node: Tlv) -> List[Tlv]:
    """把一个构造类型节点的内容拆成子节点列表。"""
    out: List[Tlv] = []
    pos = node.cstart
    while pos < node.cend:
        t, pos = read_tlv(buf, pos)
        out.append(t)
    return out


def oid_str(content: bytes) -> str:
    """OBJECT IDENTIFIER 的字节串 → 点分字符串。"""
    if not content:
        return ""
    first = content[0]
    # 首字节 = 40 * X + Y，X 最大到 2（joint-iso-itu-t）
    x = min(first // 40, 2)
    parts = [str(x), str(first - 40 * x)]
    val = 0
    cont_len = 0
    for b in content[1:]:
        cont_len += 1
        if cont_len > 16:
            raise DerError("OID subidentifier too long")
        val = (val << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(str(val))
            val = 0
            cont_len = 0
    if cont_len != 0:
        raise DerError("OID truncated subidentifier")
    return ".".join(parts)


def decode_string(tag: int, content: bytes) -> str:
    """把常见的 ASN.1 字符串类型解成 Python str。"""
    if tag == 0x1E:      # BMPString：UTF-16BE
        return content.decode("utf-16-be", "replace")
    if tag == 0x1C:      # UniversalString：UTF-32BE
        return content.decode("utf-32-be", "replace")
    if tag == 0x14:      # T61String：事实上的 latin-1
        return content.decode("latin-1", "replace")
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError:
        return content.decode("latin-1", "replace")


# 主题名里常见的属性类型。报告要的是「人能读的」名字，不是 OID。
_OID_NAME = {
    "2.5.4.3": "CN",
    "2.5.4.4": "SN",
    "2.5.4.5": "serialNumber",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.9": "street",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.12": "title",
    "2.5.4.17": "postalCode",
    "2.5.4.42": "GN",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    # iOS 开发者证书里几乎必带这一条（用户 ID），不映射就会在签名信息里
    # 露出一长串裸 OID，既没法读也没法抄进报告。
    "0.9.2342.19200300.100.1.1": "UID",
}

# 公钥算法的 OID → 简短名
_OID_KEY = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.2.840.10040.4.1": "DSA",
    "1.3.101.112": "Ed25519",
}

# EC 曲线 OID → 位长（Android 签名只用这几条）
_OID_CURVE = {
    "1.2.840.10045.3.1.1": 192,
    "1.3.132.0.33": 224,
    "1.2.840.10045.3.1.7": 256,
    "1.3.132.0.34": 384,
    "1.3.132.0.35": 521,
}


def _time_str(tag: int, content: bytes) -> str:
    """Time → 'YYYY-MM-DD HH:MM:SSZ'。"""
    s = content.decode("ascii", "replace")
    if tag == 0x17 and len(s) >= 12:          # UTCTime：YYMMDDHHMMSSZ
        if not s[:12].isdigit():
            raise DerError("invalid UTCTime: %r" % s[:20])
        yy = int(s[0:2])
        # RFC 5280：00-49 归 20xx，50-99 归 19xx
        year = 2000 + yy if yy < 50 else 1900 + yy
        return "%04d-%s-%s %s:%s:%sZ" % (year, s[2:4], s[4:6],
                                         s[6:8], s[8:10], s[10:12])
    if tag == 0x18 and len(s) >= 14:          # GeneralizedTime：YYYYMMDDHHMMSSZ
        if not s[:14].isdigit():
            raise DerError("invalid GeneralizedTime: %r" % s[:20])
        return "%s-%s-%s %s:%s:%sZ" % (s[0:4], s[4:6], s[6:8],
                                       s[8:10], s[10:12], s[12:14])
    return s


def _name_pairs(buf: bytes, node: Tlv) -> List[Tuple[str, str]]:
    """Name → DER 顺序（C 在前、CN 在后）的 (属性名, 值) 列表。"""
    pairs: List[Tuple[str, str]] = []
    for rdn in children(buf, node):           # SEQUENCE OF RelativeDistinguishedName
        for atv in children(buf, rdn):        # SET OF AttributeTypeAndValue
            kids = children(buf, atv)
            if len(kids) < 2:
                continue
            oid = oid_str(buf[kids[0].cstart:kids[0].cend])
            val = decode_string(kids[1].tag, buf[kids[1].cstart:kids[1].cend])
            pairs.append((_OID_NAME.get(oid, oid), val))
    return pairs


def _name_dn(buf: bytes, node: Tlv) -> str:
    """Name → 'CN=xx, OU=yy, ..., C=China'。

    **输出顺序要反过来**。X.509 在 DER 里是从最具体到最笼统编码的
    （C → ST → L → O → OU → CN），但 RFC 2253 / apksigner / 真实报告都按
    反过来写（CN 在前、C 在后）。实测同一条链：DER 解出
    'C=China, ST=Liaoning, ..., CN=lsy'，报告里要求
    'CN=lsy, OU=eucp, O=mibd, L=Dalian, ST=Liaoning, C=China'。
    """
    parts = ["%s=%s" % (k, v) for k, v in _name_pairs(buf, node)]
    parts.reverse()
    return ", ".join(parts)


def _key_info(buf: bytes, node: Tlv) -> Tuple[str, int]:
    """SubjectPublicKeyInfo → (算法名, 位长)。"""
    kids = children(buf, node)
    if len(kids) < 2:
        return "", 0
    alg = children(buf, kids[0])
    oid = oid_str(buf[alg[0].cstart:alg[0].cend]) if alg else ""
    name = _OID_KEY.get(oid, oid)
    bits = 0

    if name == "RSA":
        # BIT STRING 的第一个字节是「未使用位数」，真正的 DER 从第 2 字节开始
        raw = buf[kids[1].cstart:kids[1].cend]
        try:
            inner, _ = read_tlv(raw, 1)         # RSAPublicKey ::= SEQUENCE
            mod, _ = read_tlv(raw, inner.cstart)  # modulus INTEGER
            bits = int.from_bytes(raw[mod.cstart:mod.cend], "big").bit_length()
        except (DerError, IndexError):
            bits = 0
    elif name == "EC" and len(alg) >= 2 and alg[1].tag == 0x06:
        # 曲线 OID 放在算法参数的 OBJECT IDENTIFIER 里；显式曲线参数为 SEQUENCE，跳过即可
        try:
            bits = _OID_CURVE.get(oid_str(buf[alg[1].cstart:alg[1].cend]), 0)
        except DerError:
            bits = 0
    return name, bits


def parse_certificate(der: bytes) -> dict:
    """解析一张 X.509 证书，返回报告要用的字段。

    TBSCertificate 的字段顺序是固定的，version 是可选（[0] EXPLICIT），
    因此后面所有下标都要按「有没有 version」整体平移一位。
    """
    der = bytes(der)
    outer, _ = read_tlv(der, 0)
    kids = children(der, outer)
    if len(kids) < 3:
        raise DerError("不是证书：顶层 SEQUENCE 只有 %d 个子项" % len(kids))

    tk = children(der, kids[0])             # TBSCertificate
    i = 1 if tk and tk[0].tag == 0xA0 else 0
    if len(tk) < i + 6:
        raise DerError("TBSCertificate 字段不足：%d" % len(tk))

    subject_pairs = _name_pairs(der, tk[i + 4])
    out = {
        # INTEGER 的原始字节，按惯例大写十六进制
        "serial": der[tk[i].cstart:tk[i].cend].hex().upper(),
        "issuer": _name_dn(der, tk[i + 2]),
        "subject": ", ".join("%s=%s" % (k, v) for k, v in reversed(subject_pairs)),
        "subjectPairs": subject_pairs,
    }

    val = children(der, tk[i + 3])          # Validity
    if len(val) >= 2:
        out["notBefore"] = _time_str(val[0].tag, der[val[0].cstart:val[0].cend])
        out["notAfter"] = _time_str(val[1].tag, der[val[1].cstart:val[1].cend])

    alg, bits = _key_info(der, tk[i + 5])
    out["keyAlgorithm"] = alg
    out["keyBits"] = bits

    out["sha256"] = hashlib.sha256(der).hexdigest()
    try:
        out["sha1"] = hashlib.sha1(der).hexdigest()
    except ValueError:                      # FIPS 模式下 SHA-1 可能被禁用
        out["sha1"] = ""
    try:
        out["md5"] = hashlib.md5(der).hexdigest()
    except ValueError:
        out["md5"] = ""

    # subject 里可能有多个 CN，优先从结构化 subjectPairs 取最后一个（RFC 2253 顺序最前）
    out["commonName"] = next((v for k, v in reversed(subject_pairs) if k == "CN"), "")
    return out
