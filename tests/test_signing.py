# -*- coding: utf-8 -*-
"""签名信息解析回归用例（unittest）。

报告 2.1 表那六格（软件名称/包名/软件大小/软件版本/签名信息）里，
后四格现在由包解析自动填。这些值人工抄最容易抄错，所以这里锁住行为。

样本全部**在内存里现造**，不依赖本机任何 APK/IPA —— 测试要能在别人机器上跑。
造样本的真正价值是把结构层次钉死：v2 签名块的 signer → signed_data →
certificates 是三层「长度前缀 + 内容」嵌套，少剥一层或多剥一层都得到一个
空列表，而空列表会被上层优雅降级成「没有签名信息」：不报错、只少一格，
属于最难发现的那类坏。
"""
import io
import struct
import unittest
import zipfile

from beta_package_analysis.asn1 import DerError, children, parse_certificate, read_tlv
from beta_package_analysis.ipa_signing import extract_signature_ipa
from beta_package_analysis.signing import extract_signature

# ---------------------------------------------------------------- DER 构造器


def _len(n):
    """DER 长度域。"""
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def _seq(*items):
    return _tlv(0x30, b"".join(items))


def _set(*items):
    return _tlv(0x31, b"".join(items))


def _int(v):
    body = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
    return _tlv(0x02, body)


def _utf8(s):
    return _tlv(0x0C, s.encode("utf-8"))


def _printable(s):
    return _tlv(0x13, s.encode("ascii"))


def _utctime(s):
    return _tlv(0x17, s.encode("ascii"))


def _oid(dotted):
    """点分 OID → DER。首字节是 40*X+Y，后续每段 7 位一组。"""
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([40 * parts[0] + parts[1]])
    for v in parts[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append((v & 0x7F) | 0x80)
            v >>= 7
        out += bytes(reversed(chunk))
    return _tlv(0x06, out)


def _name(pairs_der):
    """Name。传进来的顺序就是 DER 里的编码顺序（由笼统到具体）。"""
    return _seq(*[_set(_seq(_oid(o), v)) for o, v in pairs_der])


def make_cert(subject_pairs, issuer_pairs=None, bits=2048, serial=0x1234):
    """造一张最小但结构合法的 X.509 证书（RSA）。不用于验签，只用于读字段。"""
    issuer_pairs = issuer_pairs if issuer_pairs is not None else subject_pairs
    modulus = (1 << (bits - 1)) | 0xC0FFEE
    rsa_pub = _seq(_int(modulus), _int(65537))
    spki = _seq(
        _seq(_oid("1.2.840.113549.1.1.1"), _tlv(0x05, b"")),
        _tlv(0x03, b"\x00" + rsa_pub),
    )
    tbs = _seq(
        _tlv(0xA0, _int(2)),                       # [0] version v3
        _int(serial),
        _seq(_oid("1.2.840.113549.1.1.11"), _tlv(0x05, b"")),   # sha256WithRSA
        _name(issuer_pairs),
        _seq(_utctime("120720081513Z"), _utctime("370714081513Z")),
        _name(subject_pairs),
        spki,
    )
    return _seq(tbs, _seq(_oid("1.2.840.113549.1.1.11"), _tlv(0x05, b"")),
                _tlv(0x03, b"\x00" + b"\x00" * 8))


def _lp(*items):
    """APK v2/v3 的「uint32 小端长度 + 内容」。"""
    return b"".join(struct.pack("<I", len(i)) + i for i in items)


def _apk_with_v2(cert_der, extra=None):
    """造一个带 APK Signing Block（v2 单签名者）的 zip。

    extra 是 {条目名: 字节}，用来顺带塞 v1 的 META-INF。
    **必须在追加签名块之前塞进去**：签名块是贴在中央目录之前的原始字节，
    之后再走一遍 zipfile 重写会把整块丢掉（zip 库不认它）。
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        z.writestr("classes.dex", b"dex\n035\x00")
        for name, data in (extra or {}).items():
            z.writestr(name, data)
    raw = bytearray(buf.getvalue())

    # v2 scheme value：signers → signer → signed_data → (digests, certificates)
    signed_data = _lp(_lp(b"\x00" * 32), _lp(cert_der))
    signer = _lp(signed_data) + _lp(b"") + _lp(b"")
    scheme_value = _lp(_lp(signer))
    # 块体 = (uint64 len + uint32 id + value)，len 只算 id+value
    pair = struct.pack("<Q", 4 + len(scheme_value)) + struct.pack("<I", 0x7109871A) + scheme_value
    # 首尾两个 uint64 都记「整块去掉开头那个 8 字节之后的长度」，两条必须相等
    total = len(pair) + 8 + 16
    block = struct.pack("<Q", total) + pair + struct.pack("<Q", total) + b"APK Sig Block 42"

    # 签名块必须紧贴在中央目录之前，否则 zipfile 读不出包。
    # 中央目录的起点要从 EOCD 里读 —— 每个文件都有一条 PK\x01\x02 目录记录，
    # 用 rindex 会拿到最后一条（中点而不是起点），造出来的包直接是坏的。
    eocd_off = raw.rindex(b"PK\x05\x06")
    cd_off = struct.unpack("<I", raw[eocd_off + 16:eocd_off + 20])[0]
    tail = bytes(raw[eocd_off:])
    out = bytes(raw[:cd_off]) + block + bytes(raw[cd_off:eocd_off])

    # 中央目录整体后移，EOCD 里记的「中央目录起始偏移」必须跟着改，
    # 否则 zipfile 报 Bad magic number for central directory。
    eocd = bytearray(tail)
    cur = struct.unpack("<I", eocd[16:20])[0]
    eocd[16:20] = struct.pack("<I", cur + len(block))
    return out + bytes(eocd)


class TestDerParsing(unittest.TestCase):
    def test_dn_order_is_specific_first(self):
        """DN 按 RFC 2253 反着写：CN 在前、C 在后。"""
        subject = [
            ("2.5.4.6", _printable("China")),
            ("2.5.4.8", _printable("Liaoning")),
            ("2.5.4.10", _printable("mibd")),
            ("2.5.4.3", _utf8("lsy")),
        ]
        info = parse_certificate(make_cert(subject))
        self.assertEqual(info["subject"], "CN=lsy, O=mibd, ST=Liaoning, C=China")

    def test_rsa_key_bits(self):
        info = parse_certificate(make_cert([("2.5.4.3", _utf8("t"))], bits=1024))
        self.assertEqual(info["keyAlgorithm"], "RSA")
        self.assertEqual(info["keyBits"], 1024)

    def test_utctime_century_pivot(self):
        """50–99 归 19xx，00–49 归 20xx（RFC 5280）。"""
        cert = make_cert([("2.5.4.3", _utf8("t"))])
        info = parse_certificate(cert)
        self.assertEqual(info["notBefore"], "2012-07-20 08:15:13Z")
        self.assertEqual(info["notAfter"], "2037-07-14 08:15:13Z")

    def test_truncated_raises_der_error(self):
        """截断必须抛 DerError，不能返回半张证书。"""
        cert = make_cert([("2.5.4.3", _utf8("t"))])
        with self.assertRaises(DerError):
            parse_certificate(cert[:len(cert) // 2])

    def test_indefinite_length_rejected(self):
        """DER 禁不定长；硬猜会把后续字节当内容，解出垃圾字段。"""
        with self.assertRaises(DerError):
            read_tlv(b"\x30\x80\x00\x00", 0)


class TestApkSignature(unittest.TestCase):
    def test_v2_cert_detected(self):
        cert = make_cert([("2.5.4.6", _printable("Country")),
                          ("2.5.4.10", _printable("Org")),
                          ("2.5.4.3", _utf8("Dev"))])
        r = extract_signature(_apk_with_v2(cert))
        self.assertIn("v2", r["schemes"])
        self.assertEqual(r["signatureInfo"], "CN=Dev, O=Org, C=Country")
        self.assertEqual(r["error"], "")

    def test_sig_valid_is_none(self):
        """本工具不验签：这一格必须恒为 None，别让下游以为验过了。"""
        cert = make_cert([("2.5.4.3", _utf8("Dev"))])
        self.assertIsNone(extract_signature(_apk_with_v2(cert))["sigValid"])

    def test_unsigned_apk_is_empty_not_crash(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        r = extract_signature(buf.getvalue())
        self.assertEqual(r["signatureInfo"], "")
        self.assertEqual(r["certs"], [])
        self.assertEqual(r["error"], "")

    def test_garbage_input_no_crash(self):
        """不是 zip 也要给出结构化结果，不能抛。"""
        r = extract_signature(b"not a zip at all")
        self.assertEqual(r["signatureInfo"], "")
        self.assertIn("zip", r["error"])

    def test_cert_deduped_across_schemes(self):
        """同一张证书被 v1 和 v2 同时签时，只列一次、但两个方案都记。"""
        cert = make_cert([("2.5.4.3", _utf8("Dev"))])
        # v1 的 PKCS#7，证书与 v2 那张是同一张（同一份 DER）
        pkcs7 = _seq(_oid("1.2.840.113549.1.7.2"),
                     _tlv(0xA0, _seq(_int(1),
                                     _set(),
                                     _seq(_oid("1.2.840.113549.1.7.1")),
                                     _tlv(0xA0, cert))))
        r = extract_signature(_apk_with_v2(cert, {"META-INF/CERT.RSA": pkcs7}))
        self.assertEqual(len(r["certs"]), 1)
        self.assertIn("v1", r["certs"][0]["schemes"])
        self.assertIn("v2", r["certs"][0]["schemes"])


class TestIpaSignature(unittest.TestCase):
    def _ipa(self, mobiprovision=None):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            import plistlib
            z.writestr("Payload/App.app/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.example.app",
                "CFBundleShortVersionString": "3.2.0",
                "CFBundleVersion": "10",
            }))
            if mobiprovision is not None:
                z.writestr("Payload/App.app/embedded.mobileprovision", mobiprovision)
        return buf.getvalue()

    def _mobileprovision(self, certs):
        """CMS 外壳无所谓，解析器只找中间的 XML plist。"""
        import plistlib
        pl = plistlib.dumps({
            "TeamName": "Example Team",
            "ExpirationDate": __import__("datetime").datetime(2030, 1, 2, 3, 4, 5),
            "DeveloperCertificates": certs,
        })
        return b"\x30\x82\x00\x00" + pl + b"\x00" * 4

    def test_cert_from_mobileprovision(self):
        cert = make_cert([("2.5.4.6", _printable("China")),
                          ("2.5.4.10", _printable("mibd")),
                          ("2.5.4.3", _utf8("lsy"))])
        r = extract_signature_ipa(zipfile.ZipFile(io.BytesIO(
            self._ipa(self._mobileprovision([cert])))))
        # iOS 报告口径：DER 顺序（C 在前）、逗号后不留空格
        self.assertEqual(r["signatureInfo"], "C=China,O=mibd,CN=lsy")
        self.assertEqual(r["teamName"], "Example Team")
        self.assertEqual(r["expiration"], "2030-01-02")

    def test_missing_provision_keeps_empty(self):
        """App Store 包没有描述文件：留空 + 说明原因，不编假证书。"""
        r = extract_signature_ipa(zipfile.ZipFile(io.BytesIO(self._ipa())))
        self.assertEqual(r["signatureInfo"], "")
        self.assertIn("mobileprovision", r["error"])

    def test_broken_plist_no_crash(self):
        r = extract_signature_ipa(zipfile.ZipFile(io.BytesIO(
            self._ipa(b"\x30\x82\x00\x00" + b"not a plist"))))
        self.assertEqual(r["signatureInfo"], "")
        self.assertNotEqual(r["error"], "")


if __name__ == "__main__":
    unittest.main()
