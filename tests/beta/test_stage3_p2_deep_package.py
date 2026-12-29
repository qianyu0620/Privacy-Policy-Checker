# -*- coding: utf-8 -*-
"""阶段三（P2）：安装包解析引擎 v2.1 与报告静态证据附录综合回归测试。"""
import hashlib
import io
import json
import os
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _build_dex_with_2hop_chain() -> bytes:
    """构造含真实 Dalvik 字节码的 DEX：
    SplashActivity.onCreate -> DeviceHelper.fetchId -> TelephonyManager.getImei
                                                    -> JobScheduler.schedule
                                                    + const-string "http://track.thirdparty-sdk.net/collect"
    """
    strings = [
        "V",                                     # 0
        "Lcom/demo/app/SplashActivity;",         # 1
        "Lcom/demo/app/DeviceHelper;",           # 2
        "Landroid/telephony/TelephonyManager;",  # 3
        "Landroid/app/job/JobScheduler;",        # 4
        "Ljava/lang/String;",                    # 5
        "onCreate",                              # 6
        "fetchId",                               # 7
        "getImei",                               # 8
        "schedule",                              # 9
        "http://track.thirdparty-sdk.net/collect",  # 10
        "()V",                                   # 11
    ]
    # Types match strings 0..5
    types = [0, 1, 2, 3, 4, 5]
    # Single proto: ()V -> shorty_idx=11? wait shorty is "V"=0, return_type=type 0 ("V")
    protos = [(0, 0, 0)]
    # Methods: (class_type_idx, proto_idx, name_str_idx)
    methods = [
        (1, 0, 6),  # 0: SplashActivity.onCreate
        (2, 0, 7),  # 1: DeviceHelper.fetchId
        (3, 0, 8),  # 2: TelephonyManager.getImei
        (4, 0, 9),  # 3: JobScheduler.schedule
    ]

    # Build code items
    # onCreate: invoke-static {v0} method 1 (fetchId), return-void
    insns_oncreate = struct.pack("<HHH", 0x0071, 1, 0) + struct.pack("<H", 0x000E)
    code_oncreate = struct.pack("<HHHHII", 1, 0, 0, 0, 0, len(insns_oncreate) // 2) + insns_oncreate

    # fetchId: const-string v0, 10; invoke-virtual {v0} method 2 (getImei); invoke-virtual {v0} method 3 (schedule);
    #          packed-switch-payload (0x0100, size=1, first_key=0, target=0); return-void
    insns_fetch = (
        struct.pack("<HH", 0x001A, 10)
        + struct.pack("<HHH", 0x106E, 2, 0)
        + struct.pack("<HHH", 0x106E, 3, 0)
        + struct.pack("<HHii", 0x0100, 1, 0, 0)
        + struct.pack("<H", 0x000E)
    )
    code_fetch = struct.pack("<HHHHII", 1, 0, 0, 0, 0, len(insns_fetch) // 2) + insns_fetch

    header_sz = 0x70
    str_ids_off = header_sz
    type_ids_off = str_ids_off + len(strings) * 4
    proto_ids_off = type_ids_off + len(types) * 4
    method_ids_off = proto_ids_off + len(protos) * 12
    class_defs_off = method_ids_off + len(methods) * 8
    data_off = class_defs_off + 2 * 32

    data_buf = bytearray()

    def _align4():
        while (data_off + len(data_buf)) % 4:
            data_buf.append(0)

    # String data
    str_data_offs = []
    for s in strings:
        str_data_offs.append(data_off + len(data_buf))
        b = s.encode("utf-8")
        data_buf += _encode_uleb128(len(s)) + b + b"\x00"

    # Code items
    _align4()
    code_oncreate_off = data_off + len(data_buf)
    data_buf += code_oncreate
    _align4()
    code_fetch_off = data_off + len(data_buf)
    data_buf += code_fetch

    # Class data items
    cdata_splash_off = data_off + len(data_buf)
    data_buf += (
        _encode_uleb128(0) + _encode_uleb128(0) + _encode_uleb128(1) + _encode_uleb128(0)
        + _encode_uleb128(0) + _encode_uleb128(1) + _encode_uleb128(code_oncreate_off)
    )
    cdata_helper_off = data_off + len(data_buf)
    data_buf += (
        _encode_uleb128(0) + _encode_uleb128(0) + _encode_uleb128(1) + _encode_uleb128(0)
        + _encode_uleb128(1) + _encode_uleb128(9) + _encode_uleb128(code_fetch_off)
    )

    out = bytearray(data_off + len(data_buf))
    out[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", out, 0x20, len(out))
    struct.pack_into("<I", out, 0x24, header_sz)
    struct.pack_into("<I", out, 0x28, 0x12345678)
    struct.pack_into("<II", out, 0x38, len(strings), str_ids_off)
    struct.pack_into("<II", out, 0x40, len(types), type_ids_off)
    struct.pack_into("<II", out, 0x48, len(protos), proto_ids_off)
    struct.pack_into("<II", out, 0x50, 0, 0)
    struct.pack_into("<II", out, 0x58, len(methods), method_ids_off)
    struct.pack_into("<II", out, 0x60, 2, class_defs_off)
    struct.pack_into("<II", out, 0x68, len(data_buf), data_off)

    for i, off in enumerate(str_data_offs):
        struct.pack_into("<I", out, str_ids_off + i * 4, off)
    for i, tid in enumerate(types):
        struct.pack_into("<I", out, type_ids_off + i * 4, tid)
    for i, (sh, ret, prm) in enumerate(protos):
        struct.pack_into("<III", out, proto_ids_off + i * 12, sh, ret, prm)
    for i, (ct, pi, ni) in enumerate(methods):
        struct.pack_into("<HHI", out, method_ids_off + i * 8, ct, pi, ni)
    # class_defs: SplashActivity (type 1) & DeviceHelper (type 2)
    struct.pack_into("<IIIIIIII", out, class_defs_off, 1, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cdata_splash_off, 0)
    struct.pack_into("<IIIIIIII", out, class_defs_off + 32, 2, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cdata_helper_off, 0)
    out[data_off:] = data_buf
    return bytes(out)


def _build_axml_with_autostart() -> bytes:
    ns_none = 0xFFFFFFFF
    strings = [
        "http://schemas.android.com/apk/res/android",  # 0
        "manifest",                                     # 1
        "package",                                      # 2
        "com.demo.app",                                 # 3
        "versionName",                                  # 4
        "3.0.0",                                        # 5
        "uses-permission",                              # 6
        "name",                                         # 7
        "android.permission.RECEIVE_BOOT_COMPLETED",    # 8
        "application",                                  # 9
        "receiver",                                     # 10
        "com.demo.app.BootReceiver",                    # 11
        "exported",                                     # 12
        "intent-filter",                                # 13
        "action",                                       # 14
        "android.intent.action.BOOT_COMPLETED",         # 15
    ]
    str_offs = []
    str_data = bytearray()
    for s in strings:
        str_offs.append(len(str_data))
        str_data += struct.pack("<H", len(s)) + s.encode("utf-16le") + b"\x00\x00"
    while len(str_data) % 4:
        str_data += b"\x00"
    sp_start = 28 + 4 * len(strings)
    sp = struct.pack("<HHIIIIII", 0x0001, 28, sp_start + len(str_data), len(strings), 0, 0, sp_start, 0)
    sp += b"".join(struct.pack("<I", o) for o in str_offs) + bytes(str_data)

    def _start(tag_i, attrs):
        ext = struct.pack("<IIHHHHHH", ns_none, tag_i, 20, 20, len(attrs), 0, 0, 0)
        for ans, an, ar, at, av in attrs:
            ext += struct.pack("<IIIHBBI", ans, an, ar, 8, 0, at, av)
        return struct.pack("<HHIII", 0x0102, 16, 16 + len(ext), 1, 0xFFFFFFFF) + ext

    def _end(tag_i):
        return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, ns_none, tag_i)

    chunks = [
        _start(1, [(ns_none, 2, 3, 3, 3), (0, 4, 5, 3, 5)]),
        _start(6, [(0, 7, 8, 3, 8)]), _end(6),
        _start(9, []),
        _start(10, [(0, 7, 11, 3, 11), (0, 12, ns_none, 0x12, 0xFFFFFFFF)]),
        _start(13, []), _start(14, [(0, 7, 15, 3, 15)]), _end(14), _end(13),
        _end(10),
        _end(9),
        _end(1),
    ]
    body = sp + b"".join(chunks)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _build_fat_macho64() -> bytes:
    """构造含 LC_LOAD_DYLIB、LC_SYMTAB、__objc_methname 与 __cstring 的 Fat ARM64 Mach-O。"""
    def _cstr(s: str) -> bytes:
        return s.encode("ascii") + b"\x00"

    dylib1 = b"/System/Library/Frameworks/AdSupport.framework/AdSupport\x00"
    pad1 = (8 - (len(dylib1) % 8)) % 8
    cmd_dylib1 = struct.pack("<IIIIII", 0x0C, 24 + len(dylib1) + pad1, 24, 0, 0, 0) + dylib1 + b"\x00" * pad1

    dylib2 = b"/System/Library/Frameworks/Security.framework/Security\x00"
    pad2 = (8 - (len(dylib2) % 8)) % 8
    cmd_dylib2 = struct.pack("<IIIIII", 0x0C, 24 + len(dylib2) + pad2, 24, 0, 0, 0) + dylib2 + b"\x00" * pad2

    # Section payloads
    meth_blob = b"advertisingIdentifier\x00allInstalledApplications\x00"
    cstr_blob = b"http://ios-api.thirdparty.net/ping\x00"
    syms = [
        "_OBJC_CLASS_$_ASIdentifierManager",
        "_SecItemCopyMatching",
        "_OBJC_CLASS_$_LSApplicationWorkspace",
    ]
    strtab = bytearray(b"\x00")
    strxs = []
    for sym in syms:
        strxs.append(len(strtab))
        strtab += _cstr(sym)

    # 3 load commands: cmd_dylib1, cmd_dylib2, LC_SEGMENT_64 (2 sections), LC_SYMTAB
    hdr_sz = 32
    seg_cmd_sz = 72 + 80 * 2
    sym_cmd_sz = 24
    sizeofcmds = len(cmd_dylib1) + len(cmd_dylib2) + seg_cmd_sz + sym_cmd_sz

    meth_off = hdr_sz + sizeofcmds
    cstr_off = meth_off + len(meth_blob)
    symoff = cstr_off + len(cstr_blob)
    symoff += (8 - (symoff % 8)) % 8
    nlists = b"".join(struct.pack("<IBBHQ", sx, 0x01, 0, 0, 0) for sx in strxs)
    stroff = symoff + len(nlists)

    def _sect64(sect, seg, size, off):
        return (
            sect.encode("ascii").ljust(16, b"\x00")
            + seg.encode("ascii").ljust(16, b"\x00")
            + struct.pack("<QQIIIIIIII", 0, size, off, 0, 0, 0, 0, 0, 0, 0)
        )

    seg_cmd = (
        struct.pack("<II", 0x19, seg_cmd_sz)
        + b"__TEXT".ljust(16, b"\x00")
        + struct.pack("<QQQQIIII", 0, 0, 0, 0, 5, 5, 2, 0)
        + _sect64("__objc_methname", "__TEXT", len(meth_blob), meth_off)
        + _sect64("__cstring", "__TEXT", len(cstr_blob), cstr_off)
    )
    sym_cmd = struct.pack("<IIIIII", 0x02, sym_cmd_sz, symoff, len(syms), stroff, len(strtab))
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 4, sizeofcmds, 0, 0)

    thin = bytearray(stroff + len(strtab))
    thin[0:hdr_sz] = hdr
    pos = hdr_sz
    for blk in (cmd_dylib1, cmd_dylib2, seg_cmd, sym_cmd):
        thin[pos:pos + len(blk)] = blk
        pos += len(blk)
    thin[meth_off:meth_off + len(meth_blob)] = meth_blob
    thin[cstr_off:cstr_off + len(cstr_blob)] = cstr_blob
    thin[symoff:symoff + len(nlists)] = nlists
    thin[stroff:stroff + len(strtab)] = strtab

    # Wrap in Fat universal header (0xCAFEBABE, big-endian)
    fat_slice_off = 4096
    fat = bytearray(fat_slice_off + len(thin))
    struct.pack_into(">II", fat, 0, 0xCAFEBABE, 1)
    struct.pack_into(">IIIII", fat, 8, 0x0100000C, 0, fat_slice_off, len(thin), 12)
    fat[fat_slice_off:] = thin
    return bytes(fat)


def _pack_wxapkg(files: dict) -> bytes:
    entries = [(n.encode("utf-8"), d) for n, d in files.items()]
    idx_len = 4 + sum(4 + len(nb) + 8 for nb, _ in entries)
    body_start = 14 + idx_len
    tbl = bytearray(struct.pack(">I", len(entries)))
    body = bytearray()
    for nb, db in entries:
        tbl += struct.pack(">I", len(nb)) + nb + struct.pack(">II", body_start + len(body), len(db))
        body += db
    return bytes([0xBE]) + struct.pack(">III", 0, idx_len, len(body)) + bytes([0xED]) + bytes(tbl) + bytes(body)


def _encrypt_v1mmwx(plain: bytes, wxid: str) -> bytes:
    from beta_package_analysis._aes import aes256_cbc_encrypt_raw
    assert len(plain) >= 1024
    dk = hashlib.pbkdf2_hmac("sha1", wxid.encode("utf-8"), b"saltiest", 1000, 32)
    iv = b"the iv: 16 bytes"
    head_enc = aes256_cbc_encrypt_raw(plain[:1024], dk, iv)
    xor_key = ord(wxid[-2]) if len(wxid) >= 2 else 0x66
    xor_tbl = bytes(i ^ xor_key for i in range(256))
    return b"V1MMWX" + head_enc + plain[1024:].translate(xor_tbl)


class TestStage3P2DeepPackage(unittest.TestCase):
    def test_aes256_nist_fips197_vector(self):
        from beta_package_analysis._aes import aes256_cbc_decrypt_raw, aes256_cbc_encrypt_raw
        key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        ct_expected = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
        iv = bytes(16)
        self.assertEqual(aes256_cbc_encrypt_raw(pt, key, iv), ct_expected)
        self.assertEqual(aes256_cbc_decrypt_raw(ct_expected, key, iv), pt)

    def test_v1mmwx_offline_decrypt_and_privacy_config_audit(self):
        from beta_package_analysis import api, detect, judge
        wxid = "wx1234567890abcdef"
        padding = ("// " + "pad" * 400 + "\n").encode("utf-8")
        plain = _pack_wxapkg({
            "/app-config.json": json.dumps({
                "pages": ["pages/index/index"],
                "__usePrivacyCheck__": False,
                "requiredPrivateInfos": [],
            }).encode("utf-8"),
            "/app-service.js": padding + b"wx.getLocation({type:'wgs84'}); wx.getPhoneNumber({}); wx.request({url:'http://api.insecure-demo.net/v1/upload'});",
        })
        enc = _encrypt_v1mmwx(plain, wxid)
        self.assertEqual(detect.detect_format(enc), "wxapkg")

        # 1) Without wxid
        no_id = api.parse_bytes(enc, "enc.wxapkg")
        self.assertTrue(no_id["encrypted"])
        self.assertEqual(no_id["encryptionType"], "V1MMWX")
        self.assertFalse(no_id["decrypted"])

        # 2) Wrong wxid
        wrong = api.parse_bytes(enc, "enc.wxapkg", wxid="wx0000000000000000")
        self.assertFalse(wrong["decrypted"])
        self.assertIn("匹配", wrong["error"])

        # 3) Correct wxid
        ok = api.parse_bytes(enc, "enc.wxapkg", wxid=wxid)
        self.assertTrue(ok["decrypted"])
        self.assertFalse(ok["encrypted"])
        self.assertEqual(ok["fileCount"], 2)
        self.assertFalse(ok["privacyConfig"]["usePrivacyCheck"])
        self.assertIn("http://api.insecure-demo.net/v1/upload", ok["endpoints"]["httpUrls"])

        findings = judge.evaluate(ok, "miniapp", policy="本小程序重视隐私。")
        by_no = {f["no"]: f for f in findings}
        self.assertEqual(by_no["5.2.1.7"]["suggested"], "倾向不符合")
        self.assertIn("usePrivacyCheck", " ".join(by_no["5.2.1.7"]["evidence"]))
        self.assertEqual(by_no["5.8.6.1"]["kind"], "endpoint")

    def test_dex_2hop_call_chain_autostart_and_fuzz(self):
        from beta_package_analysis import api, dex_graph, judge
        dex_bytes = _build_dex_with_2hop_chain()
        axml_bytes = _build_axml_with_autostart()
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml_bytes)
            zf.writestr("classes.dex", dex_bytes)
        res = api.parse_bytes(buf.getvalue(), "deep.apk")
        chains = res["dexGraph"]["callChains"]
        self.assertTrue(any(
            c["hops"] == 2
            and "SplashActivity.onCreate" in c["chain"]
            and "DeviceHelper.fetchId" in c["chain"]
            and "TelephonyManager.getImei" in c["chain"]
            for c in chains
        ), f"2-hop chain missing: {chains}")
        self.assertTrue(res["autoStart"]["hasSignals"])
        self.assertIn("http://track.thirdparty-sdk.net/collect", res["endpoints"]["httpUrls"])

        findings = judge.evaluate(res, "android", policy="我们重视您的隐私。")
        kinds = {f["kind"] for f in findings}
        self.assertTrue(any(f["no"] == "5.4.6.1" and "autostart" in f.get("sources", []) for f in findings), findings)
        self.assertTrue(any(f["no"] == "5.8.6.1" and "endpoint:http" in f.get("sources", []) for f in findings), findings)
        self.assertTrue(any(f["no"] == "5.1.3.3" and "endpoint:domains" in f.get("sources", []) for f in findings), findings)
        self.assertTrue("call-chain" in kinds or any("调用链" in e for f in findings for e in f["evidence"]))

        # Fuzz malformed DEX buffers
        for bad in (b"", b"dex\n035\x00", b"dex\n035\x00" + b"\xff" * 200, dex_bytes[:90]):
            out = dex_graph.analyze_dex_bytes(bad)
            self.assertIsInstance(out, dict)

    def test_fat_macho64_symbols_selectors_and_fuzz(self):
        from beta_package_analysis import judge, macho
        from beta_package_analysis.ipa import parse_ipa
        fat_bytes = _build_fat_macho64()
        info = plistlib.dumps({
            "CFBundleIdentifier": "com.demo.ios",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleExecutable": "DemoApp",
        })
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/DemoApp.app/Info.plist", info)
            zf.writestr("Payload/DemoApp.app/DemoApp", fat_bytes)
        res = parse_ipa(buf.getvalue(), "demo.ipa")
        syms = {s["symbol"] for s in res["macho"]["sensitiveSymbols"]}
        self.assertIn("SecItemCopyMatching", syms)
        self.assertIn("ASIdentifierManager", syms)
        self.assertIn("LSApplicationWorkspace", syms)
        self.assertIn("advertisingIdentifier", syms)
        self.assertIn("http://ios-api.thirdparty.net/ping", res["endpoints"]["httpUrls"])

        findings = judge.evaluate(res, "ios", policy="我们重视隐私。")
        self.assertTrue(any(f["no"] == "5.7.2.1" and f["suggested"] == "倾向不符合" for f in findings))
        self.assertTrue(any(f["no"] == "5.8.6.1" and "endpoint:http" in f.get("sources", []) for f in findings))
        self.assertTrue(any(f["no"] == "5.1.3.3" and "endpoint:domains" in f.get("sources", []) for f in findings))

        for bad in (b"", b"\xcf\xfa\xed\xfe" + b"\x00" * 40, b"\xca\xfe\xba\xbe" + b"\xff" * 60, fat_bytes[:4200]):
            self.assertIsInstance(macho.scan_macho_bytes(bad), dict)

    def test_export_appendix_backward_compat_and_enabled(self):
        import docx
        import openpyxl
        from lxml import etree
        from scripts import privacy_cli

        artifact = {
            "name": "deep.apk",
            "format": "apk",
            "platform": "android",
            "manifest": {"package": "com.demo.app", "versionName": "3.0.0"},
            "findings": [{
                "no": "5.7.3.1", "title": "设备信息", "suggested": "需实测",
                "evidence": ["=HYPERLINK('bad')"], "ask": "抓包核验",
            }],
            "dexGraph": {"callChains": [{
                "chain": "A.onCreate → B.fetchId → TelephonyManager.getImei",
                "owner": "app", "label": "读取 IMEI", "info": "设备标识",
                "rules": ["5.7.3.1"], "suggested": "需实测",
            }]},
            "autoStart": {"hasSignals": True, "permissions": ["android.permission.RECEIVE_BOOT_COMPLETED"], "components": [], "schedulingCalls": []},
            "endpoints": {"httpUrls": ["http://track.thirdparty-sdk.net/collect"], "domains": ["track.thirdparty-sdk.net"]},
        }
        with tempfile.TemporaryDirectory() as td:
            # 1) Default (no appendix) -> single-sheet XLSX
            r_plain = privacy_cli.cmd_export({
                "platform": "android", "productName": "无附录测试",
                "outDir": td, "rows": [],
            })
            wb1 = openpyxl.load_workbook(r_plain["xlsx"]["path"])
            self.assertEqual(wb1.sheetnames, ["Sheet1"])
            wb1.close()

            # 2) With includePkgAppendix=True -> 2-sheet XLSX + DOCX appendix
            r_app = privacy_cli.cmd_export({
                "platform": "android", "productName": "有附录测试",
                "outDir": td, "rows": [], "includePkgAppendix": True, "artifact": artifact,
            })
            d = docx.Document(r_app["docx"]["path"])
            txt = "\n".join(p.text for p in d.paragraphs)
            self.assertIn("附录：代码侧静态证据核查清单", txt)
            with zipfile.ZipFile(r_app["docx"]["path"]) as dz:
                for member in dz.namelist():
                    if member.endswith((".xml", ".rels")):
                        etree.fromstring(dz.read(member))
            wb2 = openpyxl.load_workbook(r_app["xlsx"]["path"])
            self.assertIn("代码侧静态证据附录", wb2.sheetnames)
            ws2 = wb2["代码侧静态证据附录"]
            # Formula injection cell must stay string with quotePrefix
            c_ev = ws2.cell(row=2, column=5)
            self.assertTrue(c_ev.data_type == "s")
            wb2.close()


if __name__ == "__main__":
    unittest.main()
