# -*- coding: utf-8 -*-
"""国内生态 SDK 深度 API 提取、合规前置门禁、启动期风险与业务功能画像测试（v2.2）。"""
from __future__ import annotations

import io
import json
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import api, judge, wxapkg  # noqa: E402
from tests.beta.test_stage3_p2_deep_package import _pack_wxapkg  # noqa: E402


def _uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _mutf8_item(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _uleb128(len(s)) + raw + b"\x00"


def _build_custom_dex(class_specs):
    """构建最小合法 DEX。

    class_specs: list of dicts:
      {
        "name": "Lcom/demo/MyApp;",
        "super": "Landroid/app/Application;",
        "methods": [
          {"name": "onCreate", "invokes": [("Lcom/umeng/commonsdk/UMConfigure;", "init")]},
        ]
      }
    """
    strings = []
    str_idx = {}

    def sid(s: str) -> int:
        if s not in str_idx:
            str_idx[s] = len(strings)
            strings.append(s)
        return str_idx[s]

    types = []
    type_idx = {}

    def tid(desc: str) -> int:
        if desc not in type_idx:
            sid(desc)
            type_idx[desc] = len(types)
            types.append(desc)
        return type_idx[desc]

    # Single void() proto
    proto_shorty = sid("V")
    proto_ret = tid("V")

    methods = []
    meth_idx = {}

    def mid(cls_desc: str, m_name: str) -> int:
        key = (cls_desc, m_name)
        if key not in meth_idx:
            c = tid(cls_desc)
            n = sid(m_name)
            meth_idx[key] = len(methods)
            methods.append((c, 0, n))
        return meth_idx[key]

    # Pre-register all types & methods
    for spec in class_specs:
        tid(spec["name"])
        if spec.get("super"):
            tid(spec["super"])
        for m in spec.get("methods") or []:
            mid(spec["name"], m["name"])
            for inv_cls, inv_m in m.get("invokes") or []:
                mid(inv_cls, inv_m)

    # Sort strings/types/methods? Not required by dex_graph, keep simple deterministic layout
    # Wait: _DexReader reads indices directly by table slot, no binary search.
    header_size = 0x70
    pos = header_size

    string_ids_off = pos
    pos += len(strings) * 4

    type_ids_off = pos
    pos += len(types) * 4

    proto_ids_off = pos
    pos += 12  # 1 proto

    field_ids_off = 0

    method_ids_off = pos
    pos += len(methods) * 8

    class_defs_off = pos
    pos += len(class_specs) * 32

    # String data
    str_offs = []
    data = bytearray()
    for s in strings:
        str_offs.append(pos + len(data))
        data += _mutf8_item(s)

    # Align to 4 bytes for code_items
    while (pos + len(data)) % 4 != 0:
        data.append(0)

    # Code items & class_data items
    class_data_offs = []
    for spec in class_specs:
        m_entries = []
        for m in spec.get("methods") or []:
            insns = bytearray()
            for inv_cls, inv_m in m.get("invokes") or []:
                callee = mid(inv_cls, inv_m)
                # invoke-static { }, method@callee (op 0x71, 3 code units)
                insns += struct.pack("<HHH", 0x0071, callee, 0x0000)
            insns += struct.pack("<H", 0x000E)  # return-void
            while (pos + len(data)) % 4 != 0:
                data.append(0)
            code_off = pos + len(data)
            data += struct.pack("<HHHHII", 1, 0, 0, 0, 0, len(insns) // 2) + bytes(insns)
            m_entries.append((mid(spec["name"], m["name"]), code_off))
        m_entries.sort(key=lambda kv: kv[0])
        cd_off = pos + len(data)
        class_data_offs.append(cd_off)
        data += _uleb128(0) + _uleb128(0) + _uleb128(len(m_entries)) + _uleb128(0)
        prev = 0
        for mi, coff in m_entries:
            data += _uleb128(mi - prev) + _uleb128(0x0001) + _uleb128(coff)
            prev = mi

    file_size = pos + len(data)
    out = bytearray(file_size)
    out[:8] = b"dex\n035\x00"
    struct.pack_into("<I", out, 0x20, file_size)
    struct.pack_into("<I", out, 0x24, header_size)
    struct.pack_into("<I", out, 0x28, 0x12345678)
    struct.pack_into("<II", out, 0x38, len(strings), string_ids_off)
    struct.pack_into("<II", out, 0x40, len(types), type_ids_off)
    struct.pack_into("<II", out, 0x48, 1, proto_ids_off)
    struct.pack_into("<II", out, 0x50, 0, field_ids_off)
    struct.pack_into("<II", out, 0x58, len(methods), method_ids_off)
    struct.pack_into("<II", out, 0x60, len(class_specs), class_defs_off)

    for i, so in enumerate(str_offs):
        struct.pack_into("<I", out, string_ids_off + i * 4, so)
    for i, td in enumerate(types):
        struct.pack_into("<I", out, type_ids_off + i * 4, str_idx[td])
    struct.pack_into("<III", out, proto_ids_off, proto_shorty, proto_ret, 0)
    for i, (ci, pi, ni) in enumerate(methods):
        struct.pack_into("<HHI", out, method_ids_off + i * 8, ci, pi, ni)
    for i, spec in enumerate(class_specs):
        ct = type_idx[spec["name"]]
        st = type_idx[spec["super"]] if spec.get("super") else 0xFFFFFFFF
        struct.pack_into(
            "<IIIIIIII", out, class_defs_off + i * 32,
            ct, 0x0001, st, 0, 0xFFFFFFFF, 0, class_data_offs[i], 0,
        )
    out[pos:] = data
    return bytes(out)


def _build_thin_macho64(objc_classes, objc_methods, cstrings=()):
    cls_blob = b"".join(s.encode("utf-8") + b"\x00" for s in objc_classes)
    mth_blob = b"".join(s.encode("utf-8") + b"\x00" for s in objc_methods)
    cstr_blob = b"".join(s.encode("utf-8") + b"\x00" for s in cstrings)
    nsects = 3
    seg_cmdsize = 72 + nsects * 80
    hdr_sz = 32
    data_off = hdr_sz + seg_cmdsize
    cls_off = data_off
    mth_off = cls_off + len(cls_blob)
    cstr_off = mth_off + len(mth_blob)
    total_sz = cstr_off + len(cstr_blob)

    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, seg_cmdsize, 0, 0)
    seg = struct.pack(
        "<II16sQQQQIIII",
        0x19, seg_cmdsize, b"__TEXT".ljust(16, b"\x00"),
        0, total_sz, 0, total_sz, 7, 5, nsects, 0,
    )

    def _sect(name, off, sz):
        return (
            name.encode("ascii").ljust(16, b"\x00")
            + b"__TEXT".ljust(16, b"\x00")
            + struct.pack("<QQIIIIIIII", 0, sz, off, 0, 0, 0, 0, 0, 0, 0)
        )

    sects = (
        _sect("__objc_classname", cls_off, len(cls_blob))
        + _sect("__objc_methname", mth_off, len(mth_blob))
        + _sect("__cstring", cstr_off, len(cstr_blob))
    )
    return hdr + seg + sects + cls_blob + mth_blob + cstr_blob


def _build_minimal_axml(package="com.demo.domestic", app_name="com.demo.domestic.MyApp", permissions=()):
    """构造最小合法 AXML（仅含 manifest / uses-permission / application）。"""
    ANDROID_NS = "http://schemas.android.com/apk/res/android"
    strings = [ANDROID_NS, "manifest", "package", package, "uses-permission", "name", "application", app_name]
    for p in permissions:
        if p not in strings:
            strings.append(p)
    sidx = {s: i for i, s in enumerate(strings)}

    # ResStringPool (UTF-8)
    s_offs = []
    s_data = bytearray()
    for s in strings:
        raw = s.encode("utf-8")
        s_offs.append(len(s_data))
        s_data += bytes([len(s), len(raw)]) + raw + b"\x00"
    while len(s_data) % 4 != 0:
        s_data.append(0)
    sp_hdr_sz = 28
    strings_start = sp_hdr_sz + len(strings) * 4
    sp_sz = strings_start + len(s_data)
    sp = struct.pack("<HHIIIIII", 0x0001, sp_hdr_sz, sp_sz, len(strings), 0, 1 << 8, strings_start, 0)
    sp += b"".join(struct.pack("<I", o) for o in s_offs) + bytes(s_data)

    def _start_el(tag, attrs, ns=0xFFFFFFFF):
        a_buf = bytearray()
        for a_ns, a_name, a_val in attrs:
            a_buf += struct.pack("<IIIHBBI", a_ns, a_name, a_val, 8, 0, 0x03, a_val)
        return struct.pack("<HHI", 0x0102, 16, 36 + len(a_buf)) + struct.pack("<II", 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", ns, sidx[tag], 20, 20, len(attrs), 0, 0, 0) + bytes(a_buf)

    def _end_el(tag):
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[tag])

    body = bytearray()
    body += struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    body += _start_el("manifest", [(0xFFFFFFFF, sidx["package"], sidx[package])])
    for p in permissions:
        body += _start_el("uses-permission", [(sidx[ANDROID_NS], sidx["name"], sidx[p])])
        body += _end_el("uses-permission")
    body += _start_el("application", [(sidx[ANDROID_NS], sidx["name"], sidx[app_name])])
    body += _end_el("application")
    body += _end_el("manifest")
    body += struct.pack("<HHIII", 0x0101, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])

    total = 8 + len(sp) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp + bytes(body)


class TestDomesticSdkAndFeatures(unittest.TestCase):
    def test_android_domestic_sdks_gates_early_init_and_shake(self):
        dex_missing = _build_custom_dex([
            {
                "name": "Lcom/demo/domestic/MyApp;",
                "super": "Landroid/app/Application;",
                "methods": [
                    {"name": "onCreate", "invokes": [
                        ("Lcom/umeng/commonsdk/UMConfigure;", "init"),
                        ("Lcom/bytedance/sdk/openadsdk/TTAdSdk;", "init"),
                    ]},
                ],
            },
            {
                "name": "Lcom/demo/domestic/SplashActivity;",
                "super": "Landroid/app/Activity;",
                "methods": [
                    {"name": "startBiz", "invokes": [
                        ("Lcom/amap/api/location/AMapLocationClient;", "startLocation"),
                        ("Lcom/mobile/auth/gatewayauth/PhoneNumberAuthHelper;", "getLoginToken"),
                        ("Landroid/hardware/SensorManager;", "getDefaultSensor"),
                    ]},
                ],
            },
        ])
        axml = _build_minimal_axml(
            package="com.demo.domestic",
            app_name="com.demo.domestic.MyApp",
            permissions=["android.permission.ACCESS_FINE_LOCATION"],
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", dex_missing)
            zf.writestr("lib/arm64-v8a/libmsaoaidsec.so", b"\x7fELF")

        res = api.parse_bytes(buf.getvalue(), "domestic.apk")
        self.assertEqual(res["manifest"]["applicationName"], "com.demo.domestic.MyApp")
        # 1) 合规前置门禁缺失（高德缺 updatePrivacyShow/Agree，友盟缺 preInit）
        gates = {g["sdkId"]: g for g in res["dexGraph"]["sdkComplianceGates"]}
        self.assertEqual(gates["com.amap.api"]["status"], "missing")
        self.assertEqual(gates["com.amap.api"]["suggested"], "倾向不符合")
        self.assertIn("updatePrivacyShow", gates["com.amap.api"]["missing"])
        self.assertEqual(gates["com.umeng"]["status"], "missing")
        # 2) 启动期风险
        early = res["dexGraph"]["earlyInitRisks"]
        self.assertTrue(any("MyApp.onCreate" in e["entry"] for e in early), early)
        # 3) 业务功能画像提取（含摇一摇广告信号与一键登录）
        feat_map = {f["id"]: f for f in res["features"]}
        self.assertIn("map_location", feat_map)
        self.assertIn("onekey_login", feat_map)
        self.assertIn("ads_shake", feat_map)
        self.assertTrue(feat_map["ads_shake"]["hasShakeSignal"])
        self.assertIn("device_id_antifraud", feat_map)

        # 4) 判定层映射与政策交叉核对
        findings = judge.evaluate(res, "android", policy="我们重视您的隐私保护。")
        by_no = {f["no"]: f for f in findings}
        self.assertEqual(by_no["5.2.1.7"]["suggested"], "倾向不符合")
        self.assertTrue(any("sdk-gate" in s for s in by_no["5.2.1.7"]["sources"]))
        self.assertTrue(any("feature:ads_shake" in s for s in by_no["5.7.10.1"]["sources"]))
        self.assertTrue(any("feature-coverage" in s for s in by_no["5.1.3.1"]["sources"]))
        # 全部维持 待核实 合规边界
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

        # 5) split-dex 补齐合规前置方法后，门禁应转为 present
        dex_gate_fix = _build_custom_dex([
            {
                "name": "Lcom/demo/domestic/PrivacyHelper;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {"name": "grant", "invokes": [
                        ("Lcom/amap/api/location/AMapLocationClient;", "updatePrivacyShow"),
                        ("Lcom/amap/api/location/AMapLocationClient;", "updatePrivacyAgree"),
                        ("Lcom/umeng/commonsdk/UMConfigure;", "preInit"),
                    ]},
                ],
            },
        ])
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", dex_missing)
            zf.writestr("classes2.dex", dex_gate_fix)
        res2 = api.parse_bytes(buf2.getvalue(), "domestic-fixed.apk")
        gates2 = {g["sdkId"]: g for g in res2["dexGraph"]["sdkComplianceGates"]}
        self.assertEqual(gates2["com.amap.api"]["status"], "present")
        self.assertEqual(gates2["com.umeng"]["status"], "present")

    def test_android_packer_detection_suppresses_unused_permission_fp(self):
        axml = _build_minimal_axml(
            package="com.demo.packed",
            app_name="com.stub.StubApp",
            permissions=["android.permission.CAMERA", "android.permission.READ_CONTACTS"],
        )
        # 放一个无关 marker（如 getDeviceId），若无加固抑制会误报 5.4.1.2 权限未使用
        dex = _build_custom_dex([
            {
                "name": "Lcom/stub/StubApp;",
                "super": "Landroid/app/Application;",
                "methods": [
                    {"name": "init", "invokes": [("Landroid/telephony/TelephonyManager;", "getDeviceId")]},
                ],
            },
        ])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", dex)
            zf.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF")
        res = api.parse_bytes(buf.getvalue(), "packed.apk")
        self.assertTrue(res["packer"]["packed"])
        self.assertIn("360 加固保", res["packer"]["packers"])
        findings = judge.evaluate(res, "android", policy="我们重视隐私。")
        self.assertFalse(any(f["kind"] == "permission-unused" for f in findings), findings)
        self.assertTrue(any("packer" in s for f in findings for s in f.get("sources", [])))

    def test_ios_static_lib_sdk_detection_gate_and_shake(self):
        # 故意不放 Frameworks/*.framework，模拟 CocoaPods 静态库 .a 链接进主二进制
        macho_bin = _build_thin_macho64(
            objc_classes=["AMapLocationManager", "WXApi", "BUAdSDKManager", "CMMotionManager"],
            objc_methods=["startAccelerometerUpdatesToQueue:withHandler:", "isWXAppInstalled"],
        )
        info = plistlib.dumps({
            "CFBundleIdentifier": "com.demo.ios.domestic",
            "CFBundleShortVersionString": "2.0.0",
            "CFBundleExecutable": "DemoApp",
        })
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/DemoApp.app/Info.plist", info)
            zf.writestr("Payload/DemoApp.app/DemoApp", macho_bin)
            zf.writestr("Payload/DemoApp.app/AMap.bundle/Info.plist", b"{}")

        res = api.parse_bytes(buf.getvalue(), "static.ipa")
        self.assertIn("AMap.bundle", res["bundles"])
        sdk_ids = {s["id"] for s in judge._detect_sdks(res, "ios")}  # noqa: SLF001
        self.assertTrue({"com.amap.api", "com.tencent.mm.opensdk", "com.bytedance.openadsdk"}.issubset(sdk_ids), sdk_ids)
        gates = {g["sdkId"]: g for g in res["macho"]["sdkComplianceGates"]}
        self.assertEqual(gates["com.amap.api"]["status"], "missing")
        feat_map = {f["id"]: f for f in res["features"]}
        self.assertTrue(feat_map["ads_shake"]["hasShakeSignal"])
        findings = judge.evaluate(res, "ios", policy="本应用重视隐私。")
        self.assertTrue(any(f["no"] == "5.2.1.7" and f["suggested"] == "倾向不符合" for f in findings))

    def test_miniapp_domestic_sdk_shake_kyc_and_export_appendix(self):
        from lxml import etree
        import openpyxl
        from scripts import privacy_cli

        raw = _pack_wxapkg({
            "/app-config.json": json.dumps({"pages": ["pages/index/index"], "__usePrivacyCheck__": True}).encode("utf-8"),
            "/amap-wx.js": b"// amap miniapp sdk",
            "/app-service.js": (
                b"var m = new AMapWX({}); wx.onAccelerometerChange(function(){});"
                b"wx.startFacialRecognitionVerify({}); wx.navigateToMiniProgram({});"
            ),
        })
        res = wxapkg.parse_wxapkg(raw)
        sdk_ids = {s["id"] for s in judge._detect_sdks(res, "miniapp")}  # noqa: SLF001
        self.assertIn("com.amap.api", sdk_ids)
        feat_ids = {f["id"] for f in res["features"]}
        self.assertTrue({"map_location", "biometric_kyc", "clipboard_deeplink"}.issubset(feat_ids), feat_ids)

        # 导出 Word/Excel 静态证据附录（含畸形字段验证 XML 合法与公式注入防护）
        res["name"] = "mini-domestic.wxapkg"
        res["features"].append({"id": "bad", "name": "=CMD()", "sdks": "not_list", "rules": "5.1.3.1", "summary": "+sum"})
        res["packer"] = {"packed": True, "packers": ["@p"], "frameworks": ["=fw"], "crossPlatformApis": ["-api"], "warning": "=warn"}
        with tempfile.TemporaryDirectory() as td:
            ex = privacy_cli.cmd_export({
                "platform": "miniapp", "productName": "国内SDK附录测试",
                "outDir": td, "rows": [], "includePkgAppendix": True, "artifact": res,
            })
            self.assertTrue(ex["ok"])
            with zipfile.ZipFile(ex["docx"]["path"]) as zf:
                doc_xml = zf.read("word/document.xml")
                etree.fromstring(doc_xml)
                self.assertIn("业务功能与采集能力提取".encode("utf-8"), doc_xml)
            with zipfile.ZipFile(ex["xlsx"]["path"]) as zf:
                for n in zf.namelist():
                    if n.endswith(".xml"):
                        etree.fromstring(zf.read(n))
            wb = openpyxl.load_workbook(ex["xlsx"]["path"])
            ws = wb["代码侧静态证据附录"]
            formula_cells = [
                c for r in ws.iter_rows() for c in r
                if isinstance(c.value, str) and c.value and c.value.lstrip()[0] in ("=", "+", "-", "@")
            ]
            self.assertTrue(formula_cells, "预期包含被防护的公式形态字符串单元格")
            for c in formula_cells:
                self.assertEqual(c.data_type, "s", f"cell not forced to string: {c.value!r}")
                self.assertTrue(c.quotePrefix, f"cell missing quotePrefix: {c.value!r}")


if __name__ == "__main__":
    unittest.main()
