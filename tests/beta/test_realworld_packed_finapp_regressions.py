# -*- coding: utf-8 -*-
"""Regression tests for real-world packed financial/POS APK anomalies (v2.4.1).

All fixtures in this module use strictly synthetic, generic identifiers.
"""
from __future__ import annotations

import io
import struct
import unittest
import zipfile

from beta_package_analysis import api, axml, dex, features, judge

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _build_res_map_axml(
    package: str = "com.demo.smartpos",
    app_name: str = "com.secneo.apkwrapper.AW",
    permissions: list[str] | None = None,
    include_netsec_ref: bool = False,
    netsec_ref_id: int = 0x7F140001,
    strip_attr_names: bool = False,
) -> bytes:
    """Build a compiled binary AXML manifest with a RES_XML_RESOURCE_MAP chunk."""
    permissions = permissions or []
    # (res_id, pool_name)
    res_defs = [
        (0x01010003, "name"),
        (0x0101000E, "enabled"),
        (0x0101001D, "launchMode"),
        (0x01010280, "allowBackup"),
        (0x0101035A, "largeHeap"),
        (0x010104EC, "usesCleartextTraffic"),
        (0x01010527, "networkSecurityConfig"),
    ]
    strings: list[str] = []
    # Place mapped resource names at indices 0..len(res_defs)-1 to match res_map positions.
    for _rid, nm in res_defs:
        strings.append("" if strip_attr_names else nm)
    extra = [
        ANDROID_NS,
        "manifest",
        "package",
        package,
        "application",
        app_name,
        "activity",
        "com.demo.smartpos.MainActivity",
        "uses-permission",
    ] + list(permissions)
    for s in extra:
        if s not in strings:
            strings.append(s)
    sidx = {s: i for i, s in enumerate(strings)}
    res_idx = {nm: i for i, (_rid, nm) in enumerate(res_defs)}

    # ResStringPool (UTF-8)
    s_offs: list[int] = []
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

    # RES_XML_RESOURCE_MAP
    rm_body = b"".join(struct.pack("<I", rid) for rid, _nm in res_defs)
    rm = struct.pack("<HHI", 0x0180, 8, 8 + len(rm_body)) + rm_body

    def _start_el(tag: str, attrs: list[tuple[int, int, int, int, int]], ns: int = 0xFFFFFFFF) -> bytes:
        a_buf = bytearray()
        for a_ns, a_name, a_raw, vtype, vdata in attrs:
            a_buf += struct.pack("<IIIHBBI", a_ns, a_name, a_raw, 8, 0, vtype, vdata)
        return (
            struct.pack("<HHI", 0x0102, 16, 36 + len(a_buf))
            + struct.pack("<II", 1, 0xFFFFFFFF)
            + struct.pack("<IIHHHHHH", ns, sidx[tag], 20, 20, len(attrs), 0, 0, 0)
            + bytes(a_buf)
        )

    def _end_el(tag: str) -> bytes:
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[tag])

    app_attrs = [
        (sidx[ANDROID_NS], res_idx["name"], sidx[app_name], axml.TYPE_STRING, sidx[app_name]),
        (sidx[ANDROID_NS], res_idx["allowBackup"], 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0),
        (sidx[ANDROID_NS], res_idx["largeHeap"], 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
        (sidx[ANDROID_NS], res_idx["usesCleartextTraffic"], 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
    ]
    if include_netsec_ref:
        app_attrs.append(
            (sidx[ANDROID_NS], res_idx["networkSecurityConfig"], 0xFFFFFFFF, axml.TYPE_REFERENCE, netsec_ref_id)
        )

    body = bytearray()
    body += struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    body += _start_el("manifest", [(0xFFFFFFFF, sidx["package"], sidx[package], axml.TYPE_STRING, sidx[package])])
    for p in permissions:
        body += _start_el(
            "uses-permission",
            [(sidx[ANDROID_NS], res_idx["name"], sidx[p], axml.TYPE_STRING, sidx[p])],
        )
        body += _end_el("uses-permission")
    body += _start_el("application", app_attrs)
    body += _start_el(
        "activity",
        [
            (sidx[ANDROID_NS], res_idx["name"], sidx["com.demo.smartpos.MainActivity"], axml.TYPE_STRING, sidx["com.demo.smartpos.MainActivity"]),
            (sidx[ANDROID_NS], res_idx["enabled"], 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF),
            (sidx[ANDROID_NS], res_idx["launchMode"], 0xFFFFFFFF, axml.TYPE_INT_DEC, 2),
        ],
    )
    body += _end_el("activity")
    body += _end_el("application")
    body += _end_el("manifest")
    body += struct.pack("<HHIII", 0x0101, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])

    total = 8 + len(sp) + len(rm) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp + rm + bytes(body)


def _build_minimal_dex(classes: list[dict]) -> bytes:
    """Build a minimal valid DEX 035 with invoke-virtual calls for dex_graph testing."""
    strs = {"V", "Ljava/lang/Object;"}
    types = {"Ljava/lang/Object;"}
    protos = {("V", ())}
    methods: set[tuple[str, str, str]] = set()
    for c in classes:
        types.add(c["name"])
        strs.add(c["name"])
        types.add(c["super"])
        strs.add(c["super"])
        for m in c["methods"]:
            strs.add(m["name"])
            methods.add((c["name"], m["name"], "V"))
            for tc, tm in m["invokes"]:
                types.add(tc)
                strs.add(tc)
                strs.add(tm)
                methods.add((tc, tm, "V"))

    s_list = sorted(strs)
    s_idx = {s: i for i, s in enumerate(s_list)}
    t_list = sorted(types)
    t_idx = {t: i for i, t in enumerate(t_list)}
    p_list = sorted(protos)
    p_idx = {p: i for i, p in enumerate(p_list)}
    m_list = sorted(methods)
    m_idx = {m: i for i, m in enumerate(m_list)}

    def _uleb(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    hdr_size = 0x70
    sid_off = hdr_size
    tid_off = sid_off + len(s_list) * 4
    pid_off = tid_off + len(t_list) * 4
    mid_off = pid_off + len(p_list) * 12
    cdef_off = mid_off + len(m_list) * 8
    data = bytearray()
    base = cdef_off + len(classes) * 32

    str_data_offs: list[int] = []
    for s in s_list:
        str_data_offs.append(base + len(data))
        raw = s.encode("utf-8")
        data += _uleb(len(s)) + raw + b"\x00"
    while len(data) % 4 != 0:
        data.append(0)

    c_data_offs: list[int] = []
    for c in classes:
        code_offs: list[tuple[int, int]] = []
        for m in c["methods"]:
            insns = bytearray()
            for tc, tm in m["invokes"]:
                mi = m_idx[(tc, tm, "V")]
                insns += struct.pack("<HHH", 0x006E, mi, 0)
            insns += struct.pack("<H", 0x000E)
            while len(data) % 4 != 0:
                data.append(0)
            code_off = base + len(data)
            data += struct.pack("<HHHHII", 1, 0, 1, 0, 0, len(insns) // 2) + bytes(insns)
            code_offs.append((m_idx[(c["name"], m["name"], "V")], code_off))
        c_data_offs.append(base + len(data))
        data += _uleb(0) + _uleb(0) + _uleb(len(code_offs)) + _uleb(0)
        prev = 0
        for mi, coff in sorted(code_offs):
            data += _uleb(mi - prev) + _uleb(1) + _uleb(coff)
            prev = mi

    total = base + len(data)
    buf = bytearray(total)
    struct.pack_into("<8sI20sIII", buf, 0, b"dex\n035\x00", 0, b"\x00" * 20, total, hdr_size, 0x12345678)
    struct.pack_into("<II", buf, 56, len(s_list), sid_off)
    struct.pack_into("<II", buf, 64, len(t_list), tid_off)
    struct.pack_into("<II", buf, 72, len(p_list), pid_off)
    struct.pack_into("<II", buf, 88, len(m_list), mid_off)
    struct.pack_into("<II", buf, 96, len(classes), cdef_off)
    struct.pack_into("<II", buf, 104, len(data), base)
    for i, off in enumerate(str_data_offs):
        struct.pack_into("<I", buf, sid_off + i * 4, off)
    for i, t in enumerate(t_list):
        struct.pack_into("<I", buf, tid_off + i * 4, s_idx[t])
    for i, (ret, _args) in enumerate(p_list):
        struct.pack_into("<III", buf, pid_off + i * 12, s_idx["V"], t_idx["Ljava/lang/Object;" if ret == "Ljava/lang/Object;" else "Ljava/lang/Object;"], 0)
    for i, (tc, tm, _tr) in enumerate(m_list):
        struct.pack_into("<HHI", buf, mid_off + i * 8, t_idx[tc], p_idx[("V", ())], s_idx[tm])
    for i, c in enumerate(classes):
        struct.pack_into(
            "<IIIIIIII",
            buf,
            cdef_off + i * 32,
            t_idx[c["name"]],
            1,
            t_idx[c["super"]],
            0,
            0xFFFFFFFF,
            0,
            c_data_offs[i],
            0,
        )
    buf[base:] = data
    return bytes(buf)


class TestRealworldPackedFinappRegressions(unittest.TestCase):
    def test_axml_res_map_ids_and_network_security_ref(self):
        # 1) largeHeap=true (0x0101035A) must NOT be misparsed as networkSecurityConfig
        buf_no_ref = _build_res_map_axml(include_netsec_ref=False, strip_attr_names=True)
        m1, err1 = axml.parse_manifest_safe(buf_no_ref)
        self.assertEqual(err1, "")
        assert m1 is not None
        self.assertEqual(m1.network_security_config, "")
        self.assertFalse(m1.allow_backup)
        self.assertTrue(m1.uses_cleartext)
        self.assertEqual(m1.application_name, "com.secneo.apkwrapper.AW")

        # Verify enabled/launchMode are not swapped
        root = axml.parse(buf_no_ref)
        act = root.find("activity")
        assert act is not None
        self.assertTrue(act.flag("enabled"))
        self.assertEqual(act.value("launchMode"), "2")

        # 2) Real networkSecurityConfig (0x01010527) as TYPE_REFERENCE renders as @0x...
        buf_ref = _build_res_map_axml(include_netsec_ref=True, netsec_ref_id=0x7F140001, strip_attr_names=True)
        m2, err2 = axml.parse_manifest_safe(buf_ref)
        self.assertEqual(err2, "")
        assert m2 is not None
        self.assertEqual(m2.network_security_config, "@0x7f140001")

    def test_dex_76char_descriptor_strips_uleb_length_L_prefix(self):
        # 0x4C == 76 == ord('L'), simulating a DEX string_data_item of length 76
        sample = b"\x00\x4cLcom/demo/finapp/service/VeryLongHelperClassNameForDeviceRiskCheckUtilAb;\x00"
        noise = b"\x00\x4cLandroid/support/v4/app/VeryLongSystemClassNameForCompatibilityHelperAbc;\x00"
        counts = dex.scan_dex_stream([sample + noise], seg_len=2, keep_noise=False, max_seg_len=4)
        pkgs = dex.packages_from_counts(counts)
        self.assertIn("com.demo.finapp", pkgs)
        self.assertFalse(any(p.startswith("Lcom.") for p in pkgs), pkgs)
        self.assertFalse(any(p.startswith("Landroid") for p in pkgs), pkgs)

    def test_policy_scan_so_budget_does_not_starve_html_or_dex(self):
        axml_buf = _build_res_map_axml(permissions=["android.permission.CAMERA"])
        # Put large .so files (>4MB total) BEFORE res/raw/privacypolicy.html
        big_so = b"\x7fELF" + b"\x00" * (3 * 1024 * 1024)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", axml_buf)
            zf.writestr("lib/arm64-v8a/libhuge_a.so", big_so)
            zf.writestr("lib/arm64-v8a/libhuge_b.so", big_so)
            zf.writestr("lib/arm64-v8a/libsmall.so", b"\x7fELF" + b"small")
            zf.writestr("res/raw/privacypolicy.html", "<html><body>隐私政策正文示例</body></html>".encode("utf-8"))
            zf.writestr("classes.dex", b"dex\n035\x00" + b"https://demo.example.com/privacy-policy")

        res = api.parse_bytes(buf.getvalue(), "so-budget.apk")
        pe = res["policyEntry"]
        self.assertTrue(pe["hasEntry"])
        self.assertIn("res/raw/privacypolicy.html", pe["scanned"])
        self.assertIn("classes.dex", pe["scanned"])
        self.assertNotIn("lib/arm64-v8a/libhuge_a.so", pe["scanned"])
        self.assertNotIn("lib/arm64-v8a/libhuge_b.so", pe["scanned"])
        self.assertIn("https://demo.example.com/privacy-policy", pe["urls"])

    def test_false_positive_guards_device_fp_packer_shake_firebase(self):
        # Device fingerprint SDK must NOT trigger 5.7.8.1 biometric
        fake_pkg = {
            "format": "apk",
            "manifest": {"package": "com.demo.cleanapp", "applicationName": "com.demo.cleanapp.App", "permissions": []},
            "packages": ["com.tendcloud.tenddata", "com.google.android.gms.ads.identifier"],
            "nativeLibs": ["lib/arm64-v8a/libsgmain.so"],
            "apiRefs": {"hits": [{"marker": "getDefaultSensor", "label": "传感器", "info": "加速度计", "count": 1, "rules": ["5.7.10.1"]}]},
            "dexGraph": {"callChains": [], "sdkComplianceGates": [], "earlyInitRisks": []},
            "policyEntry": {"hasEntry": True, "phrases": {"隐私政策": 1}, "urls": [], "scanned": ["classes.dex"]},
        }
        sdks = judge._detect_sdks(judge._facts(fake_pkg), "android")  # noqa: SLF001
        sdk_ids = {s["id"] for s in sdks}
        self.assertIn("com.tendcloud", sdk_ids)
        self.assertIn("com.alibaba.wireless.security", sdk_ids)
        self.assertNotIn("com.google.firebase", sdk_ids)

        packer = features.detect_packer_and_frameworks(fake_pkg, "android", detected_sdks=sdks)
        self.assertFalse(packer["packed"], packer)
        self.assertNotIn("阿里聚安全", packer["packers"])

        feats = features.extract_business_features(fake_pkg, "android", detected_sdks=sdks)
        feat_ids = {f["id"] for f in feats}
        self.assertNotIn("ads_shake", feat_ids)

        findings = judge.evaluate(fake_pkg, "android", policy="本应用重视隐私保护。")
        by_no = {f["no"]: f for f in findings}
        self.assertNotIn("5.7.8.1", by_no)
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

    def test_packed_finapp_assets_versioned_so_and_riskstub_attribution(self):
        axml_buf = _build_res_map_axml(
            package="com.demo.smartpos",
            app_name="com.secneo.apkwrapper.AW",
            permissions=[
                "android.permission.CAMERA",
                "android.permission.READ_PRIVILEGED_PHONE_STATE",
                "android.permission.READ_SETTINGS",
                "android.permission.REORDER_TASKS",
                "android.permission.FLASHLIGHT",
            ],
        )
        risk_dex = _build_minimal_dex([
            {
                "name": "Lcom/coralline/sea/a0;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {"name": "run", "invokes": [("Landroid/telephony/TelephonyManager;", "getDeviceId")]},
                ],
            },
            {
                "name": "Lcom/alipay/pushsdk/thirdparty/MPaaSNcActivity;",
                "super": "Ljava/lang/Object;",
                "methods": [{"name": "open", "invokes": []}],
            },
        ])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml_buf)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
            zf.writestr("assets/RiskStub.dex", risk_dex)
            zf.writestr("lib/x86/libDexHelper-x86.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libWebViewCore_3.22.2_7z_uc.so", b"\x7fELF")
            zf.writestr("lib/armeabi-v7a/libexidcard.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libijkplayer.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/liblocal_ivw.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libmpaascpu.so", b"\x7fELF")
            zf.writestr("lib/arm64-v8a/libsgmiscso-5.5.9.so", b"\x7fELF")
            zf.writestr("assets/idl-license.face-android", b"LIC")
            zf.writestr("assets/facedetect.binary", b"BIN")
            zf.writestr("assets/idl_license_ocr_bankcard", b"LIC")

        res = api.parse_bytes(buf.getvalue(), "demo-smartpos.apk")
        self.assertTrue(res["packer"]["packed"])
        self.assertEqual(res["packer"]["packers"], ["梆梆加固"])

        sdks = judge._detect_sdks(judge._facts(res), "android")  # noqa: SLF001
        sdk_ids = {s["id"] for s in sdks}
        self.assertTrue({
            "com.secneo",
            "com.bangcle.everisk",
            "com.uc.webview",
            "com.exocr.exidcard",
            "com.baidu.idl.face",
            "com.baidu.ocr",
            "com.alipay.pushsdk",
            "com.iflytek",
            "ant.mpaas",
            "com.alibaba.wireless.security",
            "tv.danmaku.ijk.media",
        }.issubset(sdk_ids), sdk_ids)

        feat_ids = {f["id"] for f in res["features"]}
        self.assertTrue({"biometric_kyc", "ocr_identity", "device_id_antifraud", "push_autostart"}.issubset(feat_ids), feat_ids)

        findings = judge.evaluate(res, "android", policy="本应用重视隐私保护。")
        by_no = {f["no"]: f for f in findings}
        self.assertIn("5.7.8.1", by_no)
        self.assertIn("com.baidu.idl.face", by_no["5.7.8.1"]["sources"])
        self.assertIn("android.permission.READ_PRIVILEGED_PHONE_STATE", by_no["5.7.3.1"]["sources"])
        self.assertIn("android.permission.READ_SETTINGS", by_no["5.7.3.1"]["sources"])
        self.assertIn("android.permission.REORDER_TASKS", by_no["5.4.1.1"]["sources"])
        # All findings remain strictly 待核实
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))
        # No false positive unused permission on packed APK
        self.assertFalse(any(f["kind"] == "permission-unused" for f in findings))


if __name__ == "__main__":
    unittest.main()
