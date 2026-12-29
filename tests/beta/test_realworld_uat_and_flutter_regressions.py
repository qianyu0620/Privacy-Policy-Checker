# -*- coding: utf-8 -*-
"""Regression tests for UAT banking & Flutter real-world APK anomalies (v2.4.2).

All fixtures use strictly synthetic, anonymized identifiers.
"""
from __future__ import annotations

import gzip
import io
import struct
import unittest
import zipfile

from beta_package_analysis import api, axml, dex_graph, judge, policy_scan

ANDROID_NS = "http://schemas.android.com/apk/res/android"


def _build_nsc_axml(base_cleartext: bool = False, clear_domains: list[str] | None = None, user_cert: bool = False) -> bytes:
    """Build a compiled binary AXML network_security_config.xml with CDATA text nodes."""
    clear_domains = clear_domains or []
    strings = [
        "network-security-config",
        "base-config",
        "domain-config",
        "domain",
        "trust-anchors",
        "certificates",
        "cleartextTrafficPermitted",
        "includeSubdomains",
        "src",
        "user",
    ] + list(clear_domains)
    sidx = {s: i for i, s in enumerate(strings)}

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
    sp = struct.pack("<HHIIIIII", 0x0001, sp_hdr_sz, strings_start + len(s_data), len(strings), 0, 1 << 8, strings_start, 0)
    sp += b"".join(struct.pack("<I", o) for o in s_offs) + bytes(s_data)

    def _start_el(tag: str, attrs: list[tuple[str, int, int, int]]) -> bytes:
        abuf = bytearray()
        for nm, araw, vt, vd in attrs:
            abuf += struct.pack("<IIIHBBI", 0xFFFFFFFF, sidx[nm], araw, 8, 0, vt, vd)
        return (
            struct.pack("<HHI", 0x0102, 16, 36 + len(abuf))
            + struct.pack("<II", 1, 0xFFFFFFFF)
            + struct.pack("<IIHHHHHH", 0xFFFFFFFF, sidx[tag], 20, 20, len(attrs), 0, 0, 0)
            + bytes(abuf)
        )

    def _cdata(text: str) -> bytes:
        return struct.pack("<HHIII", 0x0104, 16, 28, 1, 0xFFFFFFFF) + struct.pack("<III", sidx[text], 8, 0)

    def _end_el(tag: str) -> bytes:
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[tag])

    body = bytearray()
    body += _start_el("network-security-config", [])
    body += _start_el("base-config", [("cleartextTrafficPermitted", 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF if base_cleartext else 0)])
    if user_cert:
        body += _start_el("trust-anchors", [])
        body += _start_el("certificates", [("src", sidx["user"], axml.TYPE_STRING, sidx["user"])])
        body += _end_el("certificates")
        body += _end_el("trust-anchors")
    body += _end_el("base-config")
    if clear_domains:
        body += _start_el("domain-config", [("cleartextTrafficPermitted", 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF)])
        for dom in clear_domains:
            body += _start_el("domain", [("includeSubdomains", 0xFFFFFFFF, axml.TYPE_INT_BOOLEAN, 0xFFFFFFFF)])
            body += _cdata(dom)
            body += _end_el("domain")
        body += _end_el("domain-config")
    body += _end_el("network-security-config")
    total = 8 + len(sp) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp + bytes(body)


def _build_manifest_axml(package: str, app_name: str, perms: list[str], netsec_ref: int = 0) -> bytes:
    res_defs = [
        (0x01010003, "name"),
        (0x01010527, "networkSecurityConfig"),
    ]
    strings = [nm for _rid, nm in res_defs]
    for s in [ANDROID_NS, "manifest", "package", package, "application", app_name, "uses-permission"] + perms:
        if s not in strings:
            strings.append(s)
    sidx = {s: i for i, s in enumerate(strings)}
    ridx = {nm: i for i, (_rid, nm) in enumerate(res_defs)}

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
    sp = struct.pack("<HHIIIIII", 0x0001, sp_hdr_sz, strings_start + len(s_data), len(strings), 0, 1 << 8, strings_start, 0)
    sp += b"".join(struct.pack("<I", o) for o in s_offs) + bytes(s_data)
    rm_body = b"".join(struct.pack("<I", rid) for rid, _nm in res_defs)
    rm = struct.pack("<HHI", 0x0180, 8, 8 + len(rm_body)) + rm_body

    def _start_el(tag: str, attrs: list[tuple[int, int, int, int, int]]) -> bytes:
        abuf = bytearray()
        for ans, anm, araw, vt, vd in attrs:
            abuf += struct.pack("<IIIHBBI", ans, anm, araw, 8, 0, vt, vd)
        return (
            struct.pack("<HHI", 0x0102, 16, 36 + len(abuf))
            + struct.pack("<II", 1, 0xFFFFFFFF)
            + struct.pack("<IIHHHHHH", 0xFFFFFFFF, sidx[tag], 20, 20, len(attrs), 0, 0, 0)
            + bytes(abuf)
        )

    def _end_el(tag: str) -> bytes:
        return struct.pack("<HHIII", 0x0103, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[tag])

    app_attrs = [(sidx[ANDROID_NS], ridx["name"], sidx[app_name], axml.TYPE_STRING, sidx[app_name])]
    if netsec_ref:
        app_attrs.append((sidx[ANDROID_NS], ridx["networkSecurityConfig"], 0xFFFFFFFF, axml.TYPE_REFERENCE, netsec_ref))

    body = bytearray()
    body += struct.pack("<HHIII", 0x0100, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    body += _start_el("manifest", [(0xFFFFFFFF, sidx["package"], sidx[package], axml.TYPE_STRING, sidx[package])])
    for p in perms:
        body += _start_el("uses-permission", [(sidx[ANDROID_NS], ridx["name"], sidx[p], axml.TYPE_STRING, sidx[p])])
        body += _end_el("uses-permission")
    body += _start_el("application", app_attrs)
    body += _end_el("application")
    body += _end_el("manifest")
    body += struct.pack("<HHIII", 0x0101, 16, 24, 1, 0xFFFFFFFF) + struct.pack("<II", 0xFFFFFFFF, sidx[ANDROID_NS])
    total = 8 + len(sp) + len(rm) + len(body)
    return struct.pack("<HHI", 0x0003, 8, total) + sp + rm + bytes(body)


def _build_dex_with_ops(classes: list[dict]) -> bytes:
    """Build a minimal valid DEX 035 supporting const-string (0x1a) and invoke-virtual (0x6e)."""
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
            for sv in m.get("strings", []):
                strs.add(sv)
            for tc, tm in m.get("invokes", []):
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

    str_data_offs = []
    for s in s_list:
        str_data_offs.append(base + len(data))
        raw = s.encode("utf-8")
        data += _uleb(len(s)) + raw + b"\x00"
    while len(data) % 4 != 0:
        data.append(0)

    c_data_offs = []
    for c in classes:
        code_offs = []
        for m in c["methods"]:
            insns = bytearray()
            for sv in m.get("strings", []):
                insns += struct.pack("<HH", 0x001A, s_idx[sv])
            for tc, tm in m.get("invokes", []):
                insns += struct.pack("<HHH", 0x006E, m_idx[(tc, tm, "V")], 0)
            insns += struct.pack("<H", 0x000E)
            while len(data) % 4 != 0:
                data.append(0)
            coff = base + len(data)
            data += struct.pack("<HHHHII", 1, 0, 1, 0, 0, len(insns) // 2) + bytes(insns)
            code_offs.append((m_idx[(c["name"], m["name"], "V")], coff))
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
    for i, _p in enumerate(p_list):
        struct.pack_into("<III", buf, pid_off + i * 12, s_idx["V"], t_idx["Ljava/lang/Object;"], 0)
    for i, (tc, tm, _tr) in enumerate(m_list):
        struct.pack_into("<HHI", buf, mid_off + i * 8, t_idx[tc], p_idx[("V", ())], s_idx[tm])
    for i, c in enumerate(classes):
        struct.pack_into("<IIIIIIII", buf, cdef_off + i * 32, t_idx[c["name"]], 1, t_idx[c["super"]], 0, 0xFFFFFFFF, 0, c_data_offs[i], 0)
    buf[base:] = data
    return bytes(buf)


class TestRealworldUatAndFlutterRegressions(unittest.TestCase):
    def test_network_security_config_axml_and_plain_xml(self):
        # 1) Binary AXML with base-config cleartext + user cert + domain exception
        nsc_bin = _build_nsc_axml(base_cleartext=True, clear_domains=["uat.demo.example.org"], user_cert=True)
        detail = axml.parse_network_security_config(nsc_bin)
        assert detail is not None
        self.assertTrue(detail["baseCleartext"])
        self.assertTrue(detail["trustUserCerts"])
        self.assertEqual(detail["cleartextDomains"], ["uat.demo.example.org"])

        # 2) Plain XML fallback
        plain = (
            b'<?xml version="1.0" encoding="utf-8"?>'
            b'<network-security-config>'
            b'  <domain-config cleartextTrafficPermitted="true">'
            b'    <domain includeSubdomains="true">legacy.demo.example.org</domain>'
            b'  </domain-config>'
            b'</network-security-config>'
        )
        detail2 = axml.parse_network_security_config(plain)
        assert detail2 is not None
        self.assertFalse(detail2["baseCleartext"])
        self.assertFalse(detail2["trustUserCerts"])
        self.assertEqual(detail2["cleartextDomains"], ["legacy.demo.example.org"])

        # 3) Integrated APK -> judge emits high-confidence 5.8.6.1 倾向不符合 (still 待核实)
        mani = _build_manifest_axml("com.demo.macauapp", "com.demo.macauapp.App", ["android.permission.RESTART_PACKAGES"], netsec_ref=0x7F110000)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", mani)
            zf.writestr("res/xml/network_security_config.xml", nsc_bin)
            zf.writestr("lib/arm64-v8a/libYTKeyboard.so", b"\x7fELF")
            zf.writestr("assets/yt_safe.cfg", b"cfg")
            zf.writestr("classes.dex", b"dex\n035\x00" + "page/privacyTerms/privacyTerms.html 私隱政策".encode("utf-8"))

        res = api.parse_bytes(buf.getvalue(), "demo-uat.apk")
        self.assertTrue(res["policyEntry"]["hasEntry"])
        self.assertIn("私隱政策", res["policyEntry"]["phrases"])
        sdks = {s["id"] for s in judge._detect_sdks(judge._facts(res), "android")}  # noqa: SLF001
        self.assertIn("com.yitong.safe", sdks)
        findings = judge.evaluate(res, "android")
        by_no = {f["no"]: f for f in findings}
        self.assertEqual(by_no["5.8.6.1"]["suggested"], "倾向不符合")
        self.assertIn("manifest.networkSecurityConfig.cleartext", by_no["5.8.6.1"]["sources"])
        self.assertIn("manifest.networkSecurityConfig.userCerts", by_no["5.8.6.1"]["sources"])
        self.assertIn("android.permission.RESTART_PACKAGES", by_no["5.4.1.1"]["sources"])
        self.assertNotIn("5.1.1.1", by_no)
        self.assertTrue(all(f["conclusion"] == "待核实" for f in findings))

    def test_body_sensors_and_jverification_string_probe_do_not_false_positive(self):
        dex_buf = _build_dex_with_ops([
            {
                "name": "Lcom/demo/clean/App;",
                "super": "Landroid/app/Application;",
                "methods": [
                    {
                        "name": "onCreate",
                        "strings": [
                            "android.permission.BODY_SENSORS",
                            "cn.jiguang.verifysdk.api.JVerificationInterface",
                        ],
                    },
                ],
            },
        ])
        mani = _build_manifest_axml("com.demo.clean", "com.demo.clean.App", ["com.huawei.android.launcher.permission.CHANGE_BADGE"])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", mani)
            zf.writestr("classes.dex", dex_buf)
        res = api.parse_bytes(buf.getvalue(), "demo-clean.apk")
        hits = {h["marker"] for h in res["apiRefs"]["hits"]}
        self.assertNotIn("BODY_SENSORS", hits)
        self.assertNotIn("Lcn/jiguang/verifysdk/api/JVerificationInterface;", hits)
        feat_ids = {f["id"] for f in res["features"]}
        self.assertNotIn("onekey_login", feat_ids)
        findings = judge.evaluate(res, "android")
        self.assertFalse(any(f["no"] == "5.7.8.1" for f in findings))

    def test_dex_graph_per_caller_taint_support_filter_and_reflection_gate(self):
        dex_buf = _build_dex_with_ops([
            {
                "name": "Landroidx/core/app/NotificationCompat;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {
                        "name": "getEnabledListeners",
                        "strings": ["enabled_notification_listeners"],
                        "invokes": [("Landroid/provider/Settings$Secure;", "getString")],
                    },
                    {
                        "name": "deadExactAlarm",
                        "invokes": [("Landroid/app/AlarmManager;", "setExact")],
                    },
                ],
            },
            {
                "name": "Lcom/demo/fluttercity/DeviceUtil;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {
                        "name": "readAid",
                        "strings": ["android_id"],
                        "invokes": [("Landroid/provider/Settings$Secure;", "getString")],
                    },
                ],
            },
            {
                "name": "Lcom/amap/flutter/map/utils/ConvertUtil;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {
                        "name": "setPrivacyStatement",
                        "strings": ["updatePrivacyShow", "updatePrivacyAgree"],
                        "invokes": [("Ljava/lang/Class;", "getMethod")],
                    },
                ],
            },
            {
                "name": "Lcom/demo/fluttercity/MapPage;",
                "super": "Ljava/lang/Object;",
                "methods": [
                    {
                        "name": "start",
                        "invokes": [("Lcom/amap/api/location/AMapLocationClient;", "startLocation")],
                    },
                ],
            },
        ])
        dg = dex_graph.analyze_dex_bytes(dex_buf)
        chains = [c["chain"] for c in dg["callChains"]]
        # Only DeviceUtil.readAid (NOT NotificationCompat.getEnabledListeners) should appear!
        self.assertTrue(any("DeviceUtil.readAid" in c for c in chains), chains)
        self.assertFalse(any("NotificationCompat.getEnabledListeners" in c for c in chains), chains)
        # Dead AndroidX scheduling wrapper must NOT appear
        self.assertFalse(any("deadExactAlarm" in s["caller"] for s in dg["schedulingCalls"]), dg["schedulingCalls"])
        # Reflection AMap privacy gate must be recognized as present
        gates = {g["sdkId"]: g for g in dg["sdkComplianceGates"]}
        self.assertEqual(gates["com.amap.api"]["status"], "present")
        self.assertEqual(gates["com.amap.api"]["suggested"], "需实测")

    def test_flutter_libapp_and_notices_extraction(self):
        mani = _build_manifest_axml("com.demo.fluttercity", "com.demo.fluttercity.MainApp", ["android.permission.CAMERA"])
        # Make libapp.so > 2MB so it proves primary_libapp bypasses _MAX_SO_POLICY_FILE
        libapp_payload = (
            b"\x7fELF"
            + b"\x00" * (2 * 1024 * 1024 + 128)
            + b"https://api.demo-city.example.org/app/privacy_statement\x00"
            + b"amap_flutter_location\x00"
        )
        notices_txt = (
            "geolocator\n\nMIT License\n"
            + "-" * 80 + "\n"
            + "flutter_inappwebview\n\nApache License\n"
            + "-" * 80 + "\n"
            + "mobile_scanner\n\nBSD License\n"
        ).encode("utf-8")
        notices_gz = gzip.compress(notices_txt)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", mani)
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
            zf.writestr("lib/arm64-v8a/libapp.so", libapp_payload)
            zf.writestr("lib/arm64-v8a/libbarhopper_v3.so", b"\x7fELF")
            zf.writestr("assets/flutter_assets/NOTICES.Z", notices_gz)
            zf.writestr("assets/flutter_assets/AssetManifest.json", b"{}")

        res = api.parse_bytes(buf.getvalue(), "demo-flutter.apk")
        self.assertIn("api.demo-city.example.org", res["endpoints"]["domains"])
        self.assertTrue(res["policyEntry"]["hasEntry"])
        self.assertIn("https://api.demo-city.example.org/app/privacy_statement", res["policyEntry"]["urls"])
        self.assertIn("amap_flutter_location", res["dexGraph"]["flutterChannels"])
        self.assertIn("flutter.baseflow.com/geolocator", res["dexGraph"]["flutterChannels"])
        self.assertTrue({"geolocator", "flutter_inappwebview", "mobile_scanner"}.issubset(set(res.get("flutterPlugins") or [])))
        sdks = {s["id"] for s in judge._detect_sdks(judge._facts(res), "android")}  # noqa: SLF001
        self.assertIn("com.google.mlkit.barcode", sdks)

    def test_traditional_chinese_policy_phrases(self):
        pe = policy_scan.scan_bytes("請閱讀我們的私隱政策及個人資料收集聲明，或查看 privacyTerms.html".encode("utf-8"))
        self.assertTrue(pe["hasEntry"])
        self.assertIn("私隱政策", pe["phrases"])
        self.assertIn("個人資料收集聲明", pe["phrases"])
        self.assertIn("privacy policy (en)", pe["phrases"])


if __name__ == "__main__":
    unittest.main()
