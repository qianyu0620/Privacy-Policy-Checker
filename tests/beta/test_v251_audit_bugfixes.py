# -*- coding: utf-8 -*-
"""v2.5.1 多轮深度审计回归测试（全部使用合成匿名载荷，零真实样本信息）。"""
from __future__ import annotations

import hashlib
import html
import io
import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

from beta_package_analysis import (
    _aes,
    api,
    api_scan,
    dex_graph,
    endpoints,
    hap,
    judge,
    macho,
    pierce,
    policy_scan,
    wxapkg,
)
from privacy_compliance import docx_writer, engine, links, policy, xlsx_writer
from tests.beta.test_shell_piercing_and_superapp_streaming import (
    _build_arsc,
    _build_axml_with_meta,
    _build_dex_with_methods,
    _pack_string_pool,
)


def _build_arsc_284_weak_compact_and_cjk() -> bytes:
    """构建 headerSize=284、含 FLAG_WEAK(0x0004)、FLAG_COMPACT(0x0008)、多语言 CJK 与 TYPE_REFERENCE 的 resources.arsc。"""
    gstrings = ["res/xml/nsc.xml", "DemoSuperApp", "演示超级应用", "compact_str"]
    gpool = _pack_string_pool(gstrings, utf8=True)
    tpool = _pack_string_pool(["attr", "xml", "string"], utf8=True)
    kpool = _pack_string_pool(["nsc_main", "app_name", "alias_name", "compact_key", "umeng_socialize_ok"], utf8=True)

    # Type 2, Config 1 (default/en):
    #   0: FLAG_WEAK (0x0004) -> "res/xml/nsc.xml" (idx 0)
    #   1: standard -> "DemoSuperApp" (idx 1)
    #   2: TYPE_REFERENCE -> 0x7f020001
    #   3: FLAG_COMPACT (0x0008) -> "compact_str" (idx 3)
    e0 = struct.pack("<HHI", 8, 0x0004, 0) + struct.pack("<HBBI", 8, 0, 0x03, 0)
    e1 = struct.pack("<HHI", 8, 0x0000, 1) + struct.pack("<HBBI", 8, 0, 0x03, 1)
    e2 = struct.pack("<HHI", 8, 0x0000, 2) + struct.pack("<HBBI", 8, 0, 0x01, 0x7F020001)
    e3 = struct.pack("<HHI", 3, 0x0008 | (0x03 << 8), 3)
    body1 = e0 + e1 + e2 + e3
    offs1 = [0, len(e0), len(e0) + len(e1), len(e0) + len(e1) + len(e2)]
    arr1 = struct.pack("<4I", *offs1)
    t1 = struct.pack("<HHIBBBBII", 0x0201, 20, 20 + len(arr1) + len(body1), 2, 0, 0, 0, 4, 20 + len(arr1)) + arr1 + body1

    # Type 2, Config 2 (zh):
    #   0: FLAG_WEAK -> "res/xml/nsc.xml"
    #   1: standard -> "演示超级应用" (CJK should replace pure-ASCII "DemoSuperApp")
    c0 = struct.pack("<HHI", 8, 0x0004, 0) + struct.pack("<HBBI", 8, 0, 0x03, 0)
    c1 = struct.pack("<HHI", 8, 0x0000, 1) + struct.pack("<HBBI", 8, 0, 0x03, 2)
    body2 = c0 + c1
    arr2 = struct.pack("<2I", 0, len(c0))
    t2 = struct.pack("<HHIBBBBII", 0x0201, 20, 20 + len(arr2) + len(body2), 2, 0, 0, 0, 2, 20 + len(arr2)) + arr2 + body2

    pkg_hsize = 284
    type_strings_off = pkg_hsize
    key_strings_off = type_strings_off + len(tpool)
    pkg_name = "com.demo.aapt1".encode("utf-16-le").ljust(256, b"\x00")
    pkg_body = tpool + kpool + t1 + t2
    pkg_hdr = (
        struct.pack("<HHII", 0x0200, pkg_hsize, pkg_hsize + len(pkg_body), 0x7F)
        + pkg_name
        + struct.pack("<IIII", type_strings_off, 0, key_strings_off, 0)
    )
    table_body = gpool + pkg_hdr + pkg_body
    return struct.pack("<HHII", 0x0002, 12, 12 + len(table_body), 1) + table_body


class V251AuditBugfixesTests(unittest.TestCase):
    def test_arsc_284_flag_weak_compact_cjk_and_alias(self):
        arsc = _build_arsc_284_weak_compact_and_cjk()
        res = pierce.parse_arsc_bytes(
            arsc,
            want_res_ids={0x7F020000, 0x7F020001, 0x7F020002, 0x7F020003},
        )
        self.assertEqual(res["resolvedIds"][0x7F020000], "res/xml/nsc.xml")
        self.assertEqual(res["resolvedIds"][0x7F020001], "演示超级应用")
        self.assertEqual(res["resolvedIds"][0x7F020002], "演示超级应用")
        self.assertEqual(res["resolvedIds"][0x7F020003], "compact_str")
        self.assertIn("com.umeng.share", res["arscSdkIds"])

    def test_arsc_cyclic_reference_terminates_cleanly(self):
        gpool = _pack_string_pool(["dummy"], utf8=True)
        tpool = _pack_string_pool(["attr", "string"], utf8=True)
        kpool = _pack_string_pool(["k0", "k1"], utf8=True)
        e0 = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 0x01, 0x7F020001)
        e1 = struct.pack("<HHI", 8, 0, 1) + struct.pack("<HBBI", 8, 0, 0x01, 0x7F020000)
        arr = struct.pack("<2I", 0, len(e0))
        t1 = struct.pack("<HHIBBBBII", 0x0201, 20, 20 + len(arr) + len(e0) + len(e1), 2, 0, 0, 0, 2, 20 + len(arr)) + arr + e0 + e1
        pkg_body = tpool + kpool + t1
        pkg_hdr = (
            struct.pack("<HHII", 0x0200, 288, 288 + len(pkg_body), 0x7F)
            + "com.demo.cyc".encode("utf-16-le").ljust(256, b"\x00")
            + struct.pack("<IIIII", 288, 0, 288 + len(tpool), 0, 0)
        )
        arsc = struct.pack("<HHII", 0x0002, 12, 12 + len(gpool) + len(pkg_hdr) + len(pkg_body), 1) + gpool + pkg_hdr + pkg_body
        res = pierce.parse_arsc_bytes(arsc, want_res_ids={0x7F020000, 0x7F020001})
        self.assertEqual(res["resolvedIds"], {})

    def test_arsc_indirect_alias_outside_want_set_and_links_malformed_policy_entry(self):
        # 1) 目标资源 ID (0x7f020000) 不在初始 want_res_ids 中时仍可完成 1 跳别名解析
        gpool = _pack_string_pool(["间接中文应用名"], utf8=True)
        tpool = _pack_string_pool(["attr", "string"], utf8=True)
        kpool = _pack_string_pool(["k_target", "k_alias"], utf8=True)
        e0 = struct.pack("<HHI", 8, 0, 0) + struct.pack("<HBBI", 8, 0, 0x03, 0)
        e1 = struct.pack("<HHI", 8, 0, 1) + struct.pack("<HBBI", 8, 0, 0x01, 0x7F020000)
        arr = struct.pack("<2I", 0, len(e0))
        t1 = struct.pack("<HHIBBBBII", 0x0201, 20, 20 + len(arr) + len(e0) + len(e1), 2, 0, 0, 0, 2, 20 + len(arr)) + arr + e0 + e1
        pkg_body = tpool + kpool + t1
        pkg_hdr = (
            struct.pack("<HHII", 0x0200, 288, 288 + len(pkg_body), 0x7F)
            + "com.demo.ref".encode("utf-16-le").ljust(256, b"\x00")
            + struct.pack("<IIIII", 288, 0, 288 + len(tpool), 0, 0)
        )
        arsc = struct.pack("<HHII", 0x0002, 12, 12 + len(gpool) + len(pkg_hdr) + len(pkg_body), 1) + gpool + pkg_hdr + pkg_body
        res = pierce.parse_arsc_bytes(arsc, want_res_ids={0x7F020001})
        self.assertEqual(res["resolvedIds"].get(0x7F020001), "间接中文应用名")

        # 2) links.extract_policy_links 对畸形 policyEntry 不抛 AttributeError
        for bad_pe in (None, "str", 123, True, [], {"urls": "not-a-list"}, {"urls": [None, 123, ""]}):
            self.assertEqual(links.extract_policy_links(None, artifact={"policyEntry": bad_pe}), [])

    def test_hidden_dex_budget_no_truncation_and_api_scanned(self):
        hidden_dex = _build_dex_with_methods([
            {"name": "Lcom/demo/hid/H;", "methods": [
                {"name": "call", "invokes": [("Landroid/telephony/TelephonyManager;", "getDeviceId")]},
            ]},
        ])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _build_axml_with_meta("com.demo.hid", "com.stub.StubApp"))
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 120)
            zf.writestr("assets/payload.bin", hidden_dex)
            zf.writestr("lib/arm64-v8a/libjiagu.so", b"\x7fELF" + b"\x00" * 16)
            zf.writestr("lib/arm64-v8a/libappcore.so", b"\x7fELF\x00getImei\x00https://so-api.demo.example/v1\x00")
        res = api.parse_bytes(buf.getvalue(), "hid.apk")
        self.assertIn("assets/payload.bin", res["apiRefs"]["scanned"])
        self.assertIn("lib/arm64-v8a/libappcore.so", res["apiRefs"]["scanned"])

    def test_endpoints_splits_glued_and_filters_license_and_doc_urls(self):
        ep = endpoints.extract_endpoints([
            b"'https://api-a.demo.example/v1','https://api-b.demo.example/v2'",
            b"http://login.demo.example/a.htm;https://oauth.demo.example/auth",
            b"http://opensource.org/licenses/MIT",
            b"http://www.gnu.org/licenses/gpl-3.0.html",
            b"http://loopj.com/android-async-http",
            b"http://lbs.amap.com/api/android-location-sdk/guide/utilities/errorcode/",
        ])
        self.assertIn("https://api-a.demo.example/v1", ep["urls"])
        self.assertIn("https://api-b.demo.example/v2", ep["urls"])
        self.assertIn("http://login.demo.example/a.htm", ep["httpUrls"])
        self.assertIn("https://oauth.demo.example/auth", ep["httpsUrls"])
        for noise_dom in ("opensource.org", "www.gnu.org", "loopj.com", "lbs.amap.com"):
            self.assertNotIn(noise_dom, ep["domains"])

    def test_arsc_policy_order_equivalence_and_template_url_link_filter(self):
        urls_arsc = [f"https://arsc-{i}.demo.example/privacy?id=%s" for i in range(25)]
        arsc = _build_arsc(
            global_strings=["隐私政策"] + urls_arsc,
            key_strings=["app_name"],
            entries={0x7F120001: (0, "隐私政策")},
        )
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", _build_axml_with_meta("com.demo.eqarsc", "com.demo.eqarsc.App"))
            zf.writestr("resources.arsc", arsc)
            zf.writestr("classes.dex", _build_dex_with_methods([{"name": "Lcom/demo/eqarsc/A;", "methods": [{"name": "f", "invokes": []}]}]))
            zf.writestr("assets/privacy.html", "个人信息保护政策 https://real-app.demo.example/privacy.html".encode("utf-8"))
        raw_apk = buf.getvalue()

        r_single = api.parse_bytes(raw_apk, "eqarsc.apk")
        with zipfile.ZipFile(io.BytesIO(raw_apk)) as zf:
            r_ind = policy_scan.scan_zip(zf)
        self.assertEqual(r_single["policyEntry"]["phrases"], r_ind["phrases"])
        self.assertEqual(r_single["policyEntry"]["urls"], r_ind["urls"])
        self.assertIn("https://real-app.demo.example/privacy.html", r_single["policyEntry"]["urls"])

        extracted = links.extract_policy_links(
            None,
            artifact={
                "policyEntry": {
                    "urls": [
                        "https://open.demo.example/privacy?appid=%s",
                        "https://open.demo.example/privacy?uid=%1$s",
                        "https://open.demo.example/privacy/{tenantId}",
                        "https://real-app.demo.example/privacy?tab=a%20b",
                    ]
                }
            },
        )
        self.assertEqual([x["url"] for x in extracted], ["https://real-app.demo.example/privacy?tab=a%20b"])

    def test_judge_promotes_bad_evidence_and_api_scan_raw_downgraded(self):
        # 1) Raw api_scan markers must be 需实测 (not 倾向不符合)
        marker_map = {m[0]: m[4] for m in api_scan.MARKERS}
        self.assertEqual(marker_map["pm list packages"], "需实测")
        self.assertEqual(marker_map["/sys/class/net/wlan0/address"], "需实测")

        # 2) judge.evaluate promotes 倾向不符合 evidence to front and upgrades kind/ask
        pkg = {
            "format": "apk",
            "manifest": {
                "package": "com.demo.promote",
                "applicationName": "com.demo.promote.App",
                "permissions": [
                    "android.permission.ACCESS_NETWORK_STATE",
                    "android.permission.ACCESS_WIFI_STATE",
                    "android.permission.READ_PHONE_STATE",
                ],
                "usesCleartextTraffic": True,
            },
            "dexGraph": {
                "callChains": [
                    {
                        "chain": "com.demo.promote.Mac.get → FileInputStream.<init>(wlan0/address)",
                        "hops": 1,
                        "api": "FileInputStream.<init>(wlan0/address)",
                        "label": "直读 wlan0 硬件 MAC",
                        "info": "网卡硬件 MAC",
                        "rules": ["5.7.3.1", "5.8.6.1"],
                        "suggested": "倾向不符合",
                        "owner": "app",
                    }
                ],
                "sdkComplianceGates": [],
                "earlyInitRisks": [],
            },
            "policyEntry": {"hasEntry": True, "phrases": {"隐私政策": 1}, "urls": [], "scanned": ["classes.dex"]},
        }
        findings = judge.evaluate(pkg, "android")
        by_no = {f["no"]: f for f in findings}
        f_5731 = by_no["5.7.3.1"]
        self.assertEqual(f_5731["conclusion"], "待核实")
        self.assertEqual(f_5731["suggested"], "倾向不符合")
        self.assertEqual(f_5731["kind"], "call-chain")
        self.assertIn("wlan0", f_5731["evidence"][0])

    def test_dex_graph_collapses_same_name_overload_2hop(self):
        dex_bytes = _build_dex_with_methods([
            {"name": "Lcom/demo/Caller;", "methods": [
                {"name": "boot", "invokes": [("Lcom/demo/Util;", "init")]},
            ]},
            {"name": "Lcom/demo/Util;", "methods": [
                {"name": "init", "invokes": [("Lcom/ut/device/UTDevice;", "getUtdid")]},
            ]},
        ])
        res = dex_graph.analyze_dex_bytes(dex_bytes, dex_name="classes.dex")
        chains = [c["chain"] for c in res["callChains"]]
        self.assertTrue(any("com.demo.Caller.boot → com.demo.Util.init → UTDevice.getUtdid" == c for c in chains), chains)
        self.assertFalse(any("com.demo.Util.init → com.demo.Util.init" in c for c in chains), chains)

    def test_v1mmwx_encrypted_wxapkg_recovers_policy_entry_and_orig_size(self):
        fname = b"/app-service.js"
        fbody = "const p = '隐私政策 https://mini.demo.example/privacy.html'; wx.getLocation({});".encode("utf-8")
        index_len = 4 + 4 + len(fname) + 8
        header_total = 1 + 12 + 1 + index_len
        plain_wx = (
            b"\xbe" + (0).to_bytes(4, "big") + index_len.to_bytes(4, "big") + len(fbody).to_bytes(4, "big")
            + b"\xed" + (1).to_bytes(4, "big") + len(fname).to_bytes(4, "big") + fname
            + header_total.to_bytes(4, "big") + len(fbody).to_bytes(4, "big") + fbody
        )
        plain_wx += b" " * max(0, 1040 - len(plain_wx))
        wxid = "wx1234567890abcdef"
        dk = hashlib.pbkdf2_hmac("sha1", wxid.encode("utf-8"), wxapkg._V1MMWX_SALT, 1000, 32)  # noqa: SLF001
        enc_hdr = _aes.aes256_cbc_encrypt_raw(plain_wx[:1024], dk, wxapkg._V1MMWX_IV)  # noqa: SLF001
        xor_key = ord(wxid[-2])
        enc_rest = plain_wx[1024:].translate(bytes(i ^ xor_key for i in range(256)))
        enc_wx = b"V1MMWX" + enc_hdr + enc_rest

        res = api.parse_bytes(enc_wx, "demo.wxapkg", wxid=wxid)
        self.assertTrue(res["decrypted"])
        self.assertEqual(res["size"], len(enc_wx))
        self.assertTrue(res["policyEntry"]["hasEntry"])
        self.assertIn("https://mini.demo.example/privacy.html", res["policyEntry"]["urls"])

    def test_hap_chunk_boundary_url_preserved_without_phantom_domain(self):
        # 在 _CHUNK (8MB) 边界处放一个完整 URL，验证不会产出被截断的伪域名
        chunk_sz = hap._CHUNK  # noqa: SLF001
        url_b = b"https://boundary-check.demo.example/privacy/policy.html"
        abc = (b"a" * (chunk_sz - 12)) + url_b + (b"\x00" * 64)
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("module.json", '{"app":{"bundleName":"com.demo.hap"},"module":{"name":"entry","type":"entry"}}')
            zf.writestr("ets/modules.abc", abc)
        res = hap.parse_hap(buf.getvalue(), "boundary.hap")
        self.assertIn("boundary-check.demo.example", res["endpoints"]["domains"])
        self.assertNotIn("boundary-che", res["endpoints"]["domains"])

    def test_macho_fat_cigam_little_endian_slice(self):
        # Construct minimal little-endian Fat Mach-O (FAT_CIGAM = 0xBEBAFECA) wrapping a thin 64-bit Mach-O
        thin = bytearray(64)
        struct.pack_into("<IIIIIIII", thin, 0, macho.MH_MAGIC_64, macho.CPU_TYPE_ARM64, 0, 2, 0, 0, 0, 0)
        fat_hdr = struct.pack(">I", macho.FAT_CIGAM) + struct.pack("<I", 1)
        arch = struct.pack("<IIIII", macho.CPU_TYPE_ARM64, 0, 28, len(thin), 0)
        fat_bin = fat_hdr + arch + bytes(thin)
        slices = macho._select_macho_slices(fat_bin)  # noqa: SLF001
        self.assertEqual(slices, [(28, len(thin))])

    def test_docx_and_xlsx_appendix_render_pierce_safely(self):
        rules = engine.load_rules("android")
        rules_by_no = {r.no: r for r in rules}
        pol = policy.Policy(full_text="本应用重视您的个人信息保护。")
        base_findings = engine.analyze(pol, "android")
        artifact = {
            "name": "demo.apk",
            "format": "apk",
            "platform": "android",
            "manifest": {"package": "com.demo.app", "versionName": "1.0"},
            "findings": [],
            "pierce": {
                "realApplication": "com.demo.app.RealApp",
                "sdkIds": ["com.umeng", "io.rong"],
                "hiddenDex": ["assets/payload.bin"],
                "nativeDomainsCount": 5,
            },
        }
        with tempfile.TemporaryDirectory() as td:
            dpath = str(Path(td) / "out.docx")
            xpath = str(Path(td) / "out.xlsx")
            docx_writer.ReportBuilder("android").build(dpath, base_findings, rules_by_no, {"name": "演示"}, "演示", artifact=artifact)
            xlsx_writer.XlsxBuilder("android").build(xpath, base_findings, rules_by_no, "演示", "演示", {"name": "演示"}, artifact=artifact)
            with zipfile.ZipFile(dpath) as dz:
                dxml = dz.read("word/document.xml").decode("utf-8", "ignore")
                self.assertIn("静态破壳线索", dxml)
                self.assertIn("com.demo.app.RealApp", dxml)
            with zipfile.ZipFile(xpath) as xz:
                joined = html.unescape("".join(xz.read(n).decode("utf-8", "ignore") for n in xz.namelist() if n.endswith(".xml")))
                self.assertIn("静态破壳线索", joined)
                self.assertIn("com.demo.app.RealApp", joined)

            # Fuzz malformed pierce field types — must not raise
            bad_art = dict(artifact, pierce={"realApplication": 123, "sdkIds": "bad", "hiddenDex": None, "nativeDomainsCount": "nan"})
            docx_writer.ReportBuilder("android").build(str(Path(td) / "b.docx"), base_findings, rules_by_no, {}, "d", artifact=bad_art)
            xlsx_writer.XlsxBuilder("android").build(str(Path(td) / "b.xlsx"), base_findings, rules_by_no, "d", "d", {}, artifact=bad_art)


if __name__ == "__main__":
    unittest.main()
