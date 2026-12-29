# -*- coding: utf-8 -*-
"""v2.4 单次 ZIP 解压流式多路复用与 C 层紧凑扫描核的严格等价性及边界测试。"""
from __future__ import annotations

import io
import json
import os
import plistlib
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import (  # noqa: E402
    api,
    api_scan,
    dex,
    dex_graph,
    features,
    hap,
    judge,
    macho,
    policy_scan,
)
from tests.beta.test_domestic_sdk_features import (  # noqa: E402
    _build_custom_dex,
    _build_minimal_axml,
    _build_thin_macho64,
)


def _reference_api_counts(data: bytes, markers) -> dict:
    out = {}
    for m, *_ in markers:
        n = data.count(m.encode("ascii", "replace"))
        if n:
            out[m] = n
    return out


class TestPerfSinglePassEquivalence(unittest.TestCase):
    def test_api_scan_acc_equivalence_across_chunk_sizes(self):
        # 1) 含前缀重叠 marker + 二进制噪声 + NUL 分隔的大块（> 64KB，触发紧凑路径）
        base_tokens = (
            b"getInstalledPackages\x00getInstalledPackagesAsUser\x00"
            b"AMapLocationClient\x00AMapLocationClientOption\x00"
            b"DexClassLoader\x00InMemoryDexClassLoader\x00"
            b"getDeviceId\x00pm list packages\x00/sys/class/net/wlan0/address\x00"
        )
        binary_payload = (bytes(range(256)) * 16 + b"\x00" + base_tokens) * 35
        # 2) 无任何 NUL 或非可打印字符的纯连续 ASCII 大块（触发 fallback 非 NUL 零拷贝路径）
        pure_ascii_payload = (
            b"X" * 1000
            + b"getInstalledPackagesAsUser"
            + b"Y" * 512
            + b"AMapLocationClientOption"
            + b"Z" * 2048
            + b"InMemoryDexClassLoader"
        ) * 20

        for label, payload in (("binary_with_nul", binary_payload), ("pure_ascii_no_nul", pure_ascii_payload)):
            expected = _reference_api_counts(payload, api_scan.MARKERS)
            self.assertTrue(expected, label)
            for chunk_sz in (1, 7, 64, 255, 256, 257, 4096, 32768, 131072, len(payload)):
                acc = api_scan.Acc()
                for off in range(0, len(payload), chunk_sz):
                    acc.feed(payload[off:off + chunk_sz])
                acc.flush()
                got = {h["marker"]: h["count"] for h in acc.result()}
                self.assertEqual(got, expected, f"{label} chunk_sz={chunk_sz}")

    def test_policy_scan_acc_equivalence_across_chunk_sizes(self):
        payload = (
            "我们重视您的隐私政策与个人信息保护政策。"
            "Privacy Policy: https://demo.example.com/privacy-policy.html "
            "明文入口 http://old.example.net/yinsi "
        ).encode("utf-8") * 400
        # 基准：整块扫描
        ref_acc = policy_scan._Acc()  # noqa: SLF001
        ref_acc.feed(payload)
        ref_acc.flush()
        ref = policy_scan.finalize_policy_acc(ref_acc)

        for chunk_sz in (1, 7, 64, 255, 256, 257, 4096, 32768, 131072):
            acc = policy_scan._Acc()  # noqa: SLF001
            for off in range(0, len(payload), chunk_sz):
                acc.feed(payload[off:off + chunk_sz])
            acc.flush()
            got = policy_scan.finalize_policy_acc(acc)
            self.assertEqual(got["phrases"], ref["phrases"], f"chunk_sz={chunk_sz}")
            self.assertEqual(got["urls"], ref["urls"], f"chunk_sz={chunk_sz}")
            self.assertEqual(got["plaintextEntry"], ref["plaintextEntry"])

    def test_apk_single_pass_matches_independent_scanners(self):
        d1 = _build_custom_dex([
            {"name": "Lcom/demo/MyApp;", "super": "Landroid/app/Application;", "methods": [
                {"name": "onCreate", "invokes": [("Lcom/umeng/commonsdk/UMConfigure;", "init")]},
            ]},
            {"name": "Lcom/demo/Splash;", "super": "Landroid/app/Activity;", "methods": [
                {"name": "go", "invokes": [("Lcom/amap/api/location/AMapLocationClient;", "startLocation")]},
            ]},
        ]) + (b"\x00getDeviceId\x00Lcom/amap/api/location/AMapLocationClient;\x00http://apk-http.demo.net/p\x00" * 1200)
        d2 = _build_custom_dex([
            {"name": "Lcom/demo/Grant;", "super": "Ljava/lang/Object;", "methods": [
                {"name": "ok", "invokes": [
                    ("Lcom/amap/api/location/AMapLocationClient;", "updatePrivacyShow"),
                    ("Lcom/amap/api/location/AMapLocationClient;", "updatePrivacyAgree"),
                    ("Lcom/umeng/commonsdk/UMConfigure;", "preInit"),
                ]},
            ]},
        ]) + (b"\x00getInstalledPackagesAsUser\x00" * 400)
        axml = _build_minimal_axml("com.demo.eq", "com.demo.MyApp", ["android.permission.ACCESS_FINE_LOCATION"])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
            zf.writestr("classes.dex", d1)
            zf.writestr("classes2.dex", d2)
            zf.writestr("assets/privacy.html", "隐私政策 https://eq.demo.example/privacy".encode("utf-8"))
            zf.writestr("assets/apps/__UNI__1/www/app-service.js", b"uni.getLocation({}); plus.device.getInfo();")
        apk_bytes = buf.getvalue()

        res = api.parse_bytes(apk_bytes, "eq.apk")
        with zipfile.ZipFile(io.BytesIO(apk_bytes)) as zf:
            ind_pol = policy_scan.scan_zip(zf)
            ind_api = api_scan.scan_zip(zf)
            cnt, sc, sk = dex.scan_apk_dex(zf)
            ind_pkgs = dex.packages_from_counts(cnt)
            ind_dg = dex_graph.analyze_apk_dex_graph(zf, app_class="com.demo.MyApp")
            ind_uni = features.scan_uniapp_js_zip(zf)

        self.assertEqual(res["policyEntry"]["phrases"], ind_pol["phrases"])
        self.assertEqual(res["policyEntry"]["urls"], ind_pol["urls"])
        self.assertEqual(res["apiRefs"]["hits"], ind_api["hits"])
        self.assertEqual(res["packages"], ind_pkgs)
        self.assertEqual(res["dexFiles"], sc)
        self.assertEqual(res["dexSkipped"], sk)
        self.assertEqual(res["dexGraph"]["callChains"], ind_dg["callChains"])
        self.assertEqual(res["dexGraph"]["sdkComplianceGates"], ind_dg["sdkComplianceGates"])
        self.assertEqual(res["endpoints"], ind_dg["endpoints"])
        self.assertTrue(set(ind_uni).issubset(set(res["packer"]["crossPlatformApis"])))
        # 确认 split-dex 门禁已正确收敛为 present
        gates = {g["sdkId"]: g for g in res["dexGraph"]["sdkComplianceGates"]}
        self.assertEqual(gates["com.amap.api"]["status"], "present")
        self.assertEqual(gates["com.umeng"]["status"], "present")

    def test_ipa_single_pass_matches_independent_scanners(self):
        m_bin = _build_thin_macho64(
            objc_classes=["AMapLocationManager", "WXApi", "BUAdSDKManager"],
            objc_methods=["isWXAppInstalled", "startAccelerometerUpdates"],
            cstrings=["https://ios-eq.example/privacy", "http://ios-plain.demo.net/api"],
        ) + ("\x00identifierForVendor\x00隐私政策\x00".encode("utf-8") * 500)
        info = plistlib.dumps({
            "CFBundleIdentifier": "com.demo.ios.eq",
            "CFBundleShortVersionString": "1.0",
            "CFBundleExecutable": "EqApp",
        })
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/EqApp.app/Info.plist", info)
            zf.writestr("Payload/EqApp.app/EqApp", m_bin)
            zf.writestr("Payload/EqApp.app/AMap.bundle/Info.plist", b"{}")
        ipa_bytes = buf.getvalue()

        res = api.parse_bytes(ipa_bytes, "eq.ipa")
        with zipfile.ZipFile(io.BytesIO(ipa_bytes)) as zf:
            ind_pol = policy_scan.scan_zip(zf)
            ind_api = api_scan.scan_ios_zip(zf)
            ind_m = macho.scan_ipa_macho(zf, "Payload/EqApp.app/", executable="EqApp")
            ind_eps = ind_m.pop("endpoints")

        self.assertEqual(res["policyEntry"]["phrases"], ind_pol["phrases"])
        self.assertEqual(res["policyEntry"]["urls"], ind_pol["urls"])
        self.assertEqual(res["apiRefs"]["hits"], ind_api["hits"])
        self.assertEqual(res["macho"], ind_m)
        self.assertEqual(res["endpoints"], ind_eps)
        self.assertTrue(all(f["conclusion"] == "待核实" for f in judge.evaluate(res, "ios", policy="我们重视隐私。")))

    def test_hap_single_pass_matches_independent_scanners(self):
        module_json = {
            "app": {"bundleName": "com.demo.hm.eq", "versionName": "1.0.0", "versionCode": 100},
            "module": {"name": "entry", "type": "entry", "requestPermissions": []},
        }
        abc = (
            b"abc\x00@ohos.identifier.oaid\x00@amap/amap_lbs_location\x00"
            + "http://hm-eq.demo.net/ping\x00隐私政策\x00https://hm-eq.example/privacy\x00".encode("utf-8")
        ) * 200
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("module.json", json.dumps(module_json).encode("utf-8"))
            zf.writestr("ets/modules.abc", abc)
        hap_bytes = buf.getvalue()

        res = api.parse_bytes(hap_bytes, "eq.hap")
        with zipfile.ZipFile(io.BytesIO(hap_bytes)) as zf:
            infos = zf.infolist()
            ind_pol = policy_scan.scan_zip(zf)
            ind_api, ind_ohpm, ind_eps = hap._scan_hap_bytecode(zf, infos)  # noqa: SLF001

        self.assertEqual(res["policyEntry"]["phrases"], ind_pol["phrases"])
        self.assertEqual(res["policyEntry"]["urls"], ind_pol["urls"])
        self.assertEqual(res["apiRefs"]["hits"], ind_api["hits"])
        self.assertEqual(res["ohpmPackages"], ind_ohpm)
        self.assertEqual(res["endpoints"], ind_eps)


if __name__ == "__main__":
    unittest.main()
