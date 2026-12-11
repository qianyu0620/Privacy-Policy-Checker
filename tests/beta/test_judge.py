"""包解析与判定层的回归测试。

两件事必须钉死，因为都出过真问题：
  1. 格式分流 —— 只有 zip 里有 AndroidManifest.xml 才算 APK；
     普通 zip、单独 dex、空字节流都不能被当成安装包。
  2. SDK 匹配 —— 必须按点分段边界匹配。`com.mob` 命中 `com.mobilebank`
     会把一家银行的 App 误判成装了 MobTech SDK，这类假阳性直接写进报告。

用 unittest（与本项目其余测试一致），不引入 pytest 依赖。
"""
import io
import sys
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import judge                     # noqa: E402
from beta_package_analysis.api import parse_bytes           # noqa: E402


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


def _android_pkg(**kw):
    base = {
        "format": "apk",
        "manifest": {
            "package": "com.example.app",
            "permissions": [],
            "components": [],
            "debuggable": False,
            "allowBackup": False,
            "usesCleartextTraffic": None,
            "networkSecurityConfig": "",
        },
        "packages": [],
        "assets": [],
        "nativeLibs": [],
        "entries": [],
    }
    base["manifest"].update(kw.pop("manifest", {}))
    base.update(kw)
    return base


class FormatRoutingTests(unittest.TestCase):
    def test_zip_without_manifest_is_not_apk(self):
        r = parse_bytes(_zip({"hello.txt": b"hi"}))
        self.assertEqual(r["format"], "zip")
        self.assertIn("error", r)

    def test_zip_with_manifest_is_apk(self):
        r = parse_bytes(_zip({"AndroidManifest.xml": b"\x03\x00\x08\x00junk"}))
        self.assertEqual(r["format"], "apk")
        # Manifest 坏掉也要如实报错，不能伪造字段
        self.assertTrue(r["manifestError"])

    def test_dex_alone_is_rejected_with_hint(self):
        r = parse_bytes(b"dex\n035\x00" + b"\x00" * 32)
        self.assertEqual(r["format"], "dex")
        self.assertIn("APK", r["error"])

    def test_wxapkg_first_byte_is_single_0xbe(self):
        # 真实首字节是单字节 0xBE，不是 4 字节魔数。旧实现按 4 字节判，全部漏判。
        r = parse_bytes(b"\xbe\x00\x00\x00\x00\x00\x2a\xed\x00\x00")
        self.assertEqual(r["format"], "wxapkg")

    def test_unknown_header_reported(self):
        r = parse_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        self.assertEqual(r["format"], "unknown")
        self.assertTrue(r["header"].startswith("89504e47"))


class SdkMatchTests(unittest.TestCase):
    def test_package_segment_boundary(self):
        # com.mob 是 MobTech 的包名；com.mobilebank 是真银行包名，不能命中
        self.assertTrue(judge._seg_match("com.mob.push.a", "com.mob"))
        self.assertTrue(judge._seg_match("com.mob", "com.mob"))
        self.assertFalse(judge._seg_match("com.mobilebank.pay", "com.mob"))
        self.assertFalse(judge._seg_match("cn.com.mobilebank", "com.mob"))

    def test_detect_by_asset_and_so(self):
        pkg = {
            "format": "apk",
            "assets": ["assets/umeng_common_network_utils.properties"],
            "nativeLibs": ["lib/arm64-v8a/libumeng-spy.so"],
        }
        ids = {s["id"] for s in judge._detect_sdks(pkg, "android")}
        self.assertIn("com.umeng", ids)

    def test_detect_respects_platform(self):
        pkg = {"format": "ipa", "thirdPartyFrameworks": ["KSCrash"]}
        self.assertEqual({s["id"] for s in judge._detect_sdks(pkg, "ios")},
                         {"com.kscrash"})
        # KSCrash 只有 iOS 版，android 口径下不该被认出来
        self.assertEqual(judge._detect_sdks(pkg, "android"), [])


class JudgeTests(unittest.TestCase):
    def test_permission_maps_to_rule_and_stays_pending(self):
        f = judge.evaluate(_android_pkg(manifest={
            "permissions": ["android.permission.READ_CONTACTS"]}), "android")
        hit = [x for x in f if x["no"] == "5.7.6.1"]
        self.assertTrue(hit, "READ_CONTACTS 应命中 5.7.6.1 通讯录专项")
        self.assertEqual(hit[0]["conclusion"], "待核实",
                         "静态事实不能直接给结论")
        self.assertIn("READ_CONTACTS", hit[0]["evidence"][0])

    def test_background_location_adds_runtime_rule(self):
        f = judge.evaluate(_android_pkg(manifest={
            "permissions": ["android.permission.ACCESS_BACKGROUND_LOCATION"]}),
            "android")
        self.assertIn("5.3.3.2", {x["no"] for x in f},
                      "后台定位必须提示核实静默采集")

    def test_debuggable_and_cleartext_flagged(self):
        f = judge.evaluate(_android_pkg(manifest={
            "debuggable": True, "usesCleartextTraffic": True}), "android")
        hi = [x for x in f if x["no"] == "5.8.6.1"]
        self.assertTrue(hi)
        self.assertEqual(hi[0]["suggested"], "倾向不符合")

    def test_ios_vague_usage_text_flagged(self):
        vague = {"format": "ipa", "usage": [{
            "key": "NSCameraUsageDescription", "api": "AVCaptureDevice / 相机",
            "info": "摄像头画面", "rule": "5.7.9.1", "text": "改善服务"}],
            "thirdPartyFrameworks": []}
        f = judge.evaluate(vague, "ios")
        self.assertTrue(any(x["no"] == "5.1.3.6"
                            and x["suggested"] == "倾向不符合" for x in f))

        good = {"format": "ipa", "usage": [{
            "key": "NSCameraUsageDescription", "api": "AVCaptureDevice / 相机",
            "info": "摄像头画面", "rule": "5.7.9.1",
            "text": "用于扫描信用卡卡面以自动填写卡号，不会保存照片"}],
            "thirdPartyFrameworks": []}
        f2 = judge.evaluate(good, "ios")
        self.assertFalse(any(x["no"] == "5.1.3.6"
                             and x["suggested"] == "倾向不符合" for x in f2))

    def test_sdk_absent_from_policy_is_nonconform_signal(self):
        pkg = {"format": "apk",
               "assets": ["assets/umeng_common_network_utils.properties"],
               "packages": ["com.umeng.analytics"],
               "nativeLibs": [], "entries": []}
        f = judge.evaluate(pkg, "android", policy="本公司不收集任何个人信息。")
        hit = [x for x in f if x["no"] == "5.1.3.3"]
        self.assertTrue(hit)
        self.assertEqual(hit[0]["suggested"], "倾向不符合")
        self.assertTrue(any("未出现该 SDK" in e for e in hit[0]["evidence"]))

    def test_sdk_present_in_policy_is_conform_signal(self):
        pkg = {"format": "apk",
               "assets": ["assets/umeng_common_network_utils.properties"],
               "packages": ["com.umeng.analytics"],
               "nativeLibs": [], "entries": []}
        f = judge.evaluate(pkg, "android",
                           policy="我们接入了友盟统计（U-App），用于统计页面访问情况。")
        hit = [x for x in f if x["no"] == "5.1.3.3" and x["kind"] == "sdk"]
        self.assertTrue(hit)
        self.assertEqual(hit[0]["suggested"], "倾向符合")

    def test_android_permission_evidence_not_polluted_under_ios(self):
        # 证据只由「包本身是什么格式」决定，不由选定口径决定 ——
        # 但选 iOS 口径去判一个 APK 是矛盾的，必须显式报出来，不能静默出结果。
        pkg = _android_pkg(manifest={
            "permissions": ["android.permission.READ_CONTACTS"]})
        warn = judge.platform_mismatch(pkg, "ios")
        self.assertIn("APK", warn)
        self.assertEqual(judge.platform_mismatch(pkg, "android"), "")
        # 口径与格式一致时不报警
        self.assertEqual(
            judge.platform_mismatch({"format": "ipa"}, "ios"), "")

    def test_broken_package_yields_no_findings(self):
        self.assertEqual(
            judge.evaluate({"format": "apk", "error": "bad zip"}, "android"), [])

    def test_summarize_counts(self):
        f = judge.evaluate(_android_pkg(manifest={
            "permissions": ["android.permission.CAMERA", "android.permission.READ_SMS"],
            "debuggable": True}), "android")
        s = judge.summarize(f)
        self.assertEqual(s["total"], len(f))
        self.assertEqual(s["hit"], len(f))
        self.assertGreaterEqual(s["suspectedNonconform"], 1)
        self.assertIn("不构成结论", s["note"])


if __name__ == "__main__":
    unittest.main()
