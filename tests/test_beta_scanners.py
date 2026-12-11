"""包内扫描器回归用例（unittest）。

锁住三个曾经真实出错的点，它们都属于「静默返回空」这类最难被发现的 bug：

1. **carry 尾部永不扫描** —— 两个扫描器都把最后 _OVERLAP 字节留作 carry，
   却从没 flush，导致 IPA 主二进制（排在 Info.plist 之后）的命中全丢，
   表现为「包里明明有隐私政策链接却报没有」。
2. **无扩展名的二进制被跳过** —— IPA 主二进制就是没有扩展名的条目，
   而政策 URL 与「隐私政策」字样最常出现在那里。
3. **敏感 API marker 的跨块与边界** —— 块边界切断 marker 会漏报，
   宁可多留重叠也不能漏。
"""
import io
import plistlib
import unittest
import zipfile

from beta_package_analysis import api_scan, policy_scan
from beta_package_analysis.api import parse_bytes
from beta_package_analysis.judge import evaluate


def _zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries:
            z.writestr(name, data)
    return buf.getvalue()


class TestApiScanCarry(unittest.TestCase):
    def test_tail_only_is_scanned(self):
        # marker 之后没有更多数据：修复前会被留成 carry 而永不扫描
        acc = api_scan.Acc()
        acc.feed(b"getPrimaryClip")
        acc.flush()
        self.assertEqual(acc.result()[0]["marker"], "getPrimaryClip")

    def test_marker_straddles_chunk_boundary(self):
        data = b"X" * (api_scan._CHUNK - 3) + b"getDeviceId" + b"Y" * 64
        hits = api_scan.scan_chunks([data])
        self.assertEqual([h["marker"] for h in hits], ["getDeviceId"])

    def test_last_entry_of_zip_is_scanned(self):
        # 第一条目很长、第二条目才是命中项：模拟 IPA 里 Info.plist 在前、
        # 主二进制在后，正是修复前漏报的排布
        data = _zip([
            ("Payload/A.app/Info.plist", plistlib.dumps({"a": 1})),
            ("Payload/A.app/A", b"\xcf\xfa\xed\xfe" + b"canOpenURL\x00"),
        ])
        zf = zipfile.ZipFile(io.BytesIO(data))
        hits = api_scan.scan_ios_zip(zf)["hits"]
        self.assertIn("canOpenURL", [h["marker"] for h in hits])

    def test_ios_markers_used_for_ipa(self):
        data = _zip([("Payload/A.app/A", b"identifierForVendor\x00identifierForVendor\x00")])
        zf = zipfile.ZipFile(io.BytesIO(data))
        hits = api_scan.scan_ios_zip(zf)["hits"]
        self.assertEqual(hits[0]["count"], 2)
        # 不能把 Android 的 marker 混进 iOS 结果
        self.assertNotIn("getDeviceId", [h["marker"] for h in hits])


class TestPolicyScan(unittest.TestCase):
    def test_tail_only_url_is_scanned(self):
        r = policy_scan.scan_chunks([b"https://a.com/privacy/x"])
        self.assertTrue(r["hasEntry"])
        self.assertEqual(r["urls"], ["https://a.com/privacy/x"])

    def test_extensionless_binary_is_scanned(self):
        data = _zip([
            ("Payload/A.app/Info.plist", plistlib.dumps({"a": 1})),
            ("Payload/A.app/A", b"\xcf\xfa\xed\xfe" + "隐私政策".encode()
             + b"\x00https://m.bank.com/privacy/policy\x00"),
            ("Payload/A.app/icon.png", b"\x89PNG" + b"x" * 40),
        ])
        r = policy_scan.scan_zip(zipfile.ZipFile(io.BytesIO(data)))
        self.assertTrue(r["hasEntry"])
        self.assertIn("https://m.bank.com/privacy/policy", r["urls"])
        self.assertIn("Payload/A.app/A", r["scanned"])
        # 图片不该被扫
        self.assertNotIn("Payload/A.app/icon.png", r["scanned"])

    def test_generic_words_do_not_count_as_entry(self):
        # 「隐私计算」「保密协议」这类泛词不能算作政策入口的证据
        payload = "隐私计算能力".encode() + b"\x00" + "保密协议".encode()
        r = policy_scan.scan_chunks([payload])
        self.assertFalse(r["hasEntry"])

    def test_plaintext_only_entry_flagged(self):
        r = policy_scan.scan_chunks([b"http://a.com/privacy/x"])
        self.assertTrue(r["plaintextEntry"])
        r2 = policy_scan.scan_chunks([b"https://a.com/privacy/x"])
        self.assertFalse(r2["plaintextEntry"])


class TestVagueUsageHeuristic(unittest.TestCase):
    """「用途说明敷衍」的判据必须只抓套话，不能误伤写对了的说明。

    曾经有过一条长度锚定正则，把「用于展示附近网点」判成敷衍并给出
    「倾向不符合」——把人写对的东西说成违规，比漏报危害大得多。
    """

    def _vague(self, text):
        from beta_package_analysis.judge import _MIN_USAGE_LEN, _VAGUE_USAGE
        return len(text) < _MIN_USAGE_LEN or bool(_VAGUE_USAGE.search(text))

    def test_concrete_reasons_pass(self):
        for t in ["用于扫描银行卡以便快速绑卡", "用于转账时选择联系人",
                  "用于展示附近网点", "获取位置信息用于附近网点推荐"]:
            self.assertFalse(self._vague(t), t)

    def test_boilerplate_fails(self):
        for t in ["用于改善服务", "用于为您提供更好的服务", "用于优化体验",
                  "必要权限", "用于定位", "短"]:
            self.assertTrue(self._vague(t), t)


class TestIosEndToEnd(unittest.TestCase):
    def _ipa(self):
        plist = {
            "CFBundleIdentifier": "com.demo.bank",
            "CFBundleShortVersionString": "3.1.0",
            "CFBundleVersion": "310",
            "MinimumOSVersion": "13.0",
            "CFBundleExecutable": "BankApp",
            "NSCameraUsageDescription": "用于扫描银行卡与身份证以便快速绑卡",
            "NSLocationWhenInUseUsageDescription": "短",
        }
        return parse_bytes(_zip([
            ("Payload/BankApp.app/Info.plist", plistlib.dumps(plist)),
            ("Payload/BankApp.app/BankApp",
             b"\xcf\xfa\xed\xfe" + b"\x00".join(
                 x.encode() for x in ["CNContactStore", "identifierForVendor",
                                      "隐私政策",
                                      "https://m.bank.com/privacy/policy"]) + b"\x00"),
            ("Payload/BankApp.app/Frameworks/FBMMSDK.framework/FBMMSDK",
             b"\xcf\xfa\xed\xfe" + b"x" * 40),
        ]), "bank.ipa")

    def test_missing_usage_is_populated(self):
        r = self._ipa()
        keys = [u["key"] for u in r["missingUsage"]]
        self.assertIn("NSContactsUsageDescription", keys)
        # 已声明的不该出现在缺失列表里
        self.assertNotIn("NSCameraUsageDescription", keys)

    def test_policy_entry_found_in_ipa(self):
        r = self._ipa()
        self.assertTrue(r["policyEntry"]["hasEntry"])
        self.assertIn("https://m.bank.com/privacy/policy", r["policyEntry"]["urls"])

    def test_judge_never_concludes(self):
        findings = evaluate(self._ipa(), "ios")
        self.assertTrue(findings)
        for f in findings:
            # 静态证据永远不产结论，只产方向
            self.assertEqual(f["conclusion"], "待核实")
            self.assertIn(f["suggested"], ("需实测", "倾向不符合", "倾向符合"))
        nos = {f["no"] for f in findings}
        self.assertIn("5.7.3.1", nos)
        # 包里**有**政策入口 → 不该报 5.1.1.1（App 无隐私政策），
        # 该报 5.1.1.3（无法正常访问，需人工点开验证）。
        self.assertNotIn("5.1.1.1", nos)
        self.assertIn("5.1.1.3", nos)


if __name__ == "__main__":
    unittest.main()
