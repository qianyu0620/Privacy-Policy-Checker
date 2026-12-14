# -*- coding: utf-8 -*-
"""隐私政策 + 安装包「一起分析」的接线。

要守住的三条纪律：
1. 包内事实只作证据挂到行上，绝不参与结论计算 —— 结论仍以本人抓包实测为准。
2. 两条通路必须互相看得见：政策侧 AI 拿到包内事实，包侧 AI 拿到政策正文。
3. 口径不一致（包按 android 解析、政策按 weixin 研判）时不能按编号硬拼，
   否则会把别的规则库的证据挂到错的检测项上。
"""
import base64
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import privacy_cli  # noqa: E402

POLICY = """隐私政策

一、我们如何收集和使用您的个人信息
为了向您提供服务，我们会收集您的手机号、登录账号。我们收集的信息仅供本服务使用，
不与第三方共享。

二、我们如何存储和保护您的个人信息
我们所收集的个人信息将存储于中国境内，并采取加密等安全措施。

三、我们如何对外提供您的个人信息
对外共享个人信息前，我们会告知您共享目的并取得您的单独授权。

四、您的权利
您可以查询、更正、删除您的个人信息。

五、如何联系我们
如您有疑问，可通过客服热线与我们联系。
"""


def _artifact(platform="weixin", no="5.1.1.1"):
    return {
        "format": "apk", "platform": platform, "name": "demo.apk",
        "bundleId": "com.demo.bank", "versionName": "1.0", "size": 1234,
        "permissions": ["android.permission.READ_PHONE_STATE"],
        "components": [], "apiRefs": {"hits": []},
        "findings": [{
            "no": no, "title": "收集设备标识", "suggested": "倾向不符合",
            "confidence": "high", "evidence": ["声明了 READ_PHONE_STATE"],
            "aiConclusion": "待核实", "aiReason": "政策未提 IMEI，需抓包验证",
        }],
    }


class CombinedFlowTest(unittest.TestCase):

    def _analyze(self, **extra):
        req = {"platform": "weixin", "text": POLICY, "name": "样例政策"}
        req.update(extra)
        return privacy_cli.cmd_analyze(req)

    def test_package_evidence_attached_without_changing_conclusions(self):
        plain = self._analyze()
        with_pkg = self._analyze(artifact=_artifact())
        self.assertEqual([r["conclusion"] for r in plain["rows"]],
                         [r["conclusion"] for r in with_pkg["rows"]],
                         "包内事实不得改动任何一项的结论")
        linked = [r for r in with_pkg["rows"] if r.get("pkg")]
        self.assertEqual(len(linked), 1)
        self.assertEqual(linked[0]["no"], "5.1.1.1")
        self.assertEqual(linked[0]["pkg"]["suggested"], "倾向不符合")
        self.assertIn("声明了 READ_PHONE_STATE", linked[0]["pkg"]["evidence"])
        self.assertEqual(linked[0]["pkg"]["ai"], "待核实")
        self.assertTrue(with_pkg["package"]["rowLinked"] >= 1)
        self.assertFalse(with_pkg["package"]["platformMismatch"])
        self.assertIsNone(plain["package"])

    def test_platform_mismatch_does_not_link_rows(self):
        res = self._analyze(artifact=_artifact(platform="android"))
        self.assertEqual([r for r in res["rows"] if r.get("pkg")], [],
                         "口径不一致时不能按编号硬拼证据")
        self.assertTrue(res["package"]["platformMismatch"])

    def test_broken_artifact_degrades_without_failing_analysis(self):
        res = self._analyze(artifact={"format": "apk", "findings": "不是列表"})
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["rows"]), 97)
        self.assertIn("error", res["package"])

    def test_artifact_ai_receives_policy_text(self):
        from beta_package_analysis import ai_judge
        seen = {}
        orig = ai_judge.adjudicate

        def fake(pkg, platform, findings, rules_by_no, **kw):
            seen.update(kw)
            return findings

        ai_judge.adjudicate = fake
        try:
            result = {"findings": [{"no": "5.1.1.1", "title": "t"}]}
            out = privacy_cli._artifact_ai(result, "weixin", {
                "apiKey": "sk-test", "policy": "政策正文：仅供本服务使用",
                "reportStandard": "判定要求摘录",
            })
        finally:
            ai_judge.adjudicate = orig
        self.assertEqual(seen.get("policy_text"), "政策正文：仅供本服务使用")
        self.assertEqual(seen.get("policy_brief"), "判定要求摘录")
        self.assertIn("used", out)

    def test_policy_upload_is_decoded_and_removed(self):
        blob = base64.b64encode("隐私政策正文：我们不收集 IMEI。".encode("utf-8")).decode()
        text = privacy_cli._policy_text_from_upload(blob, "p.txt")
        self.assertIn("不收集 IMEI", text)
        path = os.path.join(privacy_cli.UPLOAD_DIR, "artifact-p.txt")
        self.assertFalse(os.path.exists(path), "政策临时文件用完必须删除")

    def test_policy_upload_rejects_unknown_format(self):
        blob = base64.b64encode(b"x").decode()
        with self.assertRaises(ValueError):
            privacy_cli._policy_text_from_upload(blob, "p.exe")


if __name__ == "__main__":
    unittest.main()
