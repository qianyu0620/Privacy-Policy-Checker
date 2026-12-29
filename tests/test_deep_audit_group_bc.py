# -*- coding: utf-8 -*-
"""Wave 1B (Groups B & C) deep audit regression tests."""
import io
import json
import os
import plistlib
import struct
import tempfile
import threading
import time
import unittest
import zipfile
from unittest.mock import patch

from beta_package_analysis import (
    ai_judge,
    api_scan,
    asn1,
    axml,
    detect,
    dex,
    evidence,
    ipa,
    judge,
    knowledge,
    limits,
    policy_scan,
    safety,
    store,
    wxapkg,
)
from privacy_compliance import ai, engine, flag, projects, providers
from privacy_compliance.model import CONFORM, NONCONFORM, PENDING, Finding, Rule
from privacy_compliance.policy import Policy


class TestGroupBAIAndCLI(unittest.TestCase):
    def test_providers_validation_and_key_sanitization(self):
        self.assertFalse(providers.is_keyless_base_url("file://localhost/etc/passwd"))
        with self.assertRaises(ValueError):
            providers.validate_http_base_url("file://localhost/etc/passwd")
        self.assertIsNotNone(providers.provider_for_base_url("http://localhost:11434/v1"))
        self.assertIsNotNone(providers.provider_for_base_url("http://[::1]:11434/v1"))
        fake_key = "sk-" + ("A" * 24)
        self.assertEqual(providers.sanitize_api_key("Bearer \u200b" + fake_key + "\ufeff"), fake_key)
        with self.assertRaises(ValueError):
            providers.sanitize_api_key("sk-中文密钥")

    def test_cache_key_isolates_rule_and_gateway(self):
        pol = Policy(full_text="示例隐私政策")
        r1 = Rule(no="5.1.1.1", title="标题A", section="5.1", group="5.1.1", requirement="要求A", classification="c", standard="s", priority="问题项", category="隐私政策文本", source="政策文本")
        r2 = Rule(no="5.1.1.1", title="标题B", section="5.1", group="5.1.1", requirement="要求B", classification="c", standard="s", priority="问题项", category="隐私政策文本", source="政策文本")
        k1 = ai._cache_key(pol, r1, "m", "strict", base_url="https://api.deepseek.com")
        k2 = ai._cache_key(pol, r2, "m", "strict", base_url="https://api.deepseek.com")
        k3 = ai._cache_key(pol, r1, "m", "strict", base_url="https://open.bigmodel.cn/api/paas/v4")
        self.assertNotEqual(k1, k2)
        self.assertNotEqual(k1, k3)

    def test_deepseek_client_truncation_salvage_and_stepdown(self):
        c = ai.DeepSeekClient("sk-test", model="gpt-4o-mini")
        calls = []

        def fake_post_trunc_then_fail(url, payload):
            calls.append(payload["max_tokens"])
            if len(calls) == 1:
                c.last_finish = "length"
                return '{"items":[{"no":"5.1.1.1","conclusion":"符合","reason":"ok"}]}'
            raise ai.AiError("HTTP 400: max_tokens must be less than or equal to 8192")

        with patch.object(c, "_post_chat", side_effect=fake_post_trunc_then_fail):
            out = c.chat([{"role": "user", "content": "hi"}], max_tokens=8192)
        self.assertIn("5.1.1.1", out)
        self.assertEqual(calls, [8192, 16384])

        # Step-down on range error when no partial exists
        calls2 = []
        def fake_post_stepdown(url, payload):
            calls2.append(payload["max_tokens"])
            if payload["max_tokens"] > 4096:
                raise ai.AiError("HTTP 400: max_tokens must be <= 4096")
            return '{"items":[]}'

        with patch.object(c, "_post_chat", side_effect=fake_post_stepdown):
            out2 = c.chat([{"role": "user", "content": "hi"}], max_tokens=8192)
        self.assertEqual(out2, '{"items":[]}')
        self.assertEqual(calls2, [8192, 4096])

    def test_retry_after_http_date_and_salvage_items(self):
        delay = ai.DeepSeekClient._parse_retry_after({"Retry-After": "Wed, 21 Oct 2099 07:28:00 GMT"}, 0)
        self.assertEqual(delay, 15.0)
        self.assertGreater(ai.DeepSeekClient._parse_retry_after({"Retry-After": "nan"}, 0), 0.0)
        items = ai._salvage_items('{"note":"items","items":[{"no":"5.1.1.1","conclusion":"符合"}')
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["no"], "5.1.1.1")
        self.assertTrue(ai.is_reasoning_model("o3-mini-high"))
        self.assertEqual(len(ai._clip_sentence("测试" * 20, 10)), 10)

    def test_only_pending_does_not_mark_skipped_as_fallback(self):
        rules = engine.load_rules("weixin")[:3]
        base = [
            Finding(no=rules[0].no, conclusion=CONFORM, auto=True, note=""),
            Finding(no=rules[1].no, conclusion=CONFORM, auto=True, note=""),
            Finding(no=rules[2].no, conclusion=CONFORM, auto=True, note=""),
        ]
        ai._CACHE.clear()
        res = ai.adjudicate(Policy(full_text="test"), rules, base_findings=base,
                            api_key="sk-test", only_pending=True)
        for f in res:
            self.assertNotIn("ai-fallback", f.note or "")

    def test_cancel_event_aborts_fast(self):
        ev = threading.Event()
        rules = engine.load_rules("weixin")[:4]
        def slow_judge(*a, **k):
            time.sleep(2.0)
            return {}, []

        t = threading.Timer(0.1, ev.set)
        t.start()
        t0 = time.monotonic()
        try:
            with patch.object(ai, "_judge_batch", side_effect=slow_judge):
                with self.assertRaises(ai.AiCancelledError):
                    ai.adjudicate(Policy(full_text="x"), rules, api_key="sk-test",
                                  batch_size=1, max_workers=2, cancel_event=ev)
        finally:
            t.cancel()
        self.assertLess(time.monotonic() - t0, 1.0)

    def test_projects_and_flag_hardening(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.object(projects, "DIR", td):
                # Corrupt JSON and non-dict JSON isolated
                with open(os.path.join(td, "bad1234.json"), "w", encoding="utf-8") as f:
                    f.write("{broken")
                with open(os.path.join(td, "list123.json"), "w", encoding="utf-8") as f:
                    f.write("[1,2,3]")
                saved = projects.save({"id": "proj1234", "platform": "weixin", "overrides": {"5.1.1.1": {"conclusion": "符合"}}})
                self.assertEqual(saved["id"], "proj1234")
                self.assertIsNone(projects.load("list123"))
                listed = projects.list_projects()
                self.assertEqual([x["id"] for x in listed], ["proj1234"])
                # None platform does not wipe overrides; None value deletes override key
                patched = projects.patch("proj1234", {"platform": None, "overrides": {"5.1.1.1": None, "5.1.1.2": {"conclusion": "不符合"}}})
                self.assertNotIn("5.1.1.1", patched["overrides"])
                self.assertIn("5.1.1.2", patched["overrides"])

            bf = os.path.join(td, "beta.json")
            with open(bf, "w") as f:
                f.write("[1,2,3]")
            with patch.object(flag, "STATE_FILE", bf):
                st = flag.is_enabled()
                self.assertTrue(st["degraded"])


class TestGroupCBinaryAnalysis(unittest.TestCase):
    def test_read_zip_member_defeats_spoofed_file_size(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("big.txt", b"A" * 10000)
        buf.seek(0)
        with zipfile.ZipFile(buf, "r") as zf:
            with self.assertRaises(ValueError):
                limits.read_zip_member(zf, "big.txt", max_bytes=100)

    def test_dex_multi_segment_and_sdk_detection(self):
        blob = b"Lcom/bytedance/sdk/openadsdk/TTAdSdk;"
        counts = dex.scan_dex_stream([blob])
        self.assertIn("com/bytedance", counts)
        self.assertIn("com/bytedance/sdk/openadsdk", counts)
        pkgs = dex.packages_from_counts(counts)
        sdks = judge._detect_sdks({"packages": pkgs}, "android")
        self.assertTrue(any(s["id"] == "com.bytedance.openadsdk" for s in sdks))

    def test_miniapp_sdk_and_api_boundary(self):
        # wx.startLocationUpdateBackground must NOT trigger wx.startLocationUpdate
        pkg_wx = wxapkg.WxPackage(files=[
            wxapkg.WxFile("app.js", 0, 100, b"wx.startLocationUpdateBackground({});")
        ])
        apis = {c["api"] for c in wxapkg._scan_apis(pkg_wx)}
        self.assertIn("wx.startLocationUpdateBackground", apis)
        self.assertNotIn("wx.startLocationUpdate", apis)

        # MiniApp SDK detection via files list
        sdks = judge._detect_sdks({"files": [{"name": "utils/amap-wx.js", "size": 100}]}, "miniapp")
        self.assertTrue(any(s["id"] == "com.amap.api" for s in sdks))

    def test_judge_camera_location_cross_check_and_non_collecting_sdk(self):
        kinds = judge._collect_info_kinds(
            {"permissions": ["android.permission.CAMERA", "android.permission.ACCESS_FINE_LOCATION"]},
            "android",
        )
        self.assertIn("摄像头", kinds)
        self.assertNotIn("相册", kinds)
        self.assertIn("位置信息", kinds)

        # OkHttp is non-collecting utility framework
        okhttp = next(s for s in judge._load_json("sdk_fingerprints.json")["sdks"] if s["id"] == "com.squareup.okhttp")
        self.assertFalse(judge._is_collecting_sdk(okhttp))

        # Bare umbrella corporate name does not count as disclosing specific SDK
        umeng = next(s for s in judge._load_json("sdk_fingerprints.json")["sdks"] if s["id"] == "com.umeng")
        self.assertFalse(judge._sdk_mentioned(umeng, "我们使用了阿里巴巴的云服务。"))

    def test_safety_axml_asn1_ipa_and_helpers(self):
        self.assertFalse(safety.safe_name("C:foo"))
        self.assertFalse(ipa._is_system("SecurityGuardSDK"))
        self.assertTrue(ipa._is_system("libswiftCore"))
        self.assertEqual(ipa._plist_str({"nested": [1, 2]}), "")

        # 500-deep AXML tree iterative walk
        root = axml.AxmlNode("root")
        cur = root
        for i in range(500):
            nxt = axml.AxmlNode(f"n{i}")
            cur.children.append(nxt)
            cur = nxt
        self.assertEqual(len(list(root.walk())), 501)

        # ASN.1 OID truncation and invalid time
        with self.assertRaises(asn1.DerError):
            asn1.oid_str(b"\x2a\x81")
        with self.assertRaises(asn1.DerError):
            asn1._time_str(0x17, b"abcdefghijklZ")

        # Evidence handles raw strings and NaN confidence
        chain = evidence.build_evidence_chain("policy text", evidence=["ev1"])
        self.assertEqual(chain[0].statement, "policy text")
        self.assertTrue(evidence.insufficiency({"statement": "x", "confidence": float("nan")}))

        # KnowledgeBase valid JSON fallback on >4096 dict
        self.assertEqual(knowledge._json({"k": "x" * 5000}), "{}")

        # JobStore enforces max_jobs
        with tempfile.TemporaryDirectory() as td:
            js = store.JobStore(os.path.join(td, "j.db"), enabled=True, max_jobs=1)
            js.submit("p1", "android", 1)
            with self.assertRaises(ValueError):
                js.submit("p2", "android", 1)

        # detect_format handles path without reading whole file
        with tempfile.NamedTemporaryFile() as tf:
            tf.write(b"PK\x03\x04" + b"\x00" * 100)
            tf.flush()
            self.assertEqual(detect.detect_format(tf.name), "zip")

        # policy_scan streams large entry up to budget instead of skipping
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("classes.dex", "隐私政策".encode("utf-8") + b"\x00" * 2048)
        buf.seek(0)
        with zipfile.ZipFile(buf, "r") as zf:
            res = policy_scan.scan_zip(zf, max_bytes=1024)
            self.assertTrue(res["hasEntry"])
            self.assertEqual(res["scanned"], ["classes.dex"])


if __name__ == "__main__":
    unittest.main()
