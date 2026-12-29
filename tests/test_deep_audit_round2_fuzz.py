# -*- coding: utf-8 -*-
"""第 2 轮深度边界与对抗 Fuzz 回归测试。"""
import base64
import gc
import io
import json
import os
import plistlib
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class TestRound2CoreAndWriters(unittest.TestCase):
    def test_xml_safe_strips_fffe_ffff(self):
        from privacy_compliance.docx_writer import _xml_safe
        raw = "合规\ufffe测试\uffff\x00\x0b\x0cOK"
        cleaned = _xml_safe(raw)
        self.assertNotIn("\ufffe", cleaned)
        self.assertNotIn("\uffff", cleaned)
        self.assertNotIn("\x00", cleaned)
        self.assertIn("合规测试", cleaned)

    def test_docx_build_info_none_and_extreme_image(self):
        from docx import Document
        from privacy_compliance import engine
        from privacy_compliance.docx_writer import ReportBuilder, _append_images
        from privacy_compliance.xlsx_writer import XlsxBuilder
        from privacy_compliance.model import Finding, PENDING
        rules = engine.load_rules("weixin")
        rules_by_no = {r.no: r for r in rules}
        findings = [
            Finding(no=r.no, conclusion=PENDING, process="测试\ufffe\uffff", advice="无", evidence=[])
            for r in rules
        ]
        with tempfile.TemporaryDirectory() as td:
            dpath = os.path.join(td, "r.docx")
            xpath = os.path.join(td, "r.xlsx")
            ReportBuilder("weixin").build(dpath, findings, rules_by_no, None, "测试对象")
            XlsxBuilder("weixin").build(xpath, findings, rules_by_no, "测试对象", "微信服务号", None)
            self.assertTrue(os.path.getsize(dpath) > 0)
            self.assertTrue(os.path.getsize(xpath) > 0)
            # 1x5000 extreme aspect ratio image must clamp width/height >= 1
            try:
                from PIL import Image
            except ImportError:
                return
            im = Image.new("RGB", (1, 5000), (255, 0, 0))
            buf = io.BytesIO()
            im.save(buf, format="PNG")
            data_url = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
            doc = Document()
            tbl = doc.add_table(rows=1, cols=1)
            _append_images(tbl.cell(0, 0), [data_url])
            self.assertTrue(len(doc.inline_shapes) == 1)

    def test_policy_table_hyperlinks_no_lxml_proxy_id_reuse(self):
        from docx import Document
        from docx.opc.constants import RELATIONSHIP_TYPE as RT
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from privacy_compliance.policy import load_policy
        doc = Document()
        doc.add_heading("第三方SDK清单", level=1)
        tbl = doc.add_table(rows=12, cols=2)
        for i in range(12):
            tbl.cell(i, 0).text = f"SDK_{i:02d}"
            p = tbl.cell(i, 1).paragraphs[0]
            rid = p.part.relate_to(f"https://example.org/sdk-{i:02d}/privacy", RT.HYPERLINK, is_external=True)
            hl = OxmlElement("w:hyperlink")
            hl.set(qn("r:id"), rid)
            r = OxmlElement("w:r")
            t = OxmlElement("w:t")
            t.text = f"隐私政策{i:02d}"
            r.append(t)
            hl.append(r)
            p._p.append(hl)
            gc.collect()
        with tempfile.TemporaryDirectory() as td:
            p_path = os.path.join(td, "sdk.docx")
            doc.save(p_path)
            pol = load_policy(p_path)
            urls = {h["url"] for h in pol.hyperlinks}
            self.assertEqual(len(urls), 12, f"expected 12 hyperlinks, got {len(urls)}: {sorted(urls)}")

    def test_policy_evidence_caps_long_single_line(self):
        from privacy_compliance.policy import Policy, _norm
        long_line = ("甲乙丙丁" * 1800) + "我们重视您的个人信息安全并提供注销功能。" + ("戊己庚辛" * 1800)
        pol = Policy(path="", name="long", full_text=long_line, paragraphs=[long_line],
                     sections=[], headings=[], n_chars=len(_norm(long_line)))
        ev = pol.evidence(["注销功能"], max_items=1, max_chars=400)
        self.assertEqual(len(ev), 1)
        self.assertLessEqual(len(ev[0]), 400)
        self.assertIn("注销功能", ev[0])

    def test_enrich_locate_prefers_body_over_toc(self):
        from privacy_compliance.policy import Policy, _norm
        from privacy_compliance.enrich import _locate
        text = (
            "目录\n"
            "三、我们如何共享、转让、公开披露您的个人信息\n"
            "四、您的权利\n"
            "一、总则\n"
            "本政策说明我们如何处理个人信息。\n"
            "三、我们如何共享、转让、公开披露您的个人信息\n"
            "我们仅在获得您的明确同意后才会与第三方 SDK 共享必要信息。\n"
        )
        pol = Policy(path="", name="toc", full_text=text, paragraphs=text.splitlines(),
                     sections=[], headings=[], n_chars=len(_norm(text)))
        snippet = "三、我们如何共享、转让、公开披露您的个人信息\n我们仅在获得您的明确同意后才会与第三方 SDK 共享必要信息。"
        heading, excerpt = _locate(pol, snippet)
        self.assertIn("明确同意", excerpt)
        self.assertIn("共享", heading or "")

    def test_manual_empty_checks_not_labeled_no_check(self):
        from privacy_compliance import engine
        from privacy_compliance.policy import Policy, _norm
        from privacy_compliance.model import Rule
        r = Rule(no="5.4.7.2", section="5.4", group="g", title="人工项",
                 requirement="需实测", classification="c", standard="s",
                 priority="问题项", category="cat", source="功能实测", checks=[])
        r.mode = "manual"
        pol = Policy(path="", name="p", full_text="正文", paragraphs=["正文"],
                     sections=[], headings=[], n_chars=len(_norm("正文")))
        f = engine.eval_rule(r, pol)
        self.assertEqual(f.note, "manual")
        self.assertNotIn("规则库缺口", f.process)
        self.assertNotIn("。。", f.process)

    def test_overlay_mode_and_lenient_sync(self):
        with open(os.path.join(ROOT, "data/rules/overlay_app.json"), encoding="utf-8") as fh:
            app = json.load(fh)
        for name in ("overlay_miniapp.json", "overlay_harmony.json"):
            with open(os.path.join(ROOT, "data/rules", name), encoding="utf-8") as fh:
                ov = json.load(fh)
            for no, er in ov.items():
                if not isinstance(er, dict):
                    continue
                ar = app.get(no)
                if isinstance(ar, dict) and ar.get("mode") in ("hybrid", "manual"):
                    self.assertNotEqual(er.get("mode"), "policy", f"{name} {no} should not stay policy")
        with open(os.path.join(ROOT, "data/rules/overlay_gzghao.json"), encoding="utf-8") as fh:
            gz = json.load(fh)
        self.assertIn("lenient", gz["5.1.2.4"])

    def test_onsite_and_assist_no_sns_leak_for_app_platforms(self):
        from privacy_compliance import assist, onsite
        from privacy_compliance.model import Finding, PENDING, Rule
        for plat in ("miniapp", "harmony", "android", "ios"):
            g = onsite.guide_for("5.4.1.1", source="功能实测", mode="manual", title="未经用户同意收集信息", platform=plat)
            self.assertNotIn("公众号", g["where"])
            self.assertNotIn("服务号", g["where"])
            r = Rule(no="5.4.1.1", section="5.4", group="g", title="未经用户同意访问剪切板",
                     requirement="req", classification="c", standard="s",
                     priority="问题项", category="cat", source="功能实测")
            r.mode = "manual"
            f = Finding(no="5.4.1.1", conclusion=PENDING, process="待实测", advice="无", evidence=[])
            tag = assist.classify(r, f, platform=plat)
            self.assertNotIn("模板消息", tag["hint"])
            self.assertEqual(tag["kind"], assist.KIND_CAPTURE)

    def test_dates_chinese_numerals_slash_and_law_exclusion(self):
        from privacy_compliance import dates
        from privacy_compliance.model import CONFORM, NONCONFORM, Rule
        rule = Rule(no="5.1.2.1", section="5.1", group="g", title=dates.TITLE,
                    requirement="req", classification="c", standard="s",
                    priority="问题项", category="cat", source="政策文本")
        f1 = dates.date_finding(rule, "发布日期/生效日期：2025年6月1日", "strict")
        self.assertEqual(f1.conclusion, CONFORM)
        f2 = dates.date_finding(rule, "本个人信息保护政策于二〇二五年六月一日公布，二零二五年六月十五日生效。", "strict")
        self.assertEqual(f2.conclusion, CONFORM)
        f3 = dates.date_finding(rule, "根据有关规定（《个人信息保护法》自2021年11月1日起施行）。", "strict")
        self.assertEqual(f3.conclusion, NONCONFORM)

    def test_sdk_com_stopword_markdown_and_list_rule(self):
        from privacy_compliance import sdk
        from privacy_compliance.model import Rule
        self.assertNotIn("com", sdk._aliases("com.tencent.bugly"))
        parsed = sdk.parse("- [极光推送](https://example.org/jpush)（https://example.org/p）；HTTP客户端SDK：网络通信")
        names = [x["name"] for x in parsed]
        self.assertIn("极光推送", names)
        self.assertTrue(any("HTTP客户端" in n for n in names))
        self.assertFalse(sdk.is_sdk_list_rule(Rule(
            no="5.5.2.4", section="5.5", group="g", title="第三方SDK频繁自启动",
            requirement="req", classification="c", standard="s",
            priority="问题项", category="cat", source="功能实测")))
        self.assertTrue(sdk.is_sdk_list_rule(Rule(
            no="5.1.3.3", section="5.1", group="g", title="未告知所集成第三方SDK清单",
            requirement="req", classification="c", standard="s",
            priority="问题项", category="cat", source="政策文本")))

    def test_fetch_ip_html_and_image_truncation(self):
        import ipaddress
        from privacy_compliance import fetch, images
        for blocked in ("192.88.99.1", "198.18.0.1", "64:ff9b:1::1", "fec0::1", "::8.8.8.8"):
            self.assertFalse(fetch._is_public_ip(ipaddress.ip_address(blocked)), blocked)
        html = '<html><body><script src="a.js"/><svg/><p>隐私政策正文内容</p></body></html>'
        txt, _, _ = fetch._parse_html(html, "text/html")
        self.assertIn("隐私政策正文内容", txt)
        # Truncated JPEG must raise ValueError when Pillow is installed
        try:
            from PIL import Image
            buf = io.BytesIO()
            Image.new("RGB", (64, 64), (1, 2, 3)).save(buf, format="JPEG")
            trunc = buf.getvalue()[:len(buf.getvalue()) // 2]
            b64 = "data:image/jpeg;base64," + base64.b64encode(trunc).decode("ascii")
            with self.assertRaises(ValueError):
                images.decode_image(b64)
        except ImportError:
            pass


class TestRound2CliAiAndBinaryFuzz(unittest.TestCase):
    def test_cli_type_fuzz_and_custom_baseurl_guard(self):
        from scripts import privacy_cli
        bad_payloads = [
            (privacy_cli.cmd_policy, {"text": 12345}),
            (privacy_cli.cmd_analyze, {"text": "正文", "platform": ["weixin"]}),
            (privacy_cli.cmd_analyze, {"text": "正文", "sdkText": {"bad": 1}}),
            (privacy_cli.cmd_analyze, {"text": "正文", "linksReport": {"items": "oops"}}),
            (privacy_cli.cmd_export, {"rows": [{"no": 123}]}),
            (privacy_cli.cmd_export, {"platform": "weixin", "productName": 999}),
            (privacy_cli.cmd_upload, {"fileName": ["a.txt"], "fileBase64": "YWJj"}),
            (privacy_cli.cmd_project_get, {"id": 123}),
            (privacy_cli.cmd_list_models, {"baseUrl": "https://api.deepseek.com", "timeout": "bad"}),
        ]
        for fn, req in bad_payloads:
            with self.assertRaises((ValueError, RuntimeError), msg=f"{fn.__name__}({req})"):
                fn(req)
        fetch_bad = privacy_cli.cmd_fetch_url({"url": ["http://example.com"]})
        self.assertFalse(fetch_bad["ok"])
        self.assertIn("字符串", fetch_bad["error"])
        res = privacy_cli.cmd_analyze({
            "text": "我们重视隐私。", "platform": "weixin",
            "useAi": True, "provider": "custom", "baseUrl": "", "apiKey": "sk-" + ("A" * 24),
        })
        self.assertFalse(res["ai"]["used"])
        self.assertIn("baseUrl", res["ai"]["reason"])

    def test_ai_chat_range_ceiling_does_not_oscillate(self):
        from privacy_compliance.ai import AiError, DeepSeekClient
        c = DeepSeekClient(api_key="sk-" + ("A" * 24), base_url="https://api.deepseek.com", model="deepseek-chat")
        seen = []

        def fake_post(_url, payload):
            seen.append(payload["max_tokens"])
            if payload["max_tokens"] > 4096:
                raise AiError("max_tokens must be less than or equal to 4096")
            if len(seen) == 2:
                c.last_finish = "length"
                return '{"items":[{"no":"5.1.1.1"}]}'
            c.last_finish = "stop"
            return '{"items":[{"no":"5.1.1.1"}]}'

        c._post_chat = fake_post
        out = c.chat([{"role": "user", "content": "hi"}], max_tokens=8192)
        self.assertIn("5.1.1.1", out)
        self.assertTrue(all(x <= 4096 for x in seen[1:]), f"should never climb back above rejected ceiling: {seen}")

    def test_ai_salvage_nested_array_and_progress_guard(self):
        from privacy_compliance import ai
        raw = '{"items":[[{"x":1}],{"no":"5.1.1.1","conclusion":"符合","reason":"已说明"}]}'
        items = ai._salvage_items(raw)
        self.assertTrue(any(it.get("no") == "5.1.1.1" for it in items))

    def test_projects_app_android_group_and_flag_dynamic_env(self):
        from privacy_compliance import flag, projects
        with tempfile.TemporaryDirectory() as td:
            old_dir = projects.DIR
            projects.DIR = td
            try:
                rec = projects.save({
                    "id": "legacyapp01", "platform": "app", "name": "Legacy",
                    "overrides": {"5.1.1.1": {"conclusion": "符合"}},
                })
                patched = projects.patch(rec["id"], {"platform": "android", "name": "Migrated"})
                self.assertIn("5.1.1.1", patched["overrides"])
                with self.assertRaises(ValueError):
                    projects.save({"id": "badov001", "overrides": {"5.1.1.1": "not-a-dict"}})
                with open(os.path.join(td, "corrupt01.json"), "w", encoding="utf-8") as fh:
                    json.dump({"id": 123, "name": ["bad"], "policyText": 42, "updatedAt": float("nan")}, fh)
                lst = projects.list_projects()
                self.assertTrue(any(r["policyChars"] == 0 for r in lst))
            finally:
                projects.DIR = old_dir

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {"PRIVACY_STATE_DIR": td}):
                st = flag.set_enabled(True)
                self.assertTrue(st["enabled"])
                self.assertTrue(os.path.exists(os.path.join(td, "beta.json")))

    def test_ipa_privacy_manifest_scalar_and_bplist_safety(self):
        from beta_package_analysis.ipa import _parse_privacy_manifest
        blob = plistlib.dumps({
            "NSPrivacyAccessedAPITypes": "not-a-list",
            "NSPrivacyCollectedDataTypes": [{
                "NSPrivacyCollectedDataType": True,
                "NSPrivacyDataCategories": 123,
                "NSPrivacyCollectedDataTypePurposes": "oops",
            }],
            "NSPrivacyTrackingDomains": 999,
            "NSPrivacyTracking": True,
        }, fmt=plistlib.FMT_BINARY)
        res = _parse_privacy_manifest(blob, "main")
        self.assertIsNotNone(res)
        self.assertEqual(res["accessedAPIs"], [])
        self.assertEqual(res["trackingDomains"], [])

    def test_zip_fuzz_corrupt_entries_and_extra4_wxapkg(self):
        from beta_package_analysis import api, apk, detect, wxapkg
        # Method 99 / corrupt deflate / truncated ZIP entries must not crash
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00bad")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        zbytes = bytearray(buf.getvalue())
        # Corrupt compression method on first entry to unsupported value
        idx = zbytes.find(b"PK\x03\x04")
        if idx >= 0:
            zbytes[idx + 8] = 99
            zbytes[idx + 9] = 0
        res = api.parse_bytes(bytes(zbytes), "fuzz.apk")
        self.assertIsInstance(res, dict)
        res_apk = apk.parse_apk(bytes(zbytes))
        self.assertIsInstance(res_apk, dict)

        # extra4 wxapkg with 0 files
        hdr = b"\x00\x00\x00\x00" + bytes([0xBE]) + struct.pack(">III", 0, 0, 0) + bytes([0xED]) + struct.pack(">I", 0)
        self.assertEqual(detect.detect_format(hdr), "wxapkg")
        wx_res = api.parse_bytes(hdr, "empty.wxapkg")
        self.assertEqual(wx_res.get("error"), "")

    def test_wxapkg_parse_multi_order_independent(self):
        from beta_package_analysis import wxapkg

        def _pack_wx(entries):
            names_and_data = [(n.encode("utf-8"), d) for n, d in entries]
            idx_len = 4 + sum(4 + len(nb) + 8 for nb, _ in names_and_data)
            body_start = 14 + idx_len
            table = bytearray(struct.pack(">I", len(names_and_data)))
            body = bytearray()
            for nb, db in names_and_data:
                table += struct.pack(">I", len(nb)) + nb + struct.pack(">II", body_start + len(body), len(db))
                body += db
            return bytes([0xBE]) + struct.pack(">III", 0, idx_len, len(body)) + bytes([0xED]) + bytes(table) + bytes(body)

        main_pkg = _pack_wx([("app-config.json", json.dumps({"requiredPrivateInfos": ["getLocation"]}).encode("utf-8"))])
        sub_pkg = _pack_wx([("sub.js", b"wx.getLocation({type:'wgs84'});")])
        m1 = wxapkg.parse_multi([main_pkg, sub_pkg])
        m2 = wxapkg.parse_multi([sub_pkg, main_pkg])
        self.assertEqual(m1["capabilities"][0]["declared"], True)
        self.assertEqual(m2["capabilities"][0]["declared"], True)

    def test_sdk_fingerprints_slash_asset_fw_exact_and_mixed_crosscheck(self):
        from beta_package_analysis import judge
        # React must NOT false-match ReactiveObjC
        detected_react = judge._detect_sdks({"thirdPartyFrameworks": ["ReactiveObjC"]}, "ios")
        self.assertFalse(any("react" in (s.get("name") or "").lower() and "native" in (s.get("name") or "").lower() for s in detected_react))
        # Malformed pkg dicts must never crash judge / ai_judge
        from beta_package_analysis import ai_judge
        for bad in ({}, {"format": "apk", "permissions": "oops", "apiRefs": 123}, {"format": "ipa", "usage": ["bad"], "privacyManifests": "bad"}):
            judge.evaluate(bad, "android", policy="隐私政策")
            ai_judge._facts_block(bad, "android")

    def test_scan_sensitive_include_bytecode_catches_leak(self):
        with tempfile.TemporaryDirectory() as td:
            py_cache = os.path.join(td, "__pycache__")
            os.makedirs(py_cache)
            leak = ("/" + "Users" + "/demo/secret.py").encode("utf-8")
            with open(os.path.join(py_cache, "mod.cpython-312.pyc"), "wb") as fh:
                fh.write(b"\x00\x00" + leak + b"\x00")
            rc_default = subprocess.call(
                [sys.executable, os.path.join(ROOT, "scripts", "scan_sensitive.py"), td],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            rc_inc = subprocess.call(
                [sys.executable, os.path.join(ROOT, "scripts", "scan_sensitive.py"), "--include-bytecode", td],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            self.assertEqual(rc_default, 0)
            self.assertEqual(rc_inc, 1)

    def test_webui_static_blocks_underscore_and_download_blocks_non_office(self):
        import urllib.error
        import urllib.parse
        import urllib.request
        from http.server import ThreadingHTTPServer
        from webui import server as srv

        old_out = srv.OUT_DIR
        with tempfile.TemporaryDirectory() as td:
            srv.OUT_DIR = td
            httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
            port = httpd.server_address[1]
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                base = f"http://127.0.0.1:{port}"
                with self.assertRaises(urllib.error.HTTPError) as cm1:
                    urllib.request.urlopen(base + "/static/__tests__/paint_beta.test.cjs", timeout=5)
                self.assertEqual(cm1.exception.code, 403)
                q = urllib.parse.urlencode({"path": os.path.join(td, "secret.txt")})
                with self.assertRaises(urllib.error.HTTPError) as cm2:
                    urllib.request.urlopen(f"{base}/api/download?{q}", timeout=5)
                self.assertEqual(cm2.exception.code, 403)
            finally:
                httpd.shutdown()
                httpd.server_close()
                srv.OUT_DIR = old_out


if __name__ == "__main__":
    unittest.main()
