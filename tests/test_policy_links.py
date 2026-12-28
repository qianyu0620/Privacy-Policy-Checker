# -*- coding: utf-8 -*-
"""Stage 2a 单元测试：政策内含 SDK/应用链接提取、SSRF 防护、解码与 AI 注入。"""
import base64
import gzip
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from privacy_compliance import ai as ai_mod  # noqa: E402
from privacy_compliance import engine as engine_mod  # noqa: E402
from privacy_compliance import fetch as fetch_mod  # noqa: E402
from privacy_compliance import links as links_mod  # noqa: E402
from privacy_compliance.model import CONFORM, Finding  # noqa: E402
from privacy_compliance.policy import Policy, _split_sections, load_policy  # noqa: E402
from beta_package_analysis import ai_judge as ai_judge_mod  # noqa: E402
import privacy_cli  # noqa: E402


def _make_docx_with_hyperlinks(path: str) -> None:
    """生成一个含段落超链接和表格超链接的最小 .docx 测试文档。"""
    import docx
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.opc.constants import RELATIONSHIP_TYPE as RT

    doc = docx.Document()
    doc.add_heading("一、第三方 SDK 共享说明", level=1)
    p = doc.add_paragraph("详见本应用")
    rid1 = doc.part.relate_to("https://sdk.example.com/list", RT.HYPERLINK, is_external=True)
    hl1 = OxmlElement("w:hyperlink")
    hl1.set(qn("r:id"), rid1)
    r1 = OxmlElement("w:r")
    t1 = OxmlElement("w:t")
    t1.text = "第三方SDK清单"
    r1.append(t1)
    hl1.append(r1)
    p._element.append(hl1)

    tbl = doc.add_table(rows=1, cols=3)
    row = tbl.rows[0]
    row.cells[0].text = "示例推送 SDK"
    row.cells[1].text = "用于消息推送，仅收集设备型号。"
    cp = row.cells[2].paragraphs[0]
    rid2 = doc.part.relate_to("https://push.example.com/privacy", RT.HYPERLINK, is_external=True)
    hl2 = OxmlElement("w:hyperlink")
    hl2.set(qn("r:id"), rid2)
    r2 = OxmlElement("w:r")
    t2 = OxmlElement("w:t")
    t2.text = "查看隐私政策"
    r2.append(t2)
    hl2.append(r2)
    cp._element.append(hl2)
    doc.save(path)


def _policy_from_text(text: str, name: str = "测试隐私政策") -> Policy:
    paras = [x.strip() for x in text.splitlines() if x.strip()]
    secs, heads = _split_sections(paras, False, [])
    return Policy(path="", name=name, full_text=text, paragraphs=paras,
                  sections=secs, headings=heads, n_chars=len(text))


class TestUrlCleanAndDocxLinks(unittest.TestCase):
    def test_clean_url_and_ignored_domains(self):
        self.assertEqual(
            links_mod._clean_url("https://example.com/privacy?a=1)。"),
            "https://example.com/privacy?a=1",
        )
        self.assertEqual(
            links_mod._clean_url("https://example.com/wiki/Foo_(bar))"),
            "https://example.com/wiki/Foo_(bar)",
        )
        self.assertTrue(links_mod._is_ignored_url("http://schemas.openxmlformats.org/wordprocessingml/2006/main"))
        self.assertTrue(links_mod._is_ignored_url("https://beian.miit.gov.cn/"))
        self.assertFalse(links_mod._is_ignored_url("https://sdk.example.com/privacy"))

    def test_docx_hyperlinks_and_base64_analyze(self):
        with tempfile.TemporaryDirectory() as tmp:
            docx_path = os.path.join(tmp, "sample.docx")
            _make_docx_with_hyperlinks(docx_path)
            p = load_policy(docx_path)
            urls = {h["url"] for h in p.hyperlinks}
            self.assertIn("https://sdk.example.com/list", urls)
            self.assertIn("https://push.example.com/privacy", urls)
            extracted = links_mod.extract_policy_links(p)
            self.assertEqual(extracted[0]["role"], "sdk_list")
            self.assertEqual(extracted[0]["url"], "https://sdk.example.com/list")
            sdk_item = next(x for x in extracted if x["url"] == "https://push.example.com/privacy")
            self.assertEqual(sdk_item["role"], "sdk_policy")
            self.assertIn("示例推送 SDK", sdk_item["subject"])

            with open(docx_path, "rb") as f:
                b64 = base64.b64encode(f.read()).decode("ascii")
            before_files = set(os.listdir(privacy_cli.UPLOAD_DIR)) if os.path.isdir(privacy_cli.UPLOAD_DIR) else set()
            res = privacy_cli.cmd_analyze({
                "platform": "weixin",
                "fileName": "sample.docx",
                "fileBase64": b64,
                "probeLinks": False,
            })
            after_files = set(os.listdir(privacy_cli.UPLOAD_DIR)) if os.path.isdir(privacy_cli.UPLOAD_DIR) else set()
            self.assertTrue(res["ok"])
            self.assertIsNone(res["links"])
            self.assertEqual(res["policy"]["hyperlinks"][0]["url"], "https://sdk.example.com/list")
            self.assertEqual(before_files, after_files)


class TestFetchHardening(unittest.TestCase):
    def test_decode_body_gzip_and_gb18030_meta(self):
        html = '<html><head><meta charset="gb2312"><title>隐私声明</title></head><body>个人信息保护</body></html>'
        gz = gzip.compress(html.encode("gb18030"))
        decoded, ctype = fetch_mod._decode_body(gz, {"Content-Encoding": "gzip", "Content-Type": "text/html"})
        self.assertIn("个人信息保护", decoded)
        self.assertIn("隐私声明", decoded)
        self.assertEqual(ctype, "text/html")

    def test_ssrf_blocks_direct_loopback_and_redirect_hop(self):
        direct = fetch_mod.probe_url("http://127.0.0.1:9/secret")
        self.assertEqual(direct["status"], "blocked_local")
        self.assertFalse(direct["reachable"])

        class _RedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/go":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.1:%d/internal" % server.server_port)
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"secret-internal")

            def log_message(self, fmt, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        th = threading.Thread(target=server.serve_forever, daemon=True)
        th.start()
        try:
            def _fake_public(host: str) -> bool:
                # 仅伪装公网跳转域名为公网；127.0.0.1 依然按真实私有地址拦截
                return host == "public-hop.test"

            orig_opener = fetch_mod._make_opener

            def _patched_opener():
                op = orig_opener()
                return op

            with mock.patch.object(fetch_mod, "_is_public", side_effect=_fake_public):
                # 直接用 _SafeRedirectHandler 验证 302 跳转至 127.0.0.1 会被立即拦截
                handler = fetch_mod._SafeRedirectHandler()
                import urllib.request
                req = urllib.request.Request("http://public-hop.test/go")
                with self.assertRaises(ValueError):
                    handler.redirect_request(
                        req, None, 302, "Found", {},
                        "http://127.0.0.1:%d/internal" % server.server_port,
                    )
        finally:
            server.shutdown()
            server.server_close()


class TestProbePolicyLinksAndAiInjection(unittest.TestCase):
    def test_probe_roles_negation_spa_restricted_broken_and_ai_prompts(self):
        policy_text = (
            "一、第三方共享与 SDK 清单\n"
            "完整名单请见：https://sdk.example.com/list\n"
            "示例定位 SDK | 用于地图展示，仅收集网络状态 | https://geo.example.com/privacy\n"
            "示例失效 SDK | 仅用于展示说明 | https://dead.example.com/privacy\n"
            "示例受限 SDK | 仅用于风控说明 | https://waf.example.com/privacy\n"
            "示例单页 SDK | 仅用于前端展示 | https://spa.example.com/privacy\n"
        )
        policy = _policy_from_text(policy_text)

        long_list = "第三方 SDK 清单：" + ("某示例 SDK（用于消息推送，收集设备型号与网络状态）；" * 40)

        def fake_fetcher(url: str):
            if "sdk.example.com/list" in url:
                return {
                    "url": url, "finalUrl": url, "isHttps": True, "httpStatus": 200,
                    "reachable": True, "status": "ok_policy", "statusLabel": "可访问（政策/声明）",
                    "title": "第三方 SDK 清单", "chars": len(long_list), "text": long_list, "error": "",
                }
            if "geo.example.com" in url:
                txt = "本 SDK 隐私政策说明：我们会收集您的地理位置信息与 IMEI。我们不会收集您的 MAC地址。"
                return {
                    "url": url, "finalUrl": url, "isHttps": True, "httpStatus": 200,
                    "reachable": True, "status": "ok_policy", "statusLabel": "可访问（政策/声明）",
                    "title": "定位 SDK 隐私政策", "chars": len(txt), "text": txt, "error": "",
                }
            if "dead.example.com" in url:
                return {
                    "url": url, "finalUrl": url, "isHttps": True, "httpStatus": 404,
                    "reachable": False, "status": "broken", "statusLabel": "无法访问（HTTP 404）",
                    "title": "", "chars": 0, "text": "", "error": "HTTP 404",
                }
            if "waf.example.com" in url:
                return {
                    "url": url, "finalUrl": url, "isHttps": True, "httpStatus": 403,
                    "reachable": None, "status": "restricted", "statusLabel": "访问受限（HTTP 403，需浏览器复核）",
                    "title": "", "chars": 0, "text": "", "error": "HTTP 403",
                }
            return {
                "url": url, "finalUrl": url, "isHttps": True, "httpStatus": 200,
                "reachable": True, "status": "ok_spa", "statusLabel": "页面需JS渲染（需浏览器复核）",
                "title": "Loading", "chars": 12, "text": "Loading...", "error": "",
            }

        report = links_mod.probe_policy_links(policy, fetcher=fake_fetcher)
        c = report["counts"]
        self.assertEqual(c["totalFound"], 5)
        self.assertEqual(c["okPolicy"], 2)
        self.assertEqual(c["broken"], 1)
        self.assertEqual(c["restricted"], 1)
        self.assertEqual(c["okSpa"], 1)
        self.assertEqual(report["items"][0]["role"], "sdk_list")
        self.assertGreater(len(report["items"][0]["excerpt"]), 520)
        self.assertLessEqual(len(report["items"][0]["excerpt"]), 1800)

        geo = next(x for x in report["items"] if "geo.example.com" in x["url"])
        self.assertIn("地理位置", geo["undisclosedHints"])
        self.assertIn("IMEI/设备唯一标识", geo["undisclosedHints"])
        self.assertNotIn("MAC地址", geo["undisclosedHints"])

        pub = links_mod.public_report(report)
        self.assertTrue(all("text" not in x for x in pub["items"]))

        from privacy_compliance import sdk as sdk_mod
        rules = engine_mod.load_rules("weixin")
        sdk_rule = next(r for r in rules if sdk_mod.is_sdk_list_rule(r))
        findings = [
            Finding(no=r.no, conclusion=CONFORM, process="原测试过程。", advice="无", evidence=[], auto=True, note="")
            for r in rules
        ]
        touched = links_mod.apply_link_notes(findings, rules, report, ai_used=False)
        self.assertIn(sdk_rule.no, touched)
        sdk_finding = next(f for f in findings if f.no == sdk_rule.no)
        self.assertEqual(sdk_finding.conclusion, "待核实")
        self.assertIn("【链接核验】", sdk_finding.process)
        self.assertIn("404", sdk_finding.process)
        self.assertNotIn("403", sdk_finding.process)

        # 验证简报注入政策侧 ai.adjudicate 与包侧 ai_judge.adjudicate
        brief = links_mod.format_links_brief(report)
        self.assertIn("geo.example.com", brief)
        captured_policy_prompts = []

        class _FakeClient:
            def __init__(self, *args, **kwargs):
                self.model = "mock"

            def chat(self, messages, **kwargs):
                captured_policy_prompts.append(messages[-1]["content"])
                return json.dumps({"items": [{
                    "no": sdk_rule.no, "conclusion": "待核实",
                    "reason": "对端隐私政策提及采集地理位置与IMEI，需核对全文与抓包。",
                    "evidence": "", "advice": "请复核SDK披露并抓包验证。", "confidence": 0.8,
                }]}, ensure_ascii=False)

        with mock.patch.object(ai_mod, "DeepSeekClient", _FakeClient):
            ai_mod.adjudicate(policy, [sdk_rule], api_key="k", links_brief=brief)
        self.assertTrue(captured_policy_prompts)
        self.assertIn("链接核验使用纪律", captured_policy_prompts[0])
        self.assertIn("geo.example.com", captured_policy_prompts[0])

        captured_pkg_prompts = []

        class _FakePkgClient:
            def chat(self, messages, **kwargs):
                captured_pkg_prompts.append(messages[-1]["content"])
                return json.dumps({"items": [{
                    "no": sdk_rule.no, "conclusion": "待核实",
                    "reason": "对端存在未见于本条上下文的高敏信息类别，需抓包复核。",
                    "evidence": "geo.example.com", "advice": "抓包核对。", "confidence": 0.7,
                }]}, ensure_ascii=False)

        with mock.patch.object(ai_judge_mod, "_client", return_value=_FakePkgClient()):
            ai_judge_mod.adjudicate(
                {"package": "com.example.test", "versionName": "1.0", "size": 100},
                "weixin",
                [{"no": sdk_rule.no, "title": sdk_rule.title, "suggested": "需实测", "evidence": ["x"]}],
                {sdk_rule.no: sdk_rule},
                api_key="k",
                links_brief=brief,
            )
        self.assertTrue(captured_pkg_prompts)
        self.assertIn("geo.example.com", captured_pkg_prompts[0])


if __name__ == "__main__":
    unittest.main()
