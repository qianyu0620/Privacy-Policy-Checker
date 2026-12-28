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


class TestAuditBugfixRegressions(unittest.TestCase):
    def test_html_title_inside_head_and_not_in_body(self):
        html = "<html><head><title>极光推送隐私政策</title></head><body><p>正文收集说明。</p></body></html>"
        text, title, is_html = fetch_mod._parse_html(html, "text/html; charset=utf-8")
        self.assertTrue(is_html)
        self.assertEqual(title, "极光推送隐私政策")
        self.assertIn("正文收集说明。", text)
        self.assertNotIn("极光推送隐私政策", text)

    def test_truncated_gzip_decompresses_cleanly(self):
        big_html = ("<html><head><title>隐私政策</title></head><body><p>隐私政策个人信息收集说明。</p>" * 4000) + "</body></html>"
        gz = gzip.compress(big_html.encode("utf-8"))
        truncated_gz = gz[:-10]
        decoded, _ = fetch_mod._decode_body(truncated_gz, {"Content-Encoding": "gzip", "Content-Type": "text/html; charset=utf-8"})
        self.assertIn("隐私政策个人信息收集说明", decoded)
        self.assertNotIn("\x1f\x8b", decoded[:10])

    def test_probe_url_catches_late_dns_error(self):
        class _FakeResp:
            status = 200
            headers = {"Content-Type": "text/html; charset=utf-8"}

            def read(self, n=-1):
                return b"<html><body>hello</body></html>"

            def geturl(self):
                return "https://changed-host.example/final"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class _FakeOpener:
            def open(self, req, timeout=8):
                return _FakeResp()

        calls = {"n": 0}

        def _fake_public(host):
            calls["n"] += 1
            if calls["n"] == 1:
                return True
            raise ValueError("域名无法解析：changed-host.example")

        with mock.patch.object(fetch_mod, "_is_public", side_effect=_fake_public), \
             mock.patch.object(fetch_mod, "_make_opener", return_value=_FakeOpener()):
            res = fetch_mod.probe_url("https://initial.example/start")
        self.assertEqual(res["status"], "broken")
        self.assertIn("changed-host.example", res["error"])

    def test_markdown_and_semicolon_urls_split_cleanly(self):
        sample = (
            "详见 [https://sdk.example.com/privacy](https://sdk.example.com/privacy)\n"
            "链接：https://a.example.com/p1;https://b.example.com/p2\n"
            "详见 [极光推送](https://www.jiguang.cn/license/privacy)\n"
        )
        items = links_mod.extract_policy_links(_policy_from_text(sample))
        urls = [x["url"] for x in items]
        self.assertIn("https://sdk.example.com/privacy", urls)
        self.assertIn("https://a.example.com/p1", urls)
        self.assertIn("https://b.example.com/p2", urls)
        self.assertIn("https://www.jiguang.cn/license/privacy", urls)
        self.assertFalse(any("](" in u or ";" in u for u in urls))
        jg = next(x for x in items if "jiguang.cn" in x["url"])
        self.assertEqual(jg["anchor"], "极光推送")

    def test_ascii_word_boundary_and_long_coordinated_negation(self):
        cats_eng = links_mod._detect_categories("We use industry-standard security mechanisms to protect your data.")
        self.assertEqual(cats_eng, [])
        cats_neg = links_mod._detect_categories("本SDK不会收集您的通讯录、短信内容、通话记录、剪贴板或应用安装列表等个人敏感信息。")
        self.assertEqual(cats_neg, [])
        # 转折后的类别仍应正常识别
        cats_adv = links_mod._detect_categories("本SDK不会收集您的通讯录，但会收集您的剪贴板信息。")
        self.assertNotIn("通讯录/通话/短信", cats_adv)
        self.assertIn("剪贴板", cats_adv)

    def test_multiline_sdk_block_synonyms_and_first_party_guard(self):
        multi_sdk = (
            "四、第三方 SDK 目录\n"
            "1. 极光推送 SDK\n"
            "运营方：深圳市和讯华谷信息技术有限公司\n"
            "收集个人信息类型：设备标识符（IMEI、OAID、Android ID、MAC）、应用安装列表、位置\n"
            "使用目的：消息推送\n"
            "隐私政策链接：https://www.jiguang.cn/license/privacy\n"
        )
        extracted = links_mod.extract_policy_links(_policy_from_text(multi_sdk))
        self.assertEqual(len(extracted), 1)
        self.assertEqual(extracted[0]["role"], "sdk_policy")
        self.assertEqual(extracted[0]["subject"], "极光推送 SDK")
        analyzed = links_mod._analyze_remote_content({
            "status": "ok_policy", "isHttps": True, "httpStatus": 200, "reachable": True,
            "title": "极光隐私政策",
            "text": "极光推送 SDK 会收集 IMEI、OAID、Android ID、MAC地址、应用安装列表与地理位置信息以提供推送服务。",
        }, extracted[0])
        self.assertEqual(analyzed["undisclosedHints"], [])

        fp_text = (
            "一、引言\n"
            "欢迎使用本应用！您在注册登录或使用支付功能前，请仔细阅读"
            "《用户服务协议》（https://app.example.com/terms）与"
            "《儿童隐私保护声明》（https://app.example.com/child）。"
        )
        fp_items = links_mod.extract_policy_links(_policy_from_text(fp_text))
        self.assertTrue(all(x["role"] == "app_policy" for x in fp_items))

    def test_docx_table_heading_merged_cells_and_field_hyperlinks(self):
        import docx
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn
        from docx.opc.constants import RELATIONSHIP_TYPE as RT

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "complex.docx")
            doc = docx.Document()
            doc.add_heading("四、第三方 SDK 清单", level=1)
            tbl = doc.add_table(rows=2, cols=2)
            # 横向合并第 0 行两个单元格
            merged = tbl.cell(0, 0).merge(tbl.cell(0, 1))
            mp = merged.paragraphs[0]
            rid = doc.part.relate_to("https://sdk.example.com/merged", RT.HYPERLINK, is_external=True)
            hl = OxmlElement("w:hyperlink")
            hl.set(qn("r:id"), rid)
            r = OxmlElement("w:r")
            t = OxmlElement("w:t")
            t.text = "合并单元格 SDK"
            r.append(t)
            hl.append(r)
            mp._element.append(hl)

            # 第 1 行使用 <w:fldSimple> 域代码超链接
            fp = tbl.cell(1, 0).paragraphs[0]
            fld = OxmlElement("w:fldSimple")
            fld.set(qn("w:instr"), ' HYPERLINK "https://sdk.example.com/field" \\* MERGEFORMAT ')
            fr = OxmlElement("w:r")
            ft = OxmlElement("w:t")
            ft.text = "域代码 SDK"
            fr.append(ft)
            fld.append(fr)
            fp._element.append(fld)
            tbl.cell(1, 1).text = "用于消息推送"

            # 文档末尾新增标题，不得覆盖上方表格的 heading
            doc.add_heading("十、联系我们", level=1)
            doc.add_paragraph("客服邮箱：privacy@example.com")
            doc.save(path)

            pol = load_policy(path)
            self.assertEqual(pol.summary()["chars"], pol.summary()["n_chars"])
            merged_hits = [h for h in pol.hyperlinks if h["url"] == "https://sdk.example.com/merged"]
            self.assertEqual(len(merged_hits), 1)
            self.assertEqual(merged_hits[0]["heading"], "四、第三方 SDK 清单")
            field_hits = [h for h in pol.hyperlinks if h["url"] == "https://sdk.example.com/field"]
            self.assertEqual(len(field_hits), 1)
            self.assertEqual(field_hits[0]["heading"], "四、第三方 SDK 清单")
            self.assertEqual(field_hits[0]["text"], "域代码 SDK")

    def test_override_wins_and_fallback_gets_link_note(self):
        from privacy_compliance import sdk as sdk_mod
        rules = engine_mod.load_rules("weixin")
        sdk_rule = next(r for r in rules if sdk_mod.is_sdk_list_rule(r))
        broken_report = {
            "enabled": True,
            "counts": {"totalFound": 1, "probed": 1, "broken": 1},
            "items": [{
                "url": "https://dead.example.com/p",
                "finalUrl": "https://dead.example.com/p",
                "role": "sdk_policy",
                "subject": "失效SDK",
                "status": "broken",
                "statusLabel": "无法访问（HTTP 404）",
                "httpStatus": 404,
                "isHttps": True,
            }],
        }
        res = privacy_cli.cmd_analyze({
            "platform": "weixin",
            "text": "一、第三方共享\n示例隐私政策内容，详见 https://dead.example.com/p\n",
            "linksReport": broken_report,
            "overrides": {sdk_rule.no: {"conclusion": "符合", "process": "人工已复核通过。"}},
        })
        row = next(r for r in res["rows"] if r["no"] == sdk_rule.no)
        self.assertEqual(row["conclusion"], "符合")
        self.assertEqual(row["process"], "人工已复核通过。")

        # ai_used=True 时，ai-fallback 项仍应收到死链提示，ai-ok 项不改写
        f_ok = Finding(no=sdk_rule.no, conclusion=CONFORM, process="AI 已判。", advice="无", evidence=[], auto=True, note="ai")
        f_fb = Finding(no=sdk_rule.no, conclusion=CONFORM, process="规则初判。", advice="无", evidence=[], auto=True, note="ai-fallback")
        touched_ok = links_mod.apply_link_notes([f_ok], [sdk_rule], broken_report, ai_used=True)
        touched_fb = links_mod.apply_link_notes([f_fb], [sdk_rule], broken_report, ai_used=True)
        self.assertEqual(touched_ok, [])
        self.assertEqual(touched_fb, [sdk_rule.no])
        self.assertEqual(f_fb.conclusion, "待核实")
        self.assertIn("【链接核验】", f_fb.process)

    def test_anchor_evidence_falls_back_when_paraphrased_and_cache_key_scoped(self):
        policy = _policy_from_text("收集个人信息类型：设备标识符（IMEI、OAID、Android ID）。")
        self.assertEqual(ai_mod._anchor_evidence(policy, "模型自己概括的一句不在原文里的话"), [])
        anchored = ai_mod._anchor_evidence(policy, "收集个人信息类型：设备标识符（IMEI、OAID）")
        self.assertTrue(anchored)
        self.assertTrue(policy.evidence(anchored))

        rules = engine_mod.load_rules("weixin")
        non_link_rule = next(r for r in rules if not ai_mod._rule_needs_links(r))
        k1 = ai_mod._cache_key(policy, non_link_rule, "m", "strict", "", "", "")
        k2 = ai_mod._cache_key(policy, non_link_rule, "m", "strict", "", "", "links-changed")
        self.assertEqual(k1, k2)

    def test_select_policy_context_preserves_long_intro_and_dedups(self):
        long_intro = "引言：" + ("本隐私政策适用于本移动客户端提供的各项金融与生活服务。" * 45)
        rest = "\n".join(f"{i}、章节{i}\n" + ("常规条款说明文字。" * 50) for i in range(1, 35))
        ctx = ai_judge_mod._select_policy_context(
            long_intro + "\n" + rest, {}, "android", [{"no": "5.1.3.3", "title": "第三方SDK"}],
        )
        self.assertIn("引言：", ctx)

    def test_project_roundtrip_preserves_fulltext_and_hyperlinks(self):
        from privacy_compliance import projects as project_store
        old_dir = project_store.DIR
        with tempfile.TemporaryDirectory() as tmp:
            project_store.DIR = os.path.join(tmp, "projects")
            try:
                docx_path = os.path.join(tmp, "sample.docx")
                _make_docx_with_hyperlinks(docx_path)
                with open(docx_path, "rb") as f:
                    b64 = base64.b64encode(f.read()).decode("ascii")
                res = privacy_cli.cmd_analyze({
                    "platform": "weixin",
                    "fileName": "sample.docx",
                    "fileBase64": b64,
                })
                self.assertIn("示例推送 SDK", res["policy"]["fullText"])
                self.assertEqual(res["policy"]["chars"], res["policy"]["n_chars"])
                saved = project_store.save({
                    "name": "docx测试项目",
                    "policyName": "sample.docx",
                    "policyText": res["policy"]["fullText"],
                    "policyHyperlinks": res["policy"]["hyperlinks"],
                })
                loaded = project_store.load(saved["id"])
                self.assertIn("示例推送 SDK", loaded["policyText"])
                self.assertEqual(len(loaded["policyHyperlinks"]), 2)
                listing = project_store.list_projects()
                self.assertNotIn("policyText", listing[0])
                self.assertNotIn("policyHyperlinks", listing[0])
            finally:
                project_store.DIR = old_dir


class TestSecondAuditBugfixRegressions(unittest.TestCase):
    def test_styled_sdk_directory_heading_does_not_poison_sdk_items(self):
        from privacy_compliance.policy import Section
        sec_body = (
            "1. 极光推送 SDK\n"
            "运营方：深圳市和讯华谷信息技术有限公司\n"
            "收集个人信息类型：设备型号、网络状态\n"
            "使用目的：消息推送\n"
            "隐私政策链接：https://www.jiguang.cn/license/privacy\n"
            "SDK名称：高德地图 SDK\n"
            "运营方：高德软件有限公司\n"
            "收集个人信息类型：网络状态\n"
            "隐私政策链接：https://lbs.amap.com/pages/privacy\n"
        )
        p = Policy(
            full_text="四、第三方 SDK 目录\n" + sec_body,
            sections=[Section("四、第三方 SDK 目录", sec_body)],
            headings=["四、第三方 SDK 目录"],
            has_heading_styles=True,
        )
        items = links_mod.extract_policy_links(p)
        by_url = {x["url"]: x for x in items}
        jg = by_url["https://www.jiguang.cn/license/privacy"]
        gd = by_url["https://lbs.amap.com/pages/privacy"]
        self.assertEqual(jg["role"], "sdk_policy")
        self.assertEqual(jg["subject"], "极光推送 SDK")
        self.assertEqual(gd["role"], "sdk_policy")
        self.assertEqual(gd["subject"], "高德地图 SDK")
        analyzed = links_mod._analyze_remote_content({
            "status": "ok_policy", "isHttps": True, "httpStatus": 200, "reachable": True,
            "title": "高德隐私政策", "text": "本 SDK 会收集您的地理位置信息与 IMEI。",
        }, gd)
        self.assertIn("地理位置", analyzed["undisclosedHints"])
        self.assertIn("IMEI/设备唯一标识", analyzed["undisclosedHints"])

    def test_multicolumn_category_table_picks_sdk_name(self):
        row = "消息推送类 | 极光推送 SDK | 深圳市和讯华谷 | 设备型号 | https://www.jiguang.cn/license/privacy"
        items = links_mod.extract_policy_links(_policy_from_text(row))
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["role"], "sdk_policy")
        self.assertEqual(items[0]["subject"], "极光推送 SDK")

    def test_word_split_run_complex_field_and_nested_table(self):
        import docx
        from docx.oxml import OxmlElement
        from docx.oxml.ns import qn

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "split_nested.docx")
            doc = docx.Document()
            doc.add_heading("四、第三方 SDK 列表", level=1)
            p = doc.add_paragraph()
            for kind, val in [
                ("fldChar", "begin"),
                ("instrText", ' HYPERLINK "'),
                ("instrText", "https://www.jiguang.cn/license/privacy"),
                ("instrText", '" '),
                ("fldChar", "separate"),
                ("t", "极光推送隐私政策"),
                ("fldChar", "end"),
            ]:
                r = OxmlElement("w:r")
                if kind == "fldChar":
                    fc = OxmlElement("w:fldChar")
                    fc.set(qn("w:fldCharType"), val)
                    r.append(fc)
                else:
                    el = OxmlElement("w:" + kind)
                    el.text = val
                    r.append(el)
                p._element.append(r)

            outer = doc.add_table(rows=1, cols=1)
            inner = outer.cell(0, 0).add_table(rows=1, cols=2)
            inner.cell(0, 0).text = "嵌套表格 SDK"
            ip = inner.cell(0, 1).paragraphs[0]
            fld = OxmlElement("w:fldSimple")
            fld.set(qn("w:instr"), ' HYPERLINK "https://nested.example.com/privacy" ')
            fr = OxmlElement("w:r")
            ft = OxmlElement("w:t")
            ft.text = "查看"
            fr.append(ft)
            fld.append(fr)
            ip._element.append(fld)
            doc.save(path)

            pol = load_policy(path)
            by_url = {h["url"]: h for h in pol.hyperlinks}
            self.assertIn("https://www.jiguang.cn/license/privacy", by_url)
            self.assertEqual(by_url["https://www.jiguang.cn/license/privacy"]["text"], "极光推送隐私政策")
            self.assertIn("https://nested.example.com/privacy", by_url)
            self.assertEqual(by_url["https://nested.example.com/privacy"]["heading"], "四、第三方 SDK 列表")

    def test_non_ascii_path_url_normalized_for_probe_and_fetch(self):
        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write("<html><head><title>隐私政策</title></head><body>个人信息收集与第三方SDK说明</body></html>".encode("utf-8"))

            def log_message(self, *args):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/第三方SDK清单.html"
            with mock.patch.object(fetch_mod, "_is_public", return_value=True):
                res = fetch_mod.probe_url(url, timeout=3)
                ft = fetch_mod.fetch_text(url, timeout=3)
            self.assertEqual(res["status"], "ok_policy")
            self.assertEqual(res["title"], "隐私政策")
            self.assertTrue(ft["ok"])
            self.assertIn("个人信息收集", ft["text"])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_artifact_ai_probes_hyperlinks_and_sdk_text(self):
        probed = []

        def _fake_probe(url, timeout=8):
            probed.append(url)
            return {
                "url": url, "finalUrl": url, "isHttps": True, "httpStatus": 200,
                "reachable": True, "status": "ok_policy", "statusLabel": "可访问（政策/声明）",
                "title": "隐私声明", "chars": 30, "text": "隐私政策说明：收集网络状态。", "error": "",
            }

        class _FakePkgClient:
            def chat(self, messages, **kwargs):
                return json.dumps({"items": [{
                    "no": "5.1.3.3", "conclusion": "待核实",
                    "reason": "已核验外链，需抓包复核。", "evidence": "x", "advice": "抓包。", "confidence": 0.7,
                }]}, ensure_ascii=False)

        artifact = {
            "package": "com.example.demo",
            "versionName": "1.0",
            "size": 123,
            "platform": "android",
            "findings": [{"no": "5.1.3.3", "title": "第三方SDK", "suggested": "需实测", "evidence": ["x"]}],
        }
        with mock.patch.object(fetch_mod, "probe_url", side_effect=_fake_probe), \
             mock.patch.object(ai_judge_mod, "_client", return_value=_FakePkgClient()):
            res = privacy_cli.cmd_artifact_ai({
                "artifact": artifact,
                "platform": "android",
                "policy": "一、隐私政策\n详见链接。",
                "hyperlinks": [{"url": "https://docx-hl.example.com/privacy", "text": "示例SDK", "context": "示例SDK | https://docx-hl.example.com/privacy", "heading": "", "source": "docx-hyperlink"}],
                "sdkText": "友盟统计 SDK：https://umeng-hl.example.com/privacy",
                "probeLinks": True,
                "apiKey": "k",
            })
        self.assertTrue(res["ok"])
        self.assertIn("https://docx-hl.example.com/privacy", probed)
        self.assertIn("https://umeng-hl.example.com/privacy", probed)
        self.assertEqual(res["ai"]["links"]["counts"]["probed"], 2)

    def test_policy_summary_preserves_over_60_hyperlinks(self):
        p = _policy_from_text("隐私政策正文")
        p.hyperlinks = [
            {"url": f"https://sdk{i}.example.com/p", "text": f"SDK{i}", "context": "", "heading": "", "source": "docx-hyperlink"}
            for i in range(85)
        ]
        summary = privacy_cli._policy_summary(p)
        self.assertEqual(len(summary["hyperlinks"]), 85)


class TestThirdAuditFullRepoRegressions(unittest.TestCase):
    def test_sdk_parse_html_markdown_and_tsv_tables(self):
        from privacy_compliance import sdk as sdk_mod
        html = """
        <html><head><title>第三方SDK清单</title></head><body>
        <table>
          <tr><th>序号</th><th>SDK名称</th><th>所属公司</th><th>使用目的</th><th>收集信息</th></tr>
          <tr><td>1</td><td>极光推送 SDK</td><td>深圳市和讯华谷</td><td>消息推送</td><td>设备标识符</td></tr>
          <tr><td>2</td><td>高德定位</td><td>高德软件有限公司</td><td>位置服务</td><td>经纬度</td></tr>
        </table>
        </body></html>
        """
        text, _, _ = fetch_mod._parse_html(html, "text/html")
        parsed_html = sdk_mod.parse(text)
        self.assertEqual([x["name"] for x in parsed_html], ["极光推送 SDK", "高德定位"])

        md_table = (
            "| 分类 | SDK名称 | 用途 | 链接 |\n"
            "| --- | --- | --- | --- |\n"
            "| 消息推送类 | 极光推送 SDK | 消息推送 | https://www.jiguang.cn/license/privacy |\n"
            "| 崩溃监控类 | 腾讯 Bugly | 崩溃上报 | https://bugly.qq.com |\n"
        )
        parsed_md = sdk_mod.parse(md_table)
        self.assertEqual([x["name"] for x in parsed_md], ["极光推送 SDK", "腾讯 Bugly"])

        tsv = "序号\tSDK名称\t用途\n1\t友盟统计\t统计分析\n"
        parsed_tsv = sdk_mod.parse(tsv)
        self.assertEqual([x["name"] for x in parsed_tsv], ["友盟统计"])

        pol = _policy_from_text("本应用接入极光推送 SDK、高德定位与腾讯 Bugly。")
        cmp_res = sdk_mod.compare(pol, parsed_html)
        self.assertEqual(cmp_res["missing"], [])

    def test_docx_and_xlsx_export_sanitize_control_chars(self):
        from privacy_compliance.docx_writer import ReportBuilder
        from privacy_compliance.xlsx_writer import XlsxBuilder
        from privacy_compliance.model import NONCONFORM

        rules = engine_mod.load_rules("weixin")
        rules_by_no = {r.no: r for r in rules}
        findings = [
            Finding(
                no=r.no,
                conclusion=(NONCONFORM if i == 0 else CONFORM),
                process=("经核查，含有软回车\x0b换页符\x0c与空字节\x00的说明。" if i == 0 else "经核查，符合。"),
                advice=("建议补充\x0b说明\x0c。" if i == 0 else "无"),
                evidence=[],
            )
            for i, r in enumerate(rules)
        ]
        with tempfile.TemporaryDirectory() as tmp:
            dp = os.path.join(tmp, "out.docx")
            xp = os.path.join(tmp, "out.xlsx")
            ReportBuilder("weixin").build(dp, findings, rules_by_no, {"name": "测试\x0b产品"}, "测试\x0b产品")
            XlsxBuilder("weixin").build(xp, findings, rules_by_no, "测试\x0b产品", "测试产品", {"version": "1.0\x0c"})
            self.assertGreater(os.path.getsize(dp), 10000)
            self.assertGreater(os.path.getsize(xp), 1000)

    def test_projects_patch_clears_zombie_overrides(self):
        from privacy_compliance import projects as project_store
        old_dir = project_store.DIR
        with tempfile.TemporaryDirectory() as tmp:
            project_store.DIR = os.path.join(tmp, "projects")
            try:
                rec = project_store.save({"name": "P1", "platform": "weixin", "overrides": {"5.1.4.2": {"conclusion": "符合"}}})
                pid = rec["id"]
                # 同平台局部更新仍应合并
                project_store.patch(pid, {"overrides": {"5.2.4.1": {"process": "x"}}})
                self.assertEqual(set(project_store.load(pid)["overrides"].keys()), {"5.1.4.2", "5.2.4.1"})
                # 显式 replaceOverrides 整表替换
                project_store.patch(pid, {"overrides": {"5.2.4.1": {"process": "y"}}, "replaceOverrides": True})
                self.assertEqual(set(project_store.load(pid)["overrides"].keys()), {"5.2.4.1"})
                # 切换平台 + 空 overrides 清零旧覆盖项
                project_store.patch(pid, {"platform": "android", "overrides": {}})
                reloaded = project_store.load(pid)
                self.assertEqual(reloaded["platform"], "android")
                self.assertEqual(reloaded["overrides"], {})
            finally:
                project_store.DIR = old_dir

    def test_vendor_homepage_deprioritized_and_amp_unescaped(self):
        rows = ["四、第三方 SDK 清单"]
        for i in range(1, 16):
            rows.append(f"SDK{i} | 消息推送 | 官网：https://sdk{i}.example.com | 隐私政策：https://sdk{i}.example.com/privacy?a=1&amp;b=2")
        p = _policy_from_text("\n".join(rows))
        cands = links_mod.extract_policy_links(p)
        top20 = cands[:20]
        privacy_covered = [x for x in top20 if x["role"] == "sdk_policy"]
        self.assertEqual(len(privacy_covered), 15)
        self.assertTrue(all("a=1&b=2" in x["url"] for x in privacy_covered))
        homes = [x for x in cands if x["role"] == "vendor_home"]
        self.assertEqual(len(homes), 15)

    def test_webui_server_rejects_cross_site_and_dns_rebinding(self):
        import urllib.error
        import urllib.request
        from webui import server as web_server

        srv = web_server.ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{srv.server_port}"
        try:
            with urllib.request.urlopen(base + "/api/health", timeout=5) as r:
                self.assertEqual(r.status, 200)
            for headers in (
                {"Origin": "https://evil.example"},
                {"Sec-Fetch-Site": "cross-site"},
                {"Host": f"evil.rebind.test:{srv.server_port}"},
            ):
                req = urllib.request.Request(base + "/api/health", headers=headers)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req, timeout=5)
                self.assertEqual(ctx.exception.code, 403)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_scan_sensitive_detects_secret_patterns(self):
        import scan_sensitive as ss
        fake_key = "sk-" + ("A" * 24)
        hits = []
        ss.scan_text("apiKey=" + fake_key, "sample.txt", hits)
        self.assertTrue(any(name == "api-key(sk-*)" for _, name in hits))

    def test_policy_scan_trims_js_quotes_and_commas(self):
        from beta_package_analysis.policy_scan import scan_bytes
        js = b"const cfg = { privacyUrl: 'https://app.example.com/privacy', api: 'https://api.example.com/v1' };"
        self.assertEqual(scan_bytes(js)["urls"], ["https://app.example.com/privacy"])

    def test_cmd_upload_cleans_temp_and_trailing_dot_fqdn(self):
        self.assertEqual(
            fetch_mod._normalize_http_url("https://example.com./privacy"),
            "https://example.com/privacy",
        )
        before = set(os.listdir(privacy_cli.UPLOAD_DIR)) if os.path.isdir(privacy_cli.UPLOAD_DIR) else set()
        b64 = base64.b64encode("一、引言\n示例隐私政策正文。".encode("utf-8")).decode("ascii")
        res = privacy_cli.cmd_upload({"fileName": "clean_test.txt", "fileBase64": b64})
        after = set(os.listdir(privacy_cli.UPLOAD_DIR)) if os.path.isdir(privacy_cli.UPLOAD_DIR) else set()
        self.assertTrue(res["ok"])
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
