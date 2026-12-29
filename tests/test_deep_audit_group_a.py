# -*- coding: utf-8 -*-
"""Wave 1A (Group A) deep audit regression tests."""
import base64
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from docx import Document
from openpyxl import load_workbook

from privacy_compliance import (
    assist,
    dates,
    docx_writer,
    engine,
    enrich,
    fetch,
    final_review,
    images,
    lenient_rules,
    links,
    onsite,
    policy as policy_mod,
    redact,
    sdk,
    xlsx_writer,
)
from privacy_compliance.model import CONFORM, NONCONFORM, PENDING, NA, Finding

ROOT = Path(__file__).resolve().parents[1]


class TestGroupACatalogsAndEngine(unittest.TestCase):
    def test_5_1_1_1_and_5_1_1_2_do_not_require_no_third_party_sharing(self):
        compliant = policy_mod.Policy(
            full_text="本隐私政策说明我们如何收集、使用您的个人信息，以及收集使用的目的、方式和范围。我们依法与合作SDK共享必要信息。"
        )
        for plat in ("weixin", "gzghao", "zhifubao"):
            rule = next(r for r in engine.load_rules(plat) if r.no == "5.1.1.1")
            res = engine.eval_rule(rule, compliant, "strict")
            self.assertEqual(res.conclusion, CONFORM, f"{plat} 5.1.1.1 failed: {res.process}")
        for plat in ("app", "ios", "miniapp", "harmony"):
            rule = next(r for r in engine.load_rules(plat) if r.no == "5.1.1.2")
            res = engine.eval_rule(rule, compliant, "strict")
            self.assertEqual(res.conclusion, CONFORM, f"{plat} 5.1.1.2 failed: {res.process}")

    def test_items_restored_from_templates(self):
        for key in ("app", "ios", "miniapp", "harmony"):
            items = {it["no"]: it for it in engine.load_items(key)}
            self.assertNotIn("不合理免责", items["5.2.4.2"]["requirement"])
            self.assertIn("偷梁换柱", items["5.8.2.2"]["requirement"])
            self.assertIn("找得到", items["5.8.3.1"]["requirement"])
        for key in ("miniapp", "harmony"):
            items = {it["no"]: it for it in engine.load_items(key)}
            self.assertEqual(items["5.4.7.1"]["priority"], "问题项")
        ios_items = {it["no"]: it for it in engine.load_items("ios")}
        self.assertIn("iOS", ios_items["5.7.11.1"]["requirement"])
        zfb_items = {it["no"]: it for it in engine.load_items("zhifubao")}
        self.assertNotIn("支付宝相关服务管理规范", zfb_items["5.4.2.1"]["standard"])
        self.assertIn("生活", zfb_items["5.4.2.1"]["standard"])
        gz_items = {it["no"]: it for it in engine.load_items("gzghao")}
        self.assertNotIn("服务号", gz_items["5.1.1.2"]["title"])
        self.assertIn("公众号", gz_items["5.1.1.2"]["title"])

    def test_app_overlays_not_cross_wired(self):
        for plat in ("app", "ios", "miniapp", "harmony"):
            rules = {r.no: r for r in engine.load_rules(plat)}
            self.assertIn("日历", "".join(rules["5.7.1.1"].topic))
            self.assertIn("应用", "".join(rules["5.7.2.1"].topic))
            self.assertIn("通话", "".join(rules["5.7.5.1"].topic))
            self.assertIn("双清单", "".join(rules["5.8.4.1"].topic))
            self.assertIn("开屏", "".join(rules["5.8.3.1"].topic))
            self.assertIn("出境", "".join(rules["5.1.2.6"].topic))
            self.assertIn("查询", "".join(rules["5.1.2.8"].topic))

    def test_onsite_and_assist_dispatch_by_title(self):
        g_cal = onsite.guide_for("5.7.1.1", "功能实测", "manual", title="日历信息专项检测")
        self.assertIn("日历", g_cal["where"] + "".join(g_cal["how"]))
        g_minors = onsite.guide_for("5.1.1.4", "政策文本", "policy", title="涉及处理不满14周岁未成年人个人信息时，未依照法规要求建立专门的个人信息处理规则")
        self.assertIn("未成年", g_minors["where"] + "".join(g_minors["how"]))
        hint_minors = assist._hint_for("5.1.1.3", title="涉及处理不满14周岁未成年人个人信息")
        self.assertIn("未成年", hint_minors)
        hint_cmp = assist._hint_for("5.8.4.1", title="未建立覆盖被评估APP的互联网信息服务投诉处理机制")
        self.assertIn("投诉", hint_cmp)
        self.assertEqual(
            assist._kind_for("5.2.5.2", assist.KIND_TEST, capture=False, title="未按照服务类型分别申请同意"),
            assist.KIND_TEST,
        )

    def test_engine_pair_rules_lenient_and_platform_validation(self):
        with self.assertRaises(ValueError):
            engine.load_rules("unknown_platform")
        with self.assertRaises(ValueError):
            engine.load_rules(None)  # type: ignore[arg-type]

        app_rules = engine.load_rules("app")
        self.assertEqual(engine._pair_by_title(app_rules, engine.PAIR_STD_TITLE), "5.3.1.8")
        self.assertEqual(engine._pair_by_title(app_rules, engine.PAIR_NONSTD_TITLE), "5.3.1.9")

        # Never overwrite manual override in apply_pair_rules
        fa = Finding(no="5.3.1.8", conclusion=CONFORM, auto=True)
        fb = Finding(no="5.3.1.9", conclusion=NONCONFORM, auto=False, process="人工判定")
        engine.apply_pair_rules([fa, fb], service_type="standard", rules=app_rules)
        self.assertEqual(fb.conclusion, NONCONFORM)

        # lenient_rule_nos includes equivalents & date rules
        nos = set(engine.lenient_rule_nos("weixin"))
        self.assertIn("5.1.2.2", nos)
        self.assertIn("5.1.2.3", nos)


class TestGroupAParsersAndHelpers(unittest.TestCase):
    def test_policy_fold_and_evidence_no_toc_hijack(self):
        self.assertEqual(policy_mod._fold("\u200e"), "")
        self.assertEqual(policy_mod._fold("\ufeff"), "")
        self.assertEqual(policy_mod._fold("ﬁ"), "fi")
        self.assertEqual(policy_mod._fold("\uffe3"), "\u0304")
        # Duplicate heading TOC + body
        text = "一、安全措施\n安全措施见下文。\n一、安全措施\n我们采用TLS加密传输和存储保护措施。\n二、联系我们\n邮箱：a@b.com。"
        p = policy_mod.Policy(
            full_text=text,
            headings=["一、安全措施", "二、联系我们"],
            sections=[
                policy_mod.Section("一、安全措施", "安全措施见下文。"),
                policy_mod.Section("一、安全措施", "我们采用TLS加密传输和存储保护措施。"),
                policy_mod.Section("二、联系我们", "邮箱：a@b.com。"),
            ],
        )
        ev = p.evidence(["TLS加密"], prefer_section=True)
        self.assertTrue(ev and "TLS加密" in ev[0])

    def test_dates_three_line_header_and_both_after(self):
        rule = next(r for r in engine.load_rules("weixin") if dates.is_date_rule(r))
        txt1 = "首次发布日期：2024年1月1日\n最近更新日期：2025年6月1日\n生效日期：2025年6月1日"
        f1 = dates.date_finding(rule, txt1, "strict")
        self.assertEqual(f1.conclusion, CONFORM, f1.process)
        self.assertIn("2025-06-01", f1.process)

        txt2 = "本政策发布及生效日期：2026-12-01"
        f2 = dates.date_finding(rule, txt2, "strict")
        self.assertEqual(f2.conclusion, CONFORM, f2.process)

        txt3 = "更新日期：2024-02-29 / 生效日期：2024-03-01"
        f3 = dates.date_finding(rule, txt3, "strict")
        self.assertEqual(f3.conclusion, CONFORM, f3.process)

    def test_sdk_parse_kv_and_apply_skips_manual(self):
        parsed = sdk.parse(
            "SDK名称：极光推送\n运营方：深圳市和讯华谷信息技术有限公司\n收集个人信息类型：设备标识\n隐私政策链接：https://www.jiguang.cn/license/privacy"
        )
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["name"], "极光推送")
        self.assertIn("设备标识", parsed[0]["desc"])

        rules = engine.load_rules("weixin")
        findings = [Finding(no=r.no, conclusion=CONFORM, advice="无", auto=True) for r in rules]
        manual_sdk = next(r for r in rules if getattr(r, "mode", "") == "manual" and sdk.is_sdk_rule(r))
        sdk.apply_sdk(findings, rules, policy_mod.Policy(full_text="无第三方"), [{"name": "不存在SDK"}])
        f_man = next(f for f in findings if f.no == manual_sdk.no)
        self.assertNotIn("【SDK 清单比对】", f_man.process)
        # Non-downgraded conform item must keep advice="无"
        for f in findings:
            if f.conclusion == CONFORM:
                self.assertEqual(f.advice, "无")

    def test_links_detect_categories_negation_and_clip(self):
        cats = links._detect_categories("我们不收集IMEI，仅收集OAID和位置信息（通讯录除外）。")
        self.assertNotIn("IMEI/设备唯一标识", cats)
        self.assertIn("OAID/广告标识", cats)
        self.assertIn("地理位置", cats)
        self.assertNotIn("通讯录/通话/短信", cats)
        clipped = links._clip_sentence("这是一段很长的测试文本。" * 10, 20)
        self.assertLessEqual(len(clipped), 20)

    def test_fetch_blocks_cgnat_and_embedded_ipv6(self):
        self.assertFalse(fetch._is_public_ip(fetch.ipaddress.ip_address("100.64.0.1")))
        self.assertFalse(fetch._is_public_ip(fetch.ipaddress.ip_address("100.100.100.200")))
        self.assertFalse(fetch._is_public_ip(fetch.ipaddress.ip_address("::ffff:127.0.0.1")))
        self.assertFalse(fetch._is_public_ip(fetch.ipaddress.ip_address("64:ff9b::10.0.0.1")))
        self.assertTrue(fetch._is_public_ip(fetch.ipaddress.ip_address("8.8.8.8")))
        self.assertTrue(fetch._is_binary_bytes(b"\x89PNG\r\n\x1a\n1234", "text/plain"))
        self.assertTrue(fetch._is_pdf_bytes(b"%PDF-1.7", "application/octet-stream"))

    def test_lenient_redact_enrich_images_final_review(self):
        rule = next(r for r in engine.load_rules("weixin") if r.title == "未声明个人信息安全保护措施和能力")
        self.assertEqual(
            engine.eval_rule(rule, policy_mod.Policy(full_text="我们通过不加密的方式传输数据。"), "lenient").conclusion,
            NONCONFORM,
        )
        # Redact tidy must not eat intervening text
        out = redact._DEFAULT._scrub_names("甲〈菜单名〉乙，点击〈页面名〉丙")
        self.assertIn("乙，点击", out)
        # Enrich keeps 未成年
        self.assertEqual(enrich._positive("未成年人规则缺失"), "未成年人规则缺失")
        # Images whitespace stripping & falsy non-list rejection
        png_1x1 = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        )
        b64_ws = base64.b64encode(png_1x1).decode()
        b64_ws = b64_ws[:10] + "\n " + b64_ws[10:]
        decoded = images.decode_image("data:image/png;base64," + b64_ws)
        self.assertEqual(decoded, png_1x1)
        with self.assertRaises(ValueError):
            images.validate_images([{"processImages": ""}])
        # Final review preserves URL ? and strips empty segments
        ex = final_review._excerpt("。。。详情见 https://example.com/a?x=1&y=2 报错。")
        self.assertIn("https://example.com/a?x=1&y=2", ex)


class TestGroupAOfficeExport(unittest.TestCase):
    def test_docx_and_xlsx_export_app_and_zhifubao(self):
        with tempfile.TemporaryDirectory() as td:
            # 1) zhifubao dedup policies_extra + no platform rewrite in standard/process
            zfb_rules = engine.load_rules("zhifubao")
            zfb_by_no = {r.no: r for r in zfb_rules}
            zfb_findings = [
                Finding(no=r.no, conclusion=CONFORM if i % 5 else NONCONFORM, process="服务号测试记录", advice="")
                for i, r in enumerate(zfb_rules)
            ]
            out_zfb = os.path.join(td, "zfb.docx")
            docx_writer.ReportBuilder("zhifubao").build(
                out_zfb, zfb_findings, zfb_by_no, {"name": "检测信息"}, product_name="检测信息"
            )
            doc_z = Document(out_zfb)
            norm_list = []
            for p in doc_z.paragraphs:
                if "支付宝" in p.text and "生活" in p.text and "服务管理规范" in p.text:
                    norm_list.append(p.text.strip())
            self.assertEqual(len(norm_list), 1, f"Duplicate policy entries: {norm_list}")

            # 2) app 3.1 table sync + mobile portrait image scaling + xlsx formula guard/widths
            app_rules = engine.load_rules("app")
            app_by_no = {r.no: r for r in app_rules}
            # 100x400 portrait PNG
            from PIL import Image
            buf = io.BytesIO()
            Image.new("RGB", (100, 400), color=(255, 0, 0)).save(buf, format="PNG")
            img_url = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
            app_findings = [
                Finding(
                    no=r.no,
                    conclusion=NONCONFORM if r.no == "5.1.1.1" else CONFORM,
                    process="=SUM(1,2)" if r.no == "5.1.1.1" else "正常",
                    advice=" +malicious" if r.no == "5.1.1.1" else "无",
                    processImages=[img_url] if r.no == "5.1.1.1" else None,
                )
                for r in app_rules
            ]
            out_app_docx = os.path.join(td, "app.docx")
            docx_writer.ReportBuilder("android").build(
                out_app_docx, app_findings, app_by_no, {"name": "示例App", "version": "1.0"}, product_name="示例App"
            )
            doc_a = Document(out_app_docx)
            scope_tbl = next(t for t in doc_a.tables if "评估类" in [c.text.strip() for c in t.rows[0].cells])
            self.assertEqual(scope_tbl.rows[2].cells[3].text.strip(), "38")
            self.assertEqual(scope_tbl.rows[8].cells[3].text.strip(), "27")

            out_app_xlsx = os.path.join(td, "app.xlsx")
            xlsx_writer.XlsxBuilder("android").build(
                out_app_xlsx, app_findings, app_by_no, "=EvilProduct", info={"version": "1.0"}
            )
            wb = load_workbook(out_app_xlsx)
            ws = wb["Sheet1"]
            self.assertEqual(ws["A1"].data_type, "s")
            self.assertTrue(ws["A1"].quotePrefix)
            headers = {str(ws.cell(2, c).value).strip(): c for c in range(1, ws.max_column + 1)}
            proc_cell = ws.cell(3, headers["问题描述"])
            adv_cell = ws.cell(3, headers["整改建议"])
            self.assertTrue(proc_cell.quotePrefix)
            self.assertTrue(adv_cell.quotePrefix)
            from openpyxl.utils import get_column_letter
            self.assertGreaterEqual(ws.column_dimensions[get_column_letter(headers["整改建议"])].width, 60)

    def test_template_paths_respects_env_override(self):
        with patch.dict(os.environ, {"PRIVACY_TEMPLATE_DOCX": "/tmp/custom.docx", "PRIVACY_TEMPLATE_XLSX": "/tmp/custom.xlsx"}):
            dp, xp = docx_writer.template_paths("weixin")
            self.assertEqual(dp, "/tmp/custom.docx")
            self.assertEqual(xp, "/tmp/custom.xlsx")


if __name__ == "__main__":
    unittest.main()
