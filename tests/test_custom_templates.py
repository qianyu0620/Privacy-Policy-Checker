# -*- coding: utf-8 -*-
"""自定义模板与检测项管理综合回归测试（全隔离临时目录，不触碰真实用户目录）。"""
from __future__ import annotations

import base64
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import docx
from openpyxl import Workbook, load_workbook

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import privacy_cli  # noqa: E402
from privacy_compliance import custom_templates as ct  # noqa: E402
from privacy_compliance import engine as engine_mod  # noqa: E402
from privacy_compliance import projects as project_store  # noqa: E402


def _make_custom_docx_bytes(product_placeholder="XXX 定制平台", include_items=True) -> bytes:
    d = docx.Document()
    d.add_paragraph(product_placeholder)
    d.add_heading("检测概述", level=1)
    d.add_paragraph("本次对 {{检测对象}} 进行检测，共发现 {{不符合数}} 个不符合项（总计 {{检测项总数}} 项）。")
    d.add_heading("检测详情", level=1)
    if include_items:
        d.add_heading("6.1定制规范章节", level=3)
        d.add_heading("6.1.1数据安全条款", level=4)
        p = d.add_heading("6.1.1.1 隐私政策未说明企业自定义水印规则（符合）（问题项）", level=5)
        _ = p
        t = d.add_table(rows=5, cols=2)
        for idx, (k, v) in enumerate([
            ("要求", "需明确说明自定义水印数据的留存期限"),
            ("分类", "数据安全"),
            ("标准规范", "企业内部规范 Q/DEMO-2026 第 4.2 条"),
            ("测试过程", ""),
            ("整改建议", "补充水印规则说明"),
        ]):
            t.rows[idx].cells[0].text = k
            t.rows[idx].cells[1].text = v

        d.add_heading("5.1.1.1 服务号隐私政策无收集使用个人信息规则（符合）（问题项）", level=5)
        t2 = d.add_table(rows=5, cols=2)
        for idx, (k, v) in enumerate([
            ("要求", "沿用基础要求并检查收集使用规则"),
            ("分类", "收集使用规则"),
            ("标准规范", "《个人信息保护法》第十七条"),
            ("测试过程", ""),
            ("整改建议", ""),
        ]):
            t2.rows[idx].cells[0].text = k
            t2.rows[idx].cells[1].text = v
    buf = io.BytesIO()
    d.save(buf)
    return buf.getvalue()


def _make_custom_xlsx_bytes(headers=None) -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.title = "Sheet1"
    ws.append(["汇总标题"])
    ws.append(headers or ["序号", "检测对象", "应用类型", "编号", "检测内容", "检测要求", "检测标准规范", "检测结果", "优先级", "问题描述", "整改建议"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


def _make_import_xlsx_bytes() -> bytes:
    wb = Workbook()
    ws = wb.active
    ws.append(["编号", "检测项", "章节", "子组", "检测要求", "检测标准规范", "优先级", "关键词", "判定模式"])
    ws.append(["6.2.1", "未披露AI模型训练用途", "6.2人工智能", "6.2.1模型合规", "应明示是否将用户输入用于模型训练", "内部AI规范 2.1", "问题项", "模型训练, 算法优化", "policy"])
    ws.append(["5.1.1.1", "服务号隐私政策无收集使用个人信息规则", "5.1收集使用规则", "5.1.1规则公开", "需载明收集规则", "个保法 17 条", "问题项", "", "policy"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


class TestCustomTemplates(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pc_ctpl_")
        self.old_state = os.environ.get("PRIVACY_STATE_DIR")
        self.old_tpl = os.environ.get("PRIVACY_TEMPLATE_DIR")
        self.old_proj_dir = project_store.DIR
        os.environ["PRIVACY_STATE_DIR"] = self.tmp.name
        os.environ.pop("PRIVACY_TEMPLATE_DIR", None)
        project_store.DIR = os.path.join(self.tmp.name, "projects")
        engine_mod.clear_rules_cache()

    def tearDown(self):
        engine_mod.clear_rules_cache()
        project_store.DIR = self.old_proj_dir
        if self.old_state is None:
            os.environ.pop("PRIVACY_STATE_DIR", None)
        else:
            os.environ["PRIVACY_STATE_DIR"] = self.old_state
        if self.old_tpl is None:
            os.environ.pop("PRIVACY_TEMPLATE_DIR", None)
        else:
            os.environ["PRIVACY_TEMPLATE_DIR"] = self.old_tpl
        self.tmp.cleanup()

    def test_crud_validation_and_traversal_guards(self):
        # 拒绝非法 ID / 路径穿越
        for bad_id in ("../etc", "ctpl_../../x", "badid", ""):
            if bad_id:
                self.assertIsNone(ct.get_template(bad_id))
                self.assertFalse(ct.delete_template(bad_id))
        with self.assertRaises(ValueError):
            ct.upload_template_file("../evil", "docx", "a.docx", b"xx")

        # 克隆内置 weixin
        tpl = ct.save_template({"name": "金融合规定制版", "basePlatform": "weixin", "initFrom": "builtin"})
        tid = tpl["id"]
        self.assertTrue(tid.startswith("ctpl_"))
        self.assertEqual(tpl["itemCount"], 97)
        self.assertEqual(tpl["enabledCount"], 97)

        # 重复启用编号被拒绝
        dup_items = list(tpl["items"][:2])
        dup_items[1] = dict(dup_items[1], no=dup_items[0]["no"])
        with self.assertRaises(ValueError):
            ct.save_template({"id": tid, "items": dup_items})

        # 更新名称 + 停用部分项 + 新增自定义项
        new_items = list(tpl["items"][:10])
        new_items[0] = dict(new_items[0], title="自定义首项标题", checks=[{"type": "kw_any", "keywords": ["独家暗号词"], "hint": "未包含独家暗号词"}])
        new_items[1] = dict(new_items[1], enabled=False)
        new_items.append({
            "no": "6.1.1",
            "title": "未声明量子加密存储条款",
            "section": "6.1自定义章节",
            "group": "6.1.1自定义分组",
            "requirement": "须明确披露量子加密措施",
            "standard": "企业规范 V3.0",
            "priority": "建议项",
            "category": "隐私政策文本",
            "source": "政策文本",
            "mode": "policy",
            "checks": [{"type": "kw_any", "keywords": ["量子加密"], "hint": "未提及量子加密"}],
            "advice": "请补充量子加密说明。",
            "enabled": True,
        })
        updated = ct.save_template({"id": tid, "name": "金融合规定制版 v2", "items": new_items})
        self.assertEqual(updated["name"], "金融合规定制版 v2")
        self.assertEqual(updated["itemCount"], 11)
        self.assertEqual(updated["enabledCount"], 10)

        # 列表不含完整 items 数组
        listed = ct.list_templates()
        self.assertEqual(len(listed), 1)
        self.assertNotIn("items", listed[0])
        self.assertEqual(listed[0]["enabledCount"], 10)

        # 删除
        self.assertTrue(ct.delete_template(tid))
        self.assertIsNone(ct.get_template(tid))
        self.assertEqual(ct.list_templates(), [])

    def test_analyze_and_adaptive_export_added_deleted_reordered_items(self):
        tpl = ct.save_template({
            "name": "缩减扩充混合模板",
            "basePlatform": "weixin",
            "initFrom": "builtin",
            "profileOverrides": {"appType": "内部定制渠道", "overviewSuffix": "定制渠道"},
        })
        tid = tpl["id"]

        # 保留 12 项 + 删除 85 项 + 新增 5.1.1.99 和 6.1.1（共 14 项），并把 6.1.1 放到开头验证重排
        kept = list(tpl["items"][:12])
        kept[0] = dict(
            kept[0],
            title="定制：隐私政策收集规则检测",
            requirement="自定义检测要求：需披露唯一标识XYZ",
            standard="自定义规范条款 A-1",
            checks=[{"type": "kw_any", "keywords": ["唯一标识XYZ"], "hint": "未披露唯一标识XYZ"}],
            advice="请在第一章补齐唯一标识XYZ说明。",
        )
        custom_a = {
            "no": "6.1.1",
            "title": "未说明内部审计日志保留周期",
            "section": "6.1审计要求",
            "group": "6.1.1日志规范",
            "requirement": "须写明日志保存不少于180天",
            "standard": "内部标准 6.1",
            "priority": "问题项",
            "category": "其他要求",
            "source": "政策文本",
            "mode": "policy",
            "checks": [{"type": "kw_any", "keywords": ["180天"], "hint": "未声明180天日志留存"}],
            "advice": "补齐180天留存说明。",
            "enabled": True,
        }
        custom_b = {
            "no": "5.1.1.99",
            "title": "自定义补充检测项（已命中）",
            "section": "5.1收集使用规则",
            "group": "5.1.1未公开个人信息收集使用规则",
            "requirement": "政策须包含定制声明",
            "standard": "补充标准 1.0",
            "priority": "建议项",
            "category": "隐私政策文本",
            "source": "政策文本",
            "mode": "policy",
            "checks": [{"type": "kw_any", "keywords": ["定制合规声明"], "hint": "未含定制合规声明"}],
            "enabled": True,
        }
        items = [custom_a] + kept + [custom_b]
        ct.save_template({"id": tid, "items": items})

        # 1) 分析走自定义规则与缓存
        pol_text = "本隐私政策包含唯一标识XYZ以及定制合规声明，但不含其他内容。"
        res = privacy_cli.cmd_analyze({
            "platform": "weixin",
            "templateId": tid,
            "text": pol_text,
            "useAi": False,
        })
        self.assertTrue(res["ok"])
        self.assertEqual(res["templateId"], tid)
        self.assertEqual(res["templateName"], "缩减扩充混合模板")
        self.assertEqual(len(res["rows"]), 14)
        rows_by_no = {r["no"]: r for r in res["rows"]}
        self.assertEqual(rows_by_no["5.1.1.1"]["conclusion"], "符合")
        self.assertEqual(rows_by_no["5.1.1.1"]["title"], "定制：隐私政策收集规则检测")
        self.assertEqual(rows_by_no["5.1.1.99"]["conclusion"], "符合")
        self.assertEqual(rows_by_no["6.1.1"]["conclusion"], "不符合")

        # 2) 热更新检测项后缓存自动失效
        items[0] = dict(items[0], checks=[{"type": "kw_any", "keywords": ["定制合规声明"], "hint": "缺少声明"}])
        ct.save_template({"id": tid, "items": items})
        res2 = privacy_cli.cmd_analyze({
            "platform": "weixin",
            "templateId": tid,
            "text": pol_text,
            "useAi": False,
        })
        self.assertEqual({r["no"]: r for r in res2["rows"]}["6.1.1"]["conclusion"], "符合")

        # 改回让 6.1.1 不符合以便验证汇总表与 Word 报告导出
        items[0] = dict(items[0], checks=[{"type": "kw_any", "keywords": ["180天"], "hint": "未声明180天日志留存"}])
        ct.save_template({"id": tid, "items": items})
        res3 = privacy_cli.cmd_analyze({
            "platform": "weixin",
            "templateId": tid,
            "text": pol_text,
            "useAi": False,
        })

        # 3) reviewOnly + full docx/xlsx export
        rev = privacy_cli.cmd_export({
            "reviewOnly": True,
            "platform": "weixin",
            "templateId": tid,
            "rows": res3["rows"],
        })
        self.assertTrue(rev["ok"])

        out_dir = os.path.join(self.tmp.name, "out")
        exp = privacy_cli.cmd_export({
            "platform": "weixin",
            "templateId": tid,
            "productName": "定制演示产品",
            "appName": "定制演示产品",
            "outDir": out_dir,
            "info": {"name": "定制演示产品", "type": "内部系统"},
            "rows": res3["rows"],
        })
        self.assertTrue(exp["ok"])
        docx_path = exp["docx"]["path"]
        xlsx_path = exp["xlsx"]["path"]
        self.assertTrue(os.path.isfile(docx_path))
        self.assertTrue(os.path.isfile(xlsx_path))

        # 校验 Word 可正常重开，含 6.1.1 / 5.1.1.99 / 自定义标题与要求
        out_doc = docx.Document(docx_path)
        all_txt = "\n".join(p.text for p in out_doc.paragraphs)
        tbl_txt = "\n".join(c.text for tbl in out_doc.tables for r in tbl.rows for c in r.cells)
        self.assertIn("6.1.1", all_txt)
        self.assertIn("5.1.1.99", all_txt)
        self.assertIn("定制：隐私政策收集规则检测", all_txt)
        self.assertIn("自定义检测要求：需披露唯一标识XYZ", tbl_txt)
        self.assertIn("自定义规范条款 A-1", tbl_txt)
        self.assertIn("定制渠道", all_txt)

        # 校验 Excel 含定制应用类型与 6.1.1 不符合行
        wb = load_workbook(xlsx_path)
        ws = wb["Sheet1"]
        sheet_vals = [str(ws.cell(r, c).value or "") for r in range(1, ws.max_row + 1) for c in range(1, ws.max_column + 1)]
        joined_xlsx = " | ".join(sheet_vals)
        self.assertIn("内部定制渠道", joined_xlsx)
        self.assertIn("6.1.1", joined_xlsx)

    def test_upload_custom_docx_xlsx_and_import_items(self):
        tpl = ct.save_template({"name": "上传自定义文件测试", "basePlatform": "weixin", "initFrom": "empty"})
        tid = tpl["id"]

        # 上传自定义 Word 并同步提取检测项（验证从内置继承 5.1.1.1 判据）
        raw_docx = _make_custom_docx_bytes(include_items=True)
        up_d = privacy_cli.cmd_template_upload_file({
            "id": tid,
            "kind": "docx",
            "fileName": "my_report.docx",
            "fileBase64": base64.b64encode(raw_docx).decode("ascii"),
            "syncItems": True,
            "mergeRules": True,
        })
        self.assertTrue(up_d["ok"])
        self.assertTrue(up_d["template"]["hasCustomDocx"])
        self.assertEqual(up_d["importStats"]["total"], 2)
        self.assertGreaterEqual(up_d["importStats"]["inheritedRules"], 1)

        # 上传自定义 Excel 模板（含别名列「编号」「检测内容」）
        raw_xlsx = _make_custom_xlsx_bytes()
        up_x = privacy_cli.cmd_template_upload_file({
            "id": tid,
            "kind": "xlsx",
            "fileName": "my_summary.xlsx",
            "fileBase64": base64.b64encode(raw_xlsx).decode("ascii"),
        })
        self.assertTrue(up_x["ok"])
        self.assertTrue(up_x["template"]["hasCustomXlsx"])

        # 运行分析 + 使用自定义 docx/xlsx 导出（验证占位符替换与别名单列填充）
        res = privacy_cli.cmd_analyze({
            "platform": "weixin",
            "templateId": tid,
            "text": "仅一段示例文字。",
            "useAi": False,
        })
        self.assertTrue(res["ok"])
        exp = privacy_cli.cmd_export({
            "platform": "weixin",
            "templateId": tid,
            "productName": "水印演示App",
            "outDir": os.path.join(self.tmp.name, "out2"),
            "rows": res["rows"],
        })
        self.assertTrue(exp["ok"])
        out_doc = docx.Document(exp["docx"]["path"])
        doc_txt = "\n".join(p.text for p in out_doc.paragraphs)
        self.assertIn("水印演示App", doc_txt)
        self.assertNotIn("{{检测对象}}", doc_txt)

        wb = load_workbook(exp["xlsx"]["path"])
        ws = wb["Sheet1"]
        headers = [ws.cell(2, c).value for c in range(1, ws.max_column + 1)]
        no_col = headers.index("编号") + 1
        title_col = headers.index("检测内容") + 1
        exported_nos = [ws.cell(r, no_col).value for r in range(3, ws.max_row + 1)]
        exported_titles = [ws.cell(r, title_col).value for r in range(3, ws.max_row + 1)]
        self.assertIn("5.1.1.1", exported_nos)
        self.assertTrue(any("收集使用个人信息规则" in str(x) for x in exported_titles))

        # 恢复默认
        rst_d = privacy_cli.cmd_template_reset_file({"id": tid, "kind": "docx"})
        self.assertTrue(rst_d["ok"])
        self.assertFalse(rst_d["template"]["hasCustomDocx"])

        # 导入 Excel 检测项预览
        imp_xl = privacy_cli.cmd_template_upload_file({
            "id": tid,
            "kind": "items",
            "fileName": "items.xlsx",
            "fileBase64": base64.b64encode(_make_import_xlsx_bytes()).decode("ascii"),
            "previewOnly": True,
        })
        self.assertTrue(imp_xl["ok"])
        self.assertEqual(len(imp_xl["items"]), 2)
        self.assertEqual(imp_xl["items"][0]["no"], "6.2.1")
        self.assertEqual(imp_xl["items"][0]["checks"][0]["keywords"], ["模型训练", "算法优化"])

        # 导入 JSON 规则包预览
        raw_json = json.dumps({"items": imp_xl["items"]}, ensure_ascii=False).encode("utf-8")
        imp_js = privacy_cli.cmd_template_upload_file({
            "id": tid,
            "kind": "items",
            "fileName": "items.json",
            "fileBase64": base64.b64encode(raw_json).decode("ascii"),
            "previewOnly": True,
        })
        self.assertTrue(imp_js["ok"])
        self.assertEqual(len(imp_js["items"]), 2)

    def test_project_persistence_resets_overrides_on_template_change(self):
        saved = project_store.save({
            "name": "模板切换测试项目",
            "platform": "weixin",
            "templateId": "ctpl_aaaaaa1111",
            "policyText": "示例政策",
            "overrides": {"5.1.1.1": {"conclusion": "符合"}},
        })
        pid = saved["id"]
        listed = project_store.list_projects()
        self.assertEqual(listed[0]["templateId"], "ctpl_aaaaaa1111")

        # 切换到不同 templateId 且未传 overrides → 自动清空旧覆盖
        patched = project_store.patch(pid, {"templateId": "ctpl_bbbbbb2222"})
        self.assertEqual(patched["templateId"], "ctpl_bbbbbb2222")
        self.assertEqual(patched["overrides"], {})

    def test_custom_base_platform_crud_analyze_and_export(self):
        # 1) 创建自定义基座（如 Web 门户网站）
        base = ct.save_base({
            "name": "Web 门户网站",
            "shortLabel": "网站",
            "appType": "Web 门户",
            "platformWord": "网站",
            "overviewSuffix": "网站",
            "layoutStyle": "app",
            "defaultRulePlatform": "android",
            "infoHeading": "2.1 网站基本信息",
            "infoRows": [
                ["网站名称", "name"],
                ["类型", "type"],
                ["域名", "package_name"],
                ["主体", "cert_subject"],
            ],
            "policiesExtra": ["《企业Web隐私保护内部准则》"],
        })
        bid = base["id"]
        self.assertTrue(bid.startswith("base_"))
        self.assertEqual(ct.platform_label(bid), "Web 门户网站")

        # 2) 基于自定义基座创建自定义模板并添加检测项
        tpl = ct.save_template({
            "name": "门户网站合规检查模板",
            "basePlatform": bid,
            "initFrom": "empty",
            "items": [
                {
                    "no": "1.1.1",
                    "title": "网站是否说明 Cookie 政策",
                    "section": "1.1网站披露",
                    "group": "1.1.1基础告知",
                    "requirement": "须说明 Cookie 用途与关闭方式",
                    "standard": "企业Web规范 1.1",
                    "priority": "问题项",
                    "category": "隐私政策文本",
                    "source": "政策文本",
                    "mode": "policy",
                    "checks": [{"type": "kw_any", "keywords": ["Cookie"], "hint": "未说明Cookie"}],
                    "enabled": True,
                },
                {
                    "no": "1.1.2",
                    "title": "网站是否提供 ICP 备案号",
                    "section": "1.1网站披露",
                    "group": "1.1.1基础告知",
                    "requirement": "须披露 ICP 备案号",
                    "standard": "企业Web规范 1.2",
                    "priority": "建议项",
                    "category": "其他要求",
                    "source": "政策文本",
                    "mode": "policy",
                    "checks": [{"type": "kw_any", "keywords": ["ICP备"], "hint": "未披露ICP备案号"}],
                    "advice": "请在页脚补充ICP备案号。",
                    "enabled": True,
                },
            ],
        })
        tid = tpl["id"]
        self.assertEqual(tpl["basePlatformLabel"], "Web 门户网站")

        # 3) 使用自定义基座 + 自定义模板运行分析与报告导出
        res = privacy_cli.cmd_analyze({
            "platform": bid,
            "templateId": tid,
            "text": "本网站使用 Cookie 保存会话偏好，不含其他信息。",
            "useAi": False,
        })
        self.assertTrue(res["ok"])
        by_no = {r["no"]: r for r in res["rows"]}
        self.assertEqual(by_no["1.1.1"]["conclusion"], "符合")
        self.assertEqual(by_no["1.1.2"]["conclusion"], "不符合")

        exp = privacy_cli.cmd_export({
            "platform": bid,
            "templateId": tid,
            "productName": "示例门户网站",
            "outDir": os.path.join(self.tmp.name, "out_base"),
            "info": {"name": "示例门户网站", "type": "门户", "package_name": "portal.example.com", "cert_subject": "示例公司"},
            "rows": res["rows"],
        })
        self.assertTrue(exp["ok"])
        out_doc = docx.Document(exp["docx"]["path"])
        all_txt = "\n".join(p.text for p in out_doc.paragraphs)
        tbl_txt = "\n".join(c.text for tbl in out_doc.tables for r in tbl.rows for c in r.cells)
        self.assertIn("2.1 网站基本信息", all_txt)
        self.assertIn("《企业Web隐私保护内部准则》", all_txt)
        self.assertIn("域名", tbl_txt)
        self.assertIn("portal.example.com", tbl_txt)
        self.assertIn("1.1.2", all_txt)

        wb = load_workbook(exp["xlsx"]["path"])
        ws = wb["Sheet1"]
        joined_xlsx = " | ".join(
            str(ws.cell(r, c).value or "")
            for r in range(1, ws.max_row + 1)
            for c in range(1, ws.max_column + 1)
        )
        self.assertIn("Web 门户", joined_xlsx)
        self.assertIn("1.1.2", joined_xlsx)

        # 4) HTTP 路由 base-save / base-delete
        import webui.server as web_server
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            def _req(method, path, body=None):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Content-Type": "application/json"} if data is not None else {}
                r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=headers, method=method)
                with urllib.request.urlopen(r, timeout=10) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))

            st, created = _req("POST", "/api/templates/base-save", {"name": "车机座舱应用", "layoutStyle": "app"})
            self.assertEqual(st, 200)
            b2 = created["base"]["id"]

            st, listed = _req("GET", "/api/templates")
            self.assertEqual(st, 200)
            self.assertTrue(any(x["id"] == b2 for x in listed["bases"]))

            st, deleted = _req("POST", "/api/templates/base-delete", {"id": b2})
            self.assertEqual(st, 200)
            self.assertTrue(deleted["deleted"])
        finally:
            httpd.shutdown()
            httpd.server_close()

        # 5) 删除已引用基座后读取模板仍不报错
        self.assertTrue(ct.delete_base(bid))
        tpl_after = ct.get_template(tid)
        self.assertIsNotNone(tpl_after)
        self.assertEqual(tpl_after["basePlatformLabel"], "已删除自定义基座")

    def test_http_routes_end_to_end(self):
        import webui.server as web_server
        old_out = web_server.OUT_DIR
        web_server.OUT_DIR = os.path.join(self.tmp.name, "http_out")
        os.makedirs(web_server.OUT_DIR, exist_ok=True)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"
        try:
            def _req(method, path, body=None):
                data = json.dumps(body).encode("utf-8") if body is not None else None
                headers = {"Content-Type": "application/json"} if data is not None else {}
                r = urllib.request.Request(base + path, data=data, headers=headers, method=method)
                try:
                    with urllib.request.urlopen(r, timeout=10) as resp:
                        return resp.status, resp.read(), dict(resp.headers)
                except urllib.error.HTTPError as e:
                    return e.code, e.read(), dict(e.headers)

            st, body, _ = _req("GET", "/api/templates")
            self.assertEqual(st, 200)
            obj = json.loads(body.decode("utf-8"))
            self.assertTrue(obj["ok"])
            self.assertEqual(len(obj["builtins"]), 7)

            st, body, _ = _req("POST", "/api/templates/save", {
                "name": "HTTP 端到端模板",
                "basePlatform": "android",
                "initFrom": "empty",
            })
            self.assertEqual(st, 200)
            tid = json.loads(body.decode("utf-8"))["template"]["id"]

            st, body, hdrs = _req("GET", f"/api/templates/download?id={tid}&kind=json")
            self.assertEqual(st, 200)
            self.assertIn("application/json", hdrs.get("Content-Type", ""))
            self.assertEqual(json.loads(body.decode("utf-8"))["id"], tid)

            st, body, _ = _req("GET", f"/api/templates/download?id={tid}&kind=docx")
            self.assertEqual(st, 200)
            self.assertTrue(body.startswith(b"PK"))

            st, body, _ = _req("POST", "/api/templates/delete", {"id": tid})
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(body.decode("utf-8"))["deleted"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            web_server.OUT_DIR = old_out


if __name__ == "__main__":
    unittest.main()
