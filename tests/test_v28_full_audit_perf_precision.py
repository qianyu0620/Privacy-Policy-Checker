# -*- coding: utf-8 -*-
"""v2.8 全项目深度审计、提速等价性、高精度识别与原生调用佐证回归测试。"""
from __future__ import annotations

import glob
import io
import json
import os
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import api, axml, dex, dex_graph, endpoints, hap, judge, macho
from privacy_compliance import docx_writer, engine, fetch, images, policy, sdk, xlsx_writer
from scripts import privacy_cli
from tests.beta.test_domestic_sdk_features import _build_custom_dex, _build_minimal_axml, _build_thin_macho64


class TestV28FullAuditPerfPrecision(unittest.TestCase):
    def test_provider_read_write_permission_protection(self):
        # 仅设 readPermission 与 writePermission 的导出 provider 不应被误报完全无权限保护
        pkg_both = {
            "format": "apk",
            "components": [{
                "kind": "provider",
                "name": "com.demo.SafeProvider",
                "exported": True,
                "permission": "",
                "readPermission": "com.demo.READ",
                "writePermission": "com.demo.WRITE",
            }],
        }
        ev_both = judge._android_evidence(pkg_both)
        self.assertFalse(any(e.get("source") in ("manifest.exported", "manifest.exported.partial") for e in ev_both))

        # 仅单向设置 readPermission 时应精准提示缺写权限
        pkg_partial = {
            "format": "apk",
            "components": [{
                "kind": "provider",
                "name": "com.demo.ReadOnlyProvider",
                "exported": True,
                "permission": "",
                "readPermission": "com.demo.READ",
            }],
        }
        ev_partial = judge._android_evidence(pkg_partial)
        self.assertTrue(any(e.get("source") == "manifest.exported.partial" and "缺写权限" in e["evidence"] for e in ev_partial))

    def test_axml_string_pool_oversized_count_rejected(self):
        # 构造 count=3_000_000 的畸形 StringPool，应在分配偏移列表前立即拒绝
        hdr = struct.pack("<HHIIIII", 0x0001, 28, 32, 3_000_000, 0, 0, 28) + b"\x00\x00\x00\x00"
        with self.assertRaises(axml.AxmlError):
            axml._StringPool(hdr, 0)

    def test_ios_embedded_framework_does_not_mask_missing_main_gate(self):
        # 主二进制引用 AMapLocationManager 但未调用 updatePrivacyShow/Agree
        main_bin = _build_thin_macho64(
            objc_classes=["AMapLocationManager"],
            objc_methods=["startUpdatingLocation"],
        )
        # 内嵌动态框架自身包含 updatePrivacyShow/Agree 方法名定义
        fw_bin = _build_thin_macho64(
            objc_classes=["AMapLocationManager"],
            objc_methods=["updatePrivacyShow:privacyInfo:", "updatePrivacyAgree:"],
        )
        info = plistlib.dumps({
            "CFBundleIdentifier": "com.demo.fwmask",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleExecutable": "DemoApp",
        })
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/DemoApp.app/Info.plist", info)
            zf.writestr("Payload/DemoApp.app/DemoApp", main_bin)
            zf.writestr("Payload/DemoApp.app/Frameworks/AMapLocationKit.framework/AMapLocationKit", fw_bin)

        res = api.parse_bytes(buf.getvalue(), "fwmask.ipa")
        gates = {g["sdkId"]: g for g in res["macho"]["sdkComplianceGates"]}
        self.assertEqual(gates["com.amap.api"]["status"], "missing")

    def test_endpoints_filters_private_ip_templates_and_boilerplate_docs(self):
        samples = [
            "http://192.168.1.10:8080/debug",
            "http://10.0.0.1/internal",
            "http://100.64.0.1/cgnat",
            "https://%s/api/v1/user",
            "http://schemas.xmlsoap.org/soap/envelope/",
            "http://developer.android.com/reference/android/app/Activity",
            "http://cdn.demo-biz.com/assets/logo.png",
            "http://api.demo-biz.com/v1/upload",
            "https://sec.demo-biz.com/v1/login",
        ]
        eps = endpoints.extract_endpoints(samples)
        self.assertIn("https://sec.demo-biz.com/v1/login", eps["httpsUrls"])
        self.assertIn("http://api.demo-biz.com/v1/upload", eps["httpUrls"])
        # 纯静态图片不进入明文 HTTP 上传告警列表
        self.assertNotIn("http://cdn.demo-biz.com/assets/logo.png", eps["httpUrls"])
        for bad_tok in ("192.168.1.10", "10.0.0.1", "100.64.0.1", "xmlsoap", "developer.android.com", "%s"):
            self.assertFalse(any(bad_tok in u for u in eps["urls"]), f"should filter {bad_tok}: {eps['urls']}")

    def test_overlay_pass_notes_clean_across_all_platforms(self):
        forbidden = ("隐私政策文本缺失", "也未说明", "无法确认不超过", "作出任何说明", "不符合不应限定的要求")
        for fn in sorted(glob.glob(str(ROOT / "data" / "rules" / "overlay_*.json"))):
            with open(fn, encoding="utf-8") as f:
                data = json.load(f)
            for no, v in data.items():
                pn = v.get("pass_note", "")
                for bad in forbidden:
                    self.assertNotIn(bad, pn, f"{os.path.basename(fn)} {no} still contains {bad!r}: {pn}")

    def test_policy_evidence_skips_toc_shadowing(self):
        text = (
            "本隐私政策将帮助您了解以下内容：\n"
            "目录：1.收集信息；2.共享与第三方SDK；3.注销账号；4.联系我们。\n\n"
            "一、我们如何收集和使用您的个人信息\n"
            "为了提供基础服务，我们会收集您的手机号码。\n\n"
            "三、如何注销账号\n"
            "您可以通过“我的-设置-注销账号”提交申请，我们将在15个工作日内完成核查和处理。\n"
        )
        p = privacy_cli._policy_from_text(text, "目录测试")
        evs = p.evidence(["注销账号"], max_items=1)
        self.assertTrue(evs)
        self.assertIn("15个工作日内完成核查和处理", evs[0])
        self.assertNotIn("目录：", evs[0])

    def test_numeral_synonym_matching_in_engine(self):
        p = privacy_cli._policy_from_text(
            "您可申请注销账号，我们将在15个工作日内完成核查和处理。", "数字同义测试"
        )
        chk = engine._compile_check(engine.Check(type="kw_all", keywords=["注销账号", "十五个工作日"]))
        ok, ev = engine.eval_check(chk, p)
        self.assertTrue(ok)
        self.assertTrue(ev)

    def test_sdk_parse_spaces_and_brand_synonyms(self):
        raw_list = (
            "1. 微信开放平台 SDK：微信登录\n"
            "2. Alipay SDK：支付宝支付\n"
            "3. 高德定位SDK：定位\n"
            "4. 友盟+移动统计SDK：统计\n"
        )
        parsed = sdk.parse(raw_list)
        names = [x["name"] for x in parsed]
        self.assertIn("微信开放平台 SDK", names)
        self.assertIn("Alipay SDK", names)
        p = privacy_cli._policy_from_text(
            "我们接入了微信OpenSDK、支付宝、高德地图以及Umeng统计服务。", "同义SDK测试"
        )
        cmp_res = sdk.compare(p, parsed)
        self.assertEqual(cmp_res["missing"], [], cmp_res)

    def test_fetch_pinned_socket_blocks_dns_rebinding_to_loopback(self):
        # 模拟 getaddrinfo 返回回环地址 127.0.0.1（DNS rebinding 场景）
        fake_infos = [(2, 1, 6, "", ("127.0.0.1", 80))]
        with mock.patch("socket.getaddrinfo", return_value=fake_infos):
            with self.assertRaises(ValueError):
                fetch._connect_public_socket("rebind.example.com", 80, 3)

    def test_images_pillowless_rejects_corrupt_jpeg_without_sof(self):
        import base64
        # 合法 JPEG SOI 开头但无 SOF0/SOF1/SOF2 帧头
        bad_jpeg = b"\xff\xd8\xff\xe0\x00\x04\x00\x00\xff\xd9"
        durl = "data:image/jpeg;base64," + base64.b64encode(bad_jpeg).decode("ascii")
        real_import = __import__

        def _block_pil(name, *args, **kwargs):
            if name == "PIL" or name.startswith("PIL."):
                raise ImportError("mock no PIL")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_pil):
            with self.assertRaises(ValueError):
                images.decode_image(durl)

    def test_safe_filename_truncates_and_exporters_resilient(self):
        long_name = "超长产品名称" * 30
        self.assertLessEqual(len(privacy_cli._safe(long_name)), 60)

        with tempfile.TemporaryDirectory() as td:
            # docx raw_id 自动从 gh_xxx 派生
            rules = engine.load_rules("weixin")
            r_by_no = {r.no: r for r in rules}
            findings = [engine.Finding(no=r.no, conclusion=engine.CONFORM, process="ok", advice="无") for r in rules]
            d_path = os.path.join(td, "wx.docx")
            docx_writer.ReportBuilder("weixin").build(
                d_path, findings, r_by_no, {"name": "测试号", "wechat_id": "wx_alias / gh_12345678"}, "测试号"
            )
            import docx
            doc = docx.Document(d_path)
            raw_text = "\n".join(c.text for tbl in doc.tables for row in tbl.rows for c in row.cells)
            self.assertIn("gh_12345678", raw_text)

            # xlsx 公式注入前导制表符与竖线防护
            import openpyxl
            wb = openpyxl.Workbook()
            ws = wb.active
            ws["A1"] = "\t=CMD()"
            xlsx_writer._guard_formula_cell(ws["A1"], "\t=CMD()")
            self.assertTrue(ws["A1"].quotePrefix)
            ws["A2"] = "|calc"
            xlsx_writer._guard_formula_cell(ws["A2"], "|calc")
            self.assertTrue(ws["A2"].quotePrefix)

    def test_native_invocation_cross_checks_android_ios_harmony(self):
        # 1) Android: ContentProvider.onCreate 启动期 + onResume 剪贴板读取 + GPS vs 粗略位置
        apk_pkg = {
            "format": "apk",
            "permissions": ["android.permission.ACCESS_FINE_LOCATION"],
            "dexGraph": {
                "callChains": [
                    {
                        "chain": "com.demo.BootProvider.onCreate → TelephonyManager.getImei",
                        "api": "TelephonyManager.getImei",
                        "owner": "app",
                        "stage": "pre_consent_provider",
                        "hops": 1,
                        "rules": ["5.7.3.1"],
                    },
                    {
                        "chain": "com.demo.MainActivity.onResume → ClipboardManager.getPrimaryClip",
                        "api": "ClipboardManager.getPrimaryClip",
                        "owner": "app",
                        "stage": "foreground_resume",
                        "hops": 1,
                        "rules": ["5.5.1.8"],
                    },
                ],
                "sdkComplianceGates": [],
            },
        }
        pol_android = "我们承诺仅在您同意本隐私政策后收集信息。我们仅收集您的粗略位置以展示所在城市。"
        af = {f["no"]: f for f in judge.evaluate(apk_pkg, "android", policy=pol_android)}
        self.assertEqual(af["5.2.1.7"]["suggested"], "倾向不符合")
        self.assertTrue(any("cross:android:preconsent" in s for s in af["5.2.1.7"]["sources"]))
        self.assertTrue(any("cross:android:clipboard-resume" in s for s in af["5.1.3.1"]["sources"]))
        self.assertEqual(af["5.3.2.1"]["suggested"], "倾向不符合")

        # 2) iOS: UIPasteboard & ASIdentifierManager without ATT & missing camera usage
        ipa_pkg = {
            "format": "ipa",
            "trackingEnabled": False,
            "missingUsage": [{"key": "NSCameraUsageDescription", "api": "AVCaptureDevice", "info": "相机"}],
            "macho": {
                "sensitiveSymbols": [
                    {"symbol": "UIPasteboard", "label": "剪贴板", "info": "剪贴板", "rules": ["5.5.1.8"], "source": "symtab"},
                    {"symbol": "ASIdentifierManager", "label": "IDFA", "info": "广告标识", "rules": ["5.8.7.1"], "source": "symtab"},
                    {"symbol": "AVCaptureDevice", "label": "相机", "info": "相机", "rules": ["5.7.9.1"], "source": "symtab"},
                ],
                "objcSelectorsHit": ["generalPasteboard"],
                "sdkComplianceGates": [],
            },
        }
        ipf = {f["no"]: f for f in judge.evaluate(ipa_pkg, "ios", policy="我们重视隐私保护。")}
        self.assertTrue(any("cross:ios:pasteboard" in s for s in ipf["5.1.3.1"]["sources"]))
        self.assertTrue(any("cross:ios:idfa-no-att" in s for s in ipf["5.8.7.1"]["sources"]))
        self.assertTrue(any("cross:ios:usage:NSCameraUsageDescription" in s for s in ipf["5.1.3.6"]["sources"]))

        # 3) HarmonyOS: $string: reason resolution + vague reason 5.1.3.6 + OAID policy contradiction
        mod_json = {
            "app": {"bundleName": "com.demo.hm.v28", "versionName": "1.0.0", "versionCode": 1},
            "module": {
                "name": "entry",
                "type": "entry",
                "requestPermissions": [
                    {"name": "ohos.permission.LOCATION", "reason": "$string:loc_reason"},
                ],
            },
        }
        str_json = {"string": [{"name": "loc_reason", "value": "用于提供服务"}]}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("module.json", json.dumps(mod_json).encode("utf-8"))
            zf.writestr("resources/base/element/string.json", json.dumps(str_json, ensure_ascii=False).encode("utf-8"))
            zf.writestr("ets/modules.abc", b"abc\x00@ohos.identifier.oaid\x00@ohos.pasteboard\x00")
        hres = hap.parse_hap(buf.getvalue(), "v28.hap")
        self.assertEqual(hres["harmonyPermissions"][0]["reasonResolved"], "用于提供服务")
        self.assertEqual(len(hres["vaguePermissionReasons"]), 1)
        hf = {f["no"]: f for f in judge.evaluate(hres, "harmony", policy="我们重视您的隐私。")}
        self.assertTrue(any("hap:vague-reason:" in s for s in hf["5.1.3.6"]["sources"]))
        self.assertTrue(any("cross:hap:oaid" in s for s in hf["5.1.3.1"]["sources"]))
        self.assertTrue(any("cross:hap:pasteboard" in s for s in hf["5.1.3.1"]["sources"]))

    def test_frontend_inplace_verdict_badges_and_harmony_agent_tool(self):
        # 1) 验证 DSH Agent 工具 beta_package_analysis_parse 支持 harmony
        idx_src = (ROOT / "index.js").read_text(encoding="utf-8")
        self.assertIn('enum: ["android", "ios", "harmony", "miniapp"]', idx_src)
        self.assertIn("hap→harmony", idx_src)

        # 2) 验证前端 Node VM 下原位切换结论同步更新 .verdict-pill.on / 已改 / 带复核
        import subprocess
        script = r"""
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const src = fs.readFileSync("webui/static/app.js", "utf8");
function makeEl(tag, id) {
  const cls = new Set();
  const node = {
    tagName: String(tag || "div").toUpperCase(),
    id: id || "",
    className: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    type: "",
    children: [],
    parentNode: null,
    style: {},
    dataset: {},
    attrs: {},
    classList: {
      add: (...xs) => xs.forEach((x) => x && cls.add(x)),
      remove: (...xs) => xs.forEach((x) => cls.delete(x)),
      toggle: (x, f) => {
        const on = f === undefined ? !cls.has(x) : Boolean(f);
        if (on) cls.add(x); else cls.delete(x);
        node.className = Array.from(cls).join(" ");
        return on;
      },
      contains: (x) => cls.has(x),
    },
    setAttribute(k, v) {
      this.attrs[k] = String(v);
      if (k === "class") {
        cls.clear();
        String(v).split(/\s+/).filter(Boolean).forEach((c) => cls.add(c));
        this.className = String(v);
      }
    },
    getAttribute(k) { return this.attrs[k] || null; },
    appendChild(child) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      this.children.push(child);
      return child;
    },
    insertBefore(child, ref) {
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      const idx = this.children.indexOf(ref);
      if (idx >= 0) this.children.splice(idx, 0, child);
      else this.children.push(child);
      return child;
    },
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) this.children.splice(idx, 1);
      child.parentNode = null;
      return child;
    },
    remove() { if (this.parentNode) this.parentNode.removeChild(this); },
    replaceChildren(...xs) { this.children = []; xs.forEach((x) => this.appendChild(x)); },
    addEventListener() {},
    querySelector() { return null; },
    focus() {},
    dispatchEvent() {},
  };
  Object.defineProperty(node, "innerHTML", {
    get() { return ""; },
    set(v) { if (v === "") { this.children = []; } },
  });
  return node;
}
const els = new Map();
const getEl = (id) => { if (!els.has(id)) els.set(id, makeEl("div", id)); return els.get(id); };
const ctx = {
  console, setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
  Date, Math, JSON, Object, Array, Set, Map, RegExp, Error, String, Number, Boolean, Promise, URL,
  Event: class Event { constructor(t) { this.type = t; } },
  window: { addEventListener() {}, location: { origin: "http://127.0.0.1:8765" }, parent: null, scrollTo() {} },
  document: {
    getElementById: getEl,
    createElement: (t) => makeEl(t, ""),
    addEventListener() {},
    visibilityState: "visible",
  },
  navigator: {},
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  fetch: async () => ({ ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({ ok: true }) }),
};
ctx.window.parent = ctx.window;
let domReady = null;
ctx.document.addEventListener = (ev, fn) => { if (ev === "DOMContentLoaded") domReady = fn; };
// 暴露内部 renderItem / state 做最小原位校验
const patched = src.replace(/\}\)\(\);\s*$/, "window.__TEST__ = { state, renderItem, effectiveRows, updatePolicyMeta }; })();");
vm.runInNewContext(patched, ctx, { filename: "app.js" });
const { state, renderItem, updatePolicyMeta } = ctx.window.__TEST__;
state.result = {
  standard: "strict",
  platform: "weixin",
  rows: [{ no: "5.1.1.1", title: "示例项", priority: "问题", mode: "policy", source: "政策文本", conclusion: "不符合", process: "old", advice: "fix" }],
  worklist: [],
};
state.expanded["5.1.1.1"] = true;
const box = renderItem(Object.assign({}, state.result.rows[0], { edited: false }));
const tags = box.children[0].children[2];
assert.equal(tags.children.some((n) => n.textContent === "已改"), false);
assert.equal(tags.children.some((n) => n.textContent === "带复核"), false);
// 找到 verdict-seg 中「待核实」按钮并点击
const bd = box.children[1];
const cLabel = bd.children.find((n) => n.className === "sublabel" && n.textContent === "结论");
const seg = cLabel.children[1];
const pendingBtn = seg.children.find((b) => b.textContent === "待核实");
assert.ok(pendingBtn);
pendingBtn.onclick();
assert.equal(state.overrides["5.1.1.1"].conclusion, "待核实");
assert.ok(pendingBtn.className.includes("on p-warn"));
assert.equal(tags.children[0].textContent, "待核实");
assert.equal(tags.children.some((n) => n.textContent === "已改"), true);
assert.equal(tags.children.some((n) => n.textContent === "带复核"), true);
assert.equal(state.expanded["5.1.1.1"], true);
// 切回「符合」后「带复核」应自动移除，「已改」保留
const okBtn = seg.children.find((b) => b.textContent === "符合");
okBtn.onclick();
assert.equal(tags.children.some((n) => n.textContent === "带复核"), false);
assert.equal(tags.children.some((n) => n.textContent === "已改"), true);
// 文档解析态 updatePolicyMeta & 清空按钮可见性
getEl("policyText").value = "";
state.policy = { fileName: "demo.docx", fileBase64: "AAA=", text: "" };
updatePolicyMeta();
assert.equal(getEl("policyMeta").textContent, "正在解析文档…");
assert.equal(getEl("btnClearPolicy").classList.contains("hidden"), false);
state.policy.text = "测试正文内容";
updatePolicyMeta();
assert.equal(getEl("policyMeta").textContent, "已解析文档 6 字");
console.log("OK");
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
