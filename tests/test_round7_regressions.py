# -*- coding: utf-8 -*-
"""Round-7 regression tests covering:
1. _normalize_conclusion case-insensitivity, word boundaries, and priority order
2. docx Track Changes (<w:ins>/<w:del>), <w:sdt> content controls, multi-level _H_NUM,
   exact style-heading index tracking (TOC collision), and trailing EOF heading
3. /api/artifact/parse-stream HTTP/1.1 framing & length bounds (server.py & index.js)
4. Non-object top-level JSON rejection with HTTP 400 (server.py, index.js, privacy_cli.py)
5. iOS PrivacyInfo.xcprivacy official Xcode 15+ schema & USAGE_KEYS rule alignment
6. Frontend pending ("待核实") filter tab & live manual/review worklist reactivity
7. postMessage origin checks & rgb()/rgba() theme parsing in chrome.js / app.js
"""
from __future__ import annotations

import http.client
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
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import ai_judge as pkg_ai_judge  # noqa: E402
from beta_package_analysis import ipa as ipa_mod  # noqa: E402
from beta_package_analysis import judge as pkg_judge  # noqa: E402
from beta_package_analysis import wxapkg as wxapkg_mod  # noqa: E402
from privacy_compliance import ai as ai_mod  # noqa: E402
from privacy_compliance import flag as flag_mod  # noqa: E402
from privacy_compliance.model import CONFORM, NONCONFORM, PENDING  # noqa: E402
from privacy_compliance.policy import _split_sections, load_policy  # noqa: E402
from webui import server as web_server  # noqa: E402


class TestNormalizeConclusion(unittest.TestCase):
    def test_case_insensitive_english_and_boundaries(self):
        self.assertEqual(ai_mod._normalize_conclusion("Compliant"), CONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("PASS"), CONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("yes"), CONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("no violation"), CONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("No issues found"), CONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("Non-compliant"), NONCONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("non_conform"), NONCONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("FAILED"), NONCONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("NO"), NONCONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("Unknown"), PENDING)
        self.assertEqual(ai_mod._normalize_conclusion("not sure"), PENDING)
        self.assertEqual(ai_mod._normalize_conclusion("cannot determine"), PENDING)
        self.assertEqual(ai_mod._normalize_conclusion("Pending verification"), PENDING)

    def test_chinese_pending_priority(self):
        self.assertEqual(ai_mod._normalize_conclusion("待核实（需实测是否符合）"), PENDING)
        self.assertEqual(ai_mod._normalize_conclusion("无法确定是否不符合"), PENDING)
        self.assertEqual(ai_mod._normalize_conclusion("需实测是否违规"), PENDING)
        self.assertEqual(ai_mod._normalize_conclusion("不合规"), NONCONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("未满足要求"), NONCONFORM)
        self.assertEqual(ai_mod._normalize_conclusion("基本满足"), CONFORM)


class TestDocxTrackChangesAndSdtAndSections(unittest.TestCase):
    def _build_complex_docx(self, path: Path) -> None:
        import docx
        from docx.oxml import OxmlElement, parse_xml
        from docx.oxml.ns import nsdecls, qn

        doc = docx.Document()
        # Add a TOC paragraph with exact same text as a real heading later
        toc_p = doc.add_paragraph("一、信息收集")
        toc_style = doc.styles.add_style("TOC 1", 1) if "TOC 1" not in [s.name for s in doc.styles] else doc.styles["TOC 1"]
        toc_p.style = toc_style

        # Real Heading 1
        doc.add_heading("一、信息收集", level=1)

        # Paragraph with <w:ins> (accepted text) and <w:del> (deleted text)
        p_rev = doc.add_paragraph("我们会收集")
        ins = parse_xml(
            f'<w:ins {nsdecls("w")} w:id="1" w:author="legal">'
            '<w:r><w:t>您的手机号</w:t></w:r>'
            '</w:ins>'
        )
        dele = parse_xml(
            f'<w:del {nsdecls("w")} w:id="2" w:author="legal">'
            '<w:r><w:delText>您的银行卡密码</w:delText></w:r>'
            '</w:del>'
        )
        p_rev._p.append(ins)
        p_rev._p.append(dele)
        p_rev._p.append(parse_xml(f'<w:r {nsdecls("w")}><w:t>用于登录。</w:t></w:r>'))

        # Paragraph + Table wrapped inside <w:sdt><w:sdtContent>
        rel_id = doc.part.relate_to(
            "https://sdk.example.org/privacy",
            "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
            is_external=True,
        )
        sdt = parse_xml(
            f'<w:sdt {nsdecls("w", "r")}>'
            '<w:sdtContent>'
            '<w:p><w:r><w:t>1.1 子标题内容控件</w:t></w:r></w:p>'
            '<w:p><w:r><w:t>控件内正文说明。</w:t></w:r></w:p>'
            '<w:tbl>'
            '<w:tr>'
            '<w:tc><w:p><w:r><w:t>示例分析SDK</w:t></w:r></w:p></w:tc>'
            f'<w:tc><w:p><w:hyperlink r:id="{rel_id}"><w:r><w:t>隐私政策链接</w:t></w:r></w:hyperlink></w:p></w:tc>'
            '</w:tr>'
            '</w:tbl>'
            '</w:sdtContent>'
            '</w:sdt>'
        )
        sect_pr = doc.element.body.find(qn("w:sectPr"))
        if sect_pr is not None:
            sect_pr.addprevious(sdt)
        else:
            doc.element.body.append(sdt)

        # Trailing heading at EOF with empty body
        doc.add_heading("二、附录", level=1)
        doc.save(str(path))

    def test_load_policy_reads_ins_sdt_and_preserves_heading_indexes(self):
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "policy.docx"
            self._build_complex_docx(fp)
            p = load_policy(str(fp))
            # Track Changes insertion included, deletion excluded
            self.assertIn("您的手机号", p.full_text)
            self.assertNotIn("您的银行卡密码", p.full_text)
            # SDT wrapped paragraph and table included
            self.assertIn("1.1 子标题内容控件", p.full_text)
            self.assertIn("控件内正文说明", p.full_text)
            self.assertIn("示例分析SDK", p.full_text)
            # SDT table hyperlink extracted
            urls = [h["url"] for h in p.hyperlinks]
            self.assertIn("https://sdk.example.org/privacy", urls)
            # TOC line NOT misclassified as heading; real heading + trailing heading preserved
            self.assertEqual(p.headings, ["一、信息收集", "二、附录"])
            self.assertEqual(p.sections[-1].heading, "二、附录")
            self.assertEqual(p.sections[-1].text, "")

    def test_split_sections_multilevel_and_trailing_heading(self):
        paras = [
            "1.1 总则",
            "第一段说明。",
            "2.1.3 信息共享",
            "第二段说明。",
            "100、补充条款",
        ]
        secs, heads = _split_sections(paras, False, [])
        self.assertEqual(heads, ["1.1 总则", "2.1.3 信息共享", "100、补充条款"])
        self.assertEqual(secs[-1].heading, "100、补充条款")
        self.assertEqual(secs[-1].text, "")


class TestStreamFramingAndJsonObjectGuard(unittest.TestCase):
    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)

    def test_stream_short_and_truncated_frames_do_not_deadlock(self):
        with mock.patch.object(flag_mod, "is_enabled", return_value={"enabled": True, "source": "test"}):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
            try:
                # 1) Content-Length < 4
                conn.request("POST", "/api/artifact/parse-stream", body=b"AB", headers={
                    "Content-Length": "2",
                    "Connection": "keep-alive",
                })
                r1 = conn.getresponse()
                body1 = json.loads(r1.read().decode("utf-8"))
                self.assertEqual(r1.status, 400)
                self.assertEqual(body1.get("code"), "bad-request")

                # Same keep-alive socket remains healthy
                conn.request("GET", "/api/health", headers={"Connection": "keep-alive"})
                r2 = conn.getresponse()
                self.assertEqual(r2.status, 200)
                r2.read()

                # 2) n > length - 4
                bad = struct.pack(">I", 500) + b"x" * 10
                conn.request("POST", "/api/artifact/parse-stream", body=bad, headers={
                    "Content-Length": str(len(bad)),
                    "Connection": "keep-alive",
                })
                r3 = conn.getresponse()
                body3 = json.loads(r3.read().decode("utf-8"))
                self.assertEqual(r3.status, 400)
                self.assertEqual(body3.get("code"), "bad-request")

                # 3) Non-object options JSON
                opts_arr = b"[1,2,3]"
                bad_opts = struct.pack(">I", len(opts_arr)) + opts_arr
                conn.request("POST", "/api/artifact/parse-stream", body=bad_opts, headers={
                    "Content-Length": str(len(bad_opts)),
                    "Connection": "keep-alive",
                })
                r4 = conn.getresponse()
                body4 = json.loads(r4.read().decode("utf-8"))
                self.assertEqual(r4.status, 400)
                self.assertEqual(body4.get("code"), "bad-request")
            finally:
                conn.close()

    def test_non_object_json_returns_400(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            for path in ("/api/analyze", "/api/policy", "/api/projects/save", "/api/beta"):
                for payload in ("[1,2]", '"str"', "123", "null"):
                    raw = payload.encode("utf-8")
                    conn.request("POST", path, body=raw, headers={
                        "Content-Type": "application/json",
                        "Content-Length": str(len(raw)),
                    })
                    resp = conn.getresponse()
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(resp.status, 400, f"{path} with {payload} returned {resp.status}: {data}")
                    self.assertFalse(data.get("ok", True))
        finally:
            conn.close()

    def test_privacy_cli_rejects_non_object_stdin(self):
        py = sys.executable
        proc = subprocess.run(
            [py, str(ROOT / "scripts" / "privacy_cli.py"), "health"],
            input=b"[1, 2, 3]",
            capture_output=True,
            timeout=10,
        )
        self.assertNotEqual(proc.returncode, 0)
        out = json.loads(proc.stdout.decode("utf-8"))
        self.assertFalse(out.get("ok", True))


class TestIpaPrivacyManifestAndUsageKeys(unittest.TestCase):
    def _build_ipa(self) -> bytes:
        info = {
            "CFBundleIdentifier": "org.example.demo",
            "CFBundleShortVersionString": "1.2.3",
            "CFBundleVersion": "45",
            "MinimumOSVersion": "15.0",
            "CFBundleExecutable": "Demo",
            "NSFaceIDUsageDescription": "用于面容登录",
            "NSMotionUsageDescription": "用于计步",
            "NSBluetoothAlwaysUsageDescription": "用于附近设备连接",
            "NSHealthShareUsageDescription": "用于读取步数",
            "NSLocalNetworkUsageDescription": "用于局域网投屏",
            "NSAppleMusicUsageDescription": "用于选择背景音乐",
        }
        manifest = {
            "NSPrivacyTracking": True,
            "NSPrivacyTrackingDomains": ["track.example.org"],
            "NSPrivacyAccessedAPITypes": [
                {
                    "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                    "NSPrivacyAccessedAPITypeReasons": ["CA92.1"],
                }
            ],
            "NSPrivacyCollectedDataTypes": [
                {
                    "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeDeviceID",
                    "NSPrivacyCollectedDataTypeLinked": True,
                    "NSPrivacyCollectedDataTypeTracking": True,
                    "NSPrivacyCollectedDataTypePurposes": [
                        "NSPrivacyCollectedDataTypePurposeThirdPartyAdvertising",
                    ],
                },
                {
                    "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypePreciseLocation",
                    "NSPrivacyCollectedDataTypeLinked": True,
                    "NSPrivacyCollectedDataTypeTracking": False,
                    "NSPrivacyCollectedDataTypePurposes": [
                        "NSPrivacyCollectedDataTypePurposeAppFunctionality",
                    ],
                },
            ],
        }
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
            zf.writestr("Payload/Demo.app/PrivacyInfo.xcprivacy", plistlib.dumps(manifest))
            zf.writestr("Payload/Demo.app/Demo", b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
        return buf.getvalue()

    def test_ipa_usage_keys_and_xcode15_manifest(self):
        pkg = ipa_mod.parse_ipa(self._build_ipa(), "demo.ipa")
        self.assertEqual(pkg["error"], "")
        by_key = {u["key"]: u["rule"] for u in pkg["usage"]}
        self.assertEqual(by_key["NSFaceIDUsageDescription"], "5.7.8.1")
        self.assertEqual(by_key["NSMotionUsageDescription"], "5.7.10.1")
        self.assertEqual(by_key["NSBluetoothAlwaysUsageDescription"], "5.7.7.1")
        self.assertEqual(by_key["NSHealthShareUsageDescription"], "5.2.2.1")
        self.assertEqual(by_key["NSLocalNetworkUsageDescription"], "5.7.3.1")
        self.assertEqual(by_key["NSAppleMusicUsageDescription"], "5.7.12.1")

        self.assertEqual(len(pkg["privacyCollected"]), 2)
        first, second = pkg["privacyCollected"]
        self.assertEqual(first["categories"], ["设备标识"])
        self.assertEqual(first["purposes"], ["第三方广告"])
        self.assertTrue(first["linked"])
        self.assertTrue(first["tracking"])
        self.assertEqual(second["categories"], ["精确位置"])
        self.assertEqual(second["purposes"], ["应用基础功能"])
        self.assertTrue(second["linked"])
        self.assertFalse(second["tracking"])

        facts_txt = pkg_ai_judge._facts_block(pkg, "ios")
        self.assertIn("UserDefaults", facts_txt)
        self.assertIn("设备标识(跟踪/关联身份)", facts_txt)
        self.assertIn("track.example.org", facts_txt)

        findings = pkg_judge.evaluate(pkg, "ios")
        ev_text = "\n".join(str(x) for f in findings for x in (f.get("evidence") or []))
        self.assertIn("设备标识", ev_text)
        self.assertIn("精确位置", ev_text)


class TestWxapkgLeadingSlashEntries(unittest.TestCase):
    def _build_wxapkg(self, files_dict):
        entries = [(name.encode("utf-8"), content) for name, content in files_dict.items()]
        idx_size = 4 + sum(4 + len(n) + 8 for n, _ in entries)
        offset = 1 + 12 + 1 + idx_size
        body = b""
        table = [struct.pack(">I", len(entries))]
        for n, c in entries:
            table.append(struct.pack(">I", len(n)) + n + struct.pack(">II", offset, len(c)))
            offset += len(c)
            body += c
        idx_bytes = b"".join(table)
        return b"\xbe" + struct.pack(">III", 0, len(idx_bytes) + 1, len(body)) + b"\xed" + idx_bytes + body

    def test_real_wxapkg_leading_slash_entries_and_traversal_block(self):
        raw = self._build_wxapkg({
            "/app-config.json": json.dumps({
                "pages": ["pages/index/index", "pages/privacy/index"],
                "entryPagePath": "pages/index/index.html",
                "requiredPrivateInfos": ["getLocation"],
            }).encode("utf-8"),
            "/app-service.js": (
                "// 中文注释：真实微信包路径均带前导斜杠\n"
                "wx.getLocation({ type: 'wgs84' });\n"
                "wx.getPhoneNumber({});\n"
            ).encode("utf-8"),
            "/pages/privacy/index.wxml": "<view>隐私政策</view>".encode("utf-8"),
            "/../escape.js": b"alert(1)",
        })
        parsed = wxapkg_mod.parse_wxapkg(raw)
        self.assertEqual(parsed["error"], "")
        self.assertFalse(parsed["encrypted"])
        self.assertEqual(parsed["fileCount"], 3)
        names = [f["name"] for f in parsed["files"]]
        self.assertIn("app-config.json", names)
        self.assertIn("app-service.js", names)
        self.assertIn("pages/privacy/index.wxml", names)
        self.assertNotIn("../escape.js", names)
        self.assertEqual(parsed["appConfig"]["requiredPrivateInfos"], ["getLocation"])
        apis = {c["api"] for c in parsed["capabilities"]}
        self.assertIn("wx.getLocation", apis)
        self.assertIn("wx.getPhoneNumber", apis)
        findings = pkg_judge.evaluate(parsed, "miniapp")
        self.assertTrue(len(findings) >= 1)


class TestFrontendPendingTabAndOriginGuards(unittest.TestCase):
    def test_frontend_pending_tab_live_worklist_and_chrome_theme(self):
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEl(tag) {
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "",
    textContent: "",
    value: "",
    checked: false,
    disabled: false,
    style: {},
    children: [],
    attrs: {},
    listeners: {},
    classList: {
      _s: new Set(),
      add(c) { this._s.add(c); },
      remove(c) { this._s.delete(c); },
      toggle(c, f) { if (f === undefined) { if (this._s.has(c)) this._s.delete(c); else this._s.add(c); } else if (f) this._s.add(c); else this._s.delete(c); },
      contains(c) { return this._s.has(c); },
    },
    appendChild(ch) { this.children.push(ch); return ch; },
    replaceChildren(...chs) { this.children = chs; },
    setAttribute(k, v) { this.attrs[k] = String(v); },
    getAttribute(k) { return this.attrs[k]; },
    removeAttribute(k) { delete this.attrs[k]; },
    addEventListener(k, fn) { (this.listeners[k] = this.listeners[k] || []).push(fn); },
    dispatchEvent(ev) {
      for (const fn of (this.listeners[ev.type] || [])) fn(ev);
      if (typeof this["on" + ev.type] === "function") this["on" + ev.type](ev);
    },
    querySelectorAll() { return []; },
    scrollIntoView() {},
    set innerHTML(v) { if (v === "") this.children = []; this._html = v; },
    get innerHTML() { return this._html || ""; },
  };
}

const els = {};
function getEl(id) {
  if (!els[id]) els[id] = makeEl("div");
  return els[id];
}
getEl("platform").options = [{ value: "weixin" }];
getEl("platform").value = "weixin";
getEl("standard").value = "strict";
getEl("policyText").value = "示例政策正文。";
getEl("productName").value = "示例产品";

const winListeners = {};
const posted = [];
const sandbox = {
  console,
  setTimeout,
  clearTimeout,
  URL,
  Blob,
  Event: class Event { constructor(t) { this.type = t; } },
  MutationObserver: class MO { observe() {} },
  requestAnimationFrame: (fn) => fn(),
  localStorage: { _d: {}, getItem(k) { return this._d[k] || null; }, setItem(k, v) { this._d[k] = v; } },
  document: {
    documentElement: makeEl("html"),
    body: { scrollHeight: 1000 },
    getElementById: getEl,
    createElement: makeEl,
    addEventListener: (k, fn) => { (winListeners["doc:" + k] = winListeners["doc:" + k] || []).push(fn); },
  },
  location: { origin: "http://127.0.0.1:8765" },
  scrollY: 0,
  innerHeight: 800,
  fetch: async (url) => {
    if (String(url).endsWith("/health")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, python: "3.12", outDir: "/tmp/out", version: "2.0.3-beta", providers: { deepseek: { label: "DeepSeek", baseUrl: "https://api.deepseek.com", default: "deepseek-chat", models: ["deepseek-chat"] } } }) };
    }
    if (String(url).endsWith("/probe")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, checks: [] }) };
    }
    if (String(url).endsWith("/beta")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, enabled: false }) };
    }
    if (String(url).endsWith("/analyze")) {
      return {
        ok: true, status: 200,
        json: async () => ({
          ok: true, platform: "weixin", standard: "strict",
          policy: { chars: 120, fullText: "示例政策正文。", hyperlinks: [] },
          rows: [
            { no: "1", title: "人工项", group: "G", mode: "manual", source: "功能实测", conclusion: "待核实", priority: "问题项", requirement: "r1" },
            { no: "2", title: "文本项", group: "G", mode: "policy", source: "政策文本", conclusion: "待核实", priority: "建议项", requirement: "r2" },
            { no: "3", title: "问题项", group: "G", mode: "policy", source: "政策文本", conclusion: "不符合", priority: "问题项", requirement: "r3" },
          ],
          worklist: [
            { no: "1", needed: true, group: "manual", kind: "人工操作" },
            { no: "2", needed: true, group: "review", kind: "待复核" },
          ],
          worklistStats: { byGroup: { manual: 1, review: 1 } },
          ai: { used: false },
        }),
      };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, project: { id: "p1", name: "n" } }) };
  },
  addEventListener: (k, fn) => { (winListeners[k] = winListeners[k] || []).push(fn); },
};
sandbox.window = sandbox;
sandbox.parent = {
  getComputedStyle: () => ({ getPropertyValue: () => "rgb(18, 18, 20)" }),
  document: { documentElement: {} },
  postMessage: (d, origin) => posted.push({ d, origin }),
};
vm.createContext(sandbox);

// Test chrome.js rgb() parsing and origin check
vm.runInContext(fs.readFileSync("webui/static/chrome.js", "utf8"), sandbox);
assert.strictEqual(sandbox.document.documentElement.attrs["data-theme"], "dark", "rgb(18,18,20) should set dark theme");
for (const fn of (winListeners.message || [])) {
  fn({ origin: "https://evil.example", data: { type: "pc-theme", dark: false } });
}
assert.strictEqual(sandbox.document.documentElement.attrs["data-theme"], "dark", "cross-origin pc-theme must be ignored");
for (const fn of (winListeners.message || [])) {
  fn({ origin: "http://127.0.0.1:8765", data: { type: "pc-theme", dark: false } });
}
assert.strictEqual(sandbox.document.documentElement.attrs["data-theme"], "light", "same-origin pc-theme must apply");

// Test app.js pending tab & live worklist counts + cross-origin pc-download-done ignored
vm.runInContext(fs.readFileSync("webui/static/app.js", "utf8"), sandbox);
(async () => {
  for (const fn of (winListeners["doc:DOMContentLoaded"] || [])) await fn();
  await getEl("btnAnalyze").onclick();
  const tabTexts = () => getEl("tabs").children.map((b) => b.textContent);
  assert.ok(tabTexts().includes("待核实 2"), "should show pending tab: " + tabTexts().join(", "));
  assert.ok(tabTexts().includes("需人工操作 1"), "manual should be 1");
  assert.ok(tabTexts().includes("带复核 1"), "review should be 1");

  // Click 待核实 tab and expand item 1 (manual), override conclusion -> 符合
  getEl("tabs").children.find((b) => b.textContent.startsWith("待核实")).onclick();
  assert.strictEqual(getEl("items").children.filter((x) => x.className.startsWith("item")).length, 2);
  getEl("items").children.find((x) => x.className.startsWith("item")).children[0].onclick();
  const item1Bd = getEl("items").children.find((x) => x.className.startsWith("item")).children[1];
  const sel = item1Bd.children.find((x) => x.className === "sublabel" && x.textContent === "结论").children[0];
  sel.value = "符合";
  sel.onchange();
  assert.ok(tabTexts().includes("待核实 1"), "pending should drop to 1: " + tabTexts().join(", "));
  assert.ok(tabTexts().includes("需人工操作 0"), "manual should drop to 0: " + tabTexts().join(", "));
  assert.ok(tabTexts().includes("带复核 2"), "review should rise to 2 (manual item now needs review): " + tabTexts().join(", "));
  assert.ok(tabTexts().includes("符合 1"), "conform should rise to 1: " + tabTexts().join(", "));

  // Cross-origin pc-download-done must not trigger toast
  getEl("toast").textContent = "";
  for (const fn of (winListeners.message || [])) {
    fn({ origin: "https://evil.example", data: { type: "pc-download-done", ok: true, name: "spoof.docx" } });
  }
  assert.strictEqual(getEl("toast").textContent, "", "cross-origin pc-download-done must be ignored");
  console.log("FRONTEND_ROUND7_OK");
})();
"""
        proc = subprocess.run(
            ["node", "-e", script],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("FRONTEND_ROUND7_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
