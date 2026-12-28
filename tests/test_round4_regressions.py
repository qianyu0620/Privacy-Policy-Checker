# -*- coding: utf-8 -*-
"""Round-4 full-audit regression tests covering all 11 verified fixes."""
import io
import json
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import docx
from docx.oxml.ns import qn
from openpyxl import load_workbook

from beta_package_analysis import api_scan, dex, ipa, judge, policy_scan, wxapkg
from privacy_compliance import ai as ai_mod
from privacy_compliance import enrich, links as links_mod, providers
from privacy_compliance.docx_writer import ReportBuilder
from privacy_compliance.engine import load_rules
from privacy_compliance.model import CONFORM, NONCONFORM, Finding
from privacy_compliance.policy import Policy, _norm, _split_sections
from privacy_compliance.xlsx_writer import XlsxBuilder
from scripts import privacy_cli

REPO = Path(__file__).resolve().parents[1]


def _make_wxapkg(files_dict):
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


class TestKeylessLocalProviders(unittest.TestCase):
    def test_is_keyless_base_url(self):
        self.assertTrue(providers.is_keyless_base_url("http://127.0.0.1:11434/v1"))
        self.assertTrue(providers.is_keyless_base_url("http://localhost:1234/v1"))
        self.assertTrue(providers.is_keyless_base_url("http://[::1]:8000/v1"))
        self.assertFalse(providers.is_keyless_base_url("https://api.deepseek.com"))
        self.assertFalse(providers.is_keyless_base_url("https://example.com/v1"))
        self.assertFalse(providers.is_keyless_base_url(""))

    def test_cloud_without_key_still_raises_in_client_and_returns_err_in_test_model(self):
        with self.assertRaises(ai_mod.AiError):
            ai_mod.DeepSeekClient(api_key="", base_url="https://api.deepseek.com")
        res = privacy_cli.cmd_test_model({
            "baseUrl": "https://api.deepseek.com",
            "apiKey": "",
            "model": "deepseek-chat",
        })
        self.assertFalse(res.get("ok"))
        self.assertIn("API Key", res.get("error", ""))

    def test_keyless_loopback_client_omits_empty_bearer_header(self):
        captured = {}

        class FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "连接正常"}, "finish_reason": "stop"}],
                    "usage": {},
                }).encode("utf-8")

        def fake_urlopen(req, timeout=40):
            captured["auth"] = req.get_header("Authorization")
            return FakeResp()

        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res = privacy_cli.cmd_test_model({
                "baseUrl": "http://127.0.0.1:11434/v1",
                "apiKey": "",
                "model": "qwen2.5:7b",
            })
        self.assertTrue(res.get("ok"), res)
        self.assertIsNone(captured.get("auth"))

    def test_cmd_analyze_allows_keyless_loopback(self):
        def fake_chat(self, messages, **kw):
            return json.dumps({"items": []})

        with mock.patch.object(ai_mod.DeepSeekClient, "chat", fake_chat):
            res = privacy_cli.cmd_analyze({
                "text": "本隐私政策说明我们收集必要信息用于服务。",
                "platform": "weixin",
                "useAi": True,
                "baseUrl": "http://127.0.0.1:11434/v1",
                "apiKey": "",
                "model": "qwen2.5:7b",
            })
        self.assertTrue(res.get("ok"))
        self.assertNotIn("未提供 API Key", res.get("ai", {}).get("reason", ""))


class TestScannersAndIpa(unittest.TestCase):
    def test_dex_scans_tail_and_straddling_descriptor(self):
        tail_blob = (b"\x00" * 5000) + b"Lcom/umeng/analytics/MobclickAgent;" + (b"\x00" * 64)
        self.assertIn("com/umeng", dex.scan_dex_stream([tail_blob]))

        # Descriptor straddles safe_end = len(buf) - _OVERLAP
        cut = 6000 - dex._OVERLAP
        desc = b"Lcom/sensorsdata/analytics/SensorsDataAPI;"
        c1 = (b"\x00" * (cut - 6)) + desc + (b"\x00" * (6000 - (cut - 6) - len(desc)))
        self.assertEqual(len(c1), 6000)
        counts = dex.scan_dex_stream([c1, b"\x00" * 500])
        self.assertEqual(counts.get("com/sensorsdata"), 1)

    def test_api_scan_and_policy_scan_straddling_chunk_boundary(self):
        cut_a = 1000 - api_scan._OVERLAP
        chunk1 = (b"a" * (cut_a - 4)) + b"getDeviceId" + (b"b" * (1000 - (cut_a - 4) - 11))
        hits = api_scan.scan_chunks([chunk1, b"c" * 500])
        self.assertEqual([h["marker"] for h in hits], ["getDeviceId"])

        p_bytes = "隐私政策".encode("utf-8")
        cut_p = 1000 - policy_scan._OVERLAP
        p1 = (b"a" * (cut_p - 4)) + p_bytes + (b"b" * (1000 - (cut_p - 4) - len(p_bytes)))
        pol = policy_scan.scan_chunks([p1, b"c" * 600])
        self.assertTrue(pol["hasEntry"])
        self.assertIn("隐私政策", pol["phrases"])

    def test_ipa_plugins_without_dir_entry_and_dotted_executable(self):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/My.App.app/Info.plist", plistlib.dumps({
                "CFBundleIdentifier": "com.example.myapp",
                "CFBundleShortVersionString": "1.0.0",
                "CFBundleVersion": "1",
                "CFBundleExecutable": "My.App",
            }))
            zf.writestr(
                "Payload/My.App.app/My.App",
                b"\xcf\xfa\xed\xfe\x00identifierForVendor\x00https://example.com/privacy.html\x00",
            )
            zf.writestr(
                "Payload/My.App.app/PlugIns/PushService.appex/Info.plist",
                plistlib.dumps({"CFBundleIdentifier": "com.example.myapp.push"}),
            )
        res = ipa.parse_ipa(buf.getvalue(), "My.App.ipa")
        self.assertEqual(res["plugins"], ["PushService"])
        self.assertTrue(res["apiRefs"]["hits"])
        self.assertTrue(res["policyEntry"]["hasEntry"])


class TestWxapkgAndJudge(unittest.TestCase):
    def test_wxapkg_required_private_infos_scope_and_no_double_phone(self):
        raw = _make_wxapkg({
            "app-config.json": b'{"pages":["pages/index/index"],"requiredPrivateInfos":["getLocation"]}',
            "app.js": (
                b'wx.getLocation({}); wx.chooseAddress({}); '
                b'wx.request({url:"https://example.com"}); wx.getStorageSync("k"); '
                b'wx.getPrivacySetting({}); wx.onNeedPrivacyAuthorization(()=>{}); '
                b'wx.getPhoneNumber({});'
            ),
        })
        parsed = wxapkg.parse_wxapkg(raw)
        caps = {c["api"]: c for c in parsed["capabilities"]}
        self.assertIn("wx.getPhoneNumber", caps)
        self.assertNotIn("getPhoneNumber", caps)
        self.assertIs(caps["wx.getLocation"]["declared"], True)
        self.assertIs(caps["wx.chooseAddress"]["declared"], False)
        self.assertIsNone(caps["wx.request"]["declared"])
        self.assertIsNone(caps["wx.getStorageSync"]["declared"])
        self.assertIsNone(caps["wx.getPrivacySetting"]["declared"])
        self.assertIsNone(caps["wx.onNeedPrivacyAuthorization"]["declared"])

        findings = judge.evaluate(parsed, "miniapp")
        f5217 = [f for f in findings if f["no"] == "5.2.1.7"]
        self.assertTrue(f5217)
        ev_text = " ".join(f5217[0]["evidence"])
        self.assertIn("wx.chooseAddress", ev_text)
        self.assertNotIn("wx.request", ev_text)
        self.assertNotIn("wx.getStorageSync", ev_text)
        self.assertNotIn("wx.getPrivacySetting", ev_text)

    def test_wxapkg_empty_required_private_infos_with_only_request_not_flagged(self):
        raw = _make_wxapkg({
            "app-config.json": b'{"pages":["pages/index/index"]}',
            "app.js": b'wx.request({url:"https://example.com"}); wx.getStorageSync("k");',
        })
        parsed = wxapkg.parse_wxapkg(raw)
        findings = judge.evaluate(parsed, "miniapp")
        self.assertFalse(any(f["no"] == "5.2.1.7" for f in findings))

    def test_sdk_mentioned_respects_ascii_word_boundaries_and_numbers(self):
        policy = "请访问 https://example.com/mobile/index.html 查阅 product 详情，数据保存360天。"
        self.assertFalse(judge._sdk_mentioned(
            {"id": "cn.sharesdk", "name": "ShareSDK（Mob）", "vendor": "MobTech"},
            policy,
        ))
        self.assertFalse(judge._sdk_mentioned(
            {"id": "com.uc.webview", "name": "UC U4 内核", "vendor": "UC"},
            policy,
        ))
        self.assertFalse(judge._sdk_mentioned(
            {"id": "com.qihoo.util", "name": "360 加固保", "vendor": "360"},
            policy,
        ))
        self.assertTrue(judge._sdk_mentioned(
            {"id": "cn.sharesdk", "name": "ShareSDK（Mob）", "vendor": "MobTech"},
            "本应用集成 Mob 分享组件用于分享功能。",
        ))


class TestArtifactAiAndExportsAndLinks(unittest.TestCase):
    def test_cmd_artifact_ai_returns_cross_checked_and_static_cross_findings(self):
        pkg = {
            "format": "apk",
            "platform": "android",
            "manifest": {"package": "com.example.demo", "permissions": ["android.permission.READ_CONTACTS"]},
            "packages": ["com.umeng.analytics"],
            "assets": ["assets/umeng_common_network_utils.properties"],
        }
        artifact = dict(pkg, findings=judge.evaluate(pkg, "android", policy=None), crossChecked=False)
        res = privacy_cli.cmd_artifact_ai({
            "artifact": artifact,
            "platform": "android",
            "policy": "本隐私政策说明我们仅收集您的昵称用于展示。",
            "apiKey": "",
        })
        self.assertTrue(res.get("ok"))
        self.assertTrue(res.get("crossChecked"))
        ev_all = " ".join(e for f in res["findings"] for e in (f.get("evidence") or []))
        self.assertIn("政策全文未出现", ev_all)

    def test_xlsx_prevents_formula_injection_and_manages_borders_and_trailing_rows(self):
        rules_wx = load_rules("weixin")
        rmap_wx = {r.no: r for r in rules_wx}
        fds_wx = [
            Finding(no=rules_wx[0].no, conclusion=NONCONFORM, process="=== 测试 ===", advice="=HYPERLINK('http://x')"),
            Finding(no=rules_wx[1].no, conclusion=NONCONFORM, process="p2", advice="a2"),
            Finding(no=rules_wx[2].no, conclusion=NONCONFORM, process="p3", advice="a3"),
        ] + [Finding(no=r.no, conclusion=CONFORM, process="ok", advice="无") for r in rules_wx[3:]]

        with tempfile.TemporaryDirectory() as td:
            xp = os.path.join(td, "wx.xlsx")
            XlsxBuilder("weixin").build(xp, fds_wx, rmap_wx, "=测试产品")
            ws = load_workbook(xp, data_only=False)["Sheet1"]
            self.assertEqual(ws["A1"].data_type, "s")
            self.assertEqual(ws["B3"].data_type, "s")
            self.assertEqual(ws["J3"].data_type, "s")
            self.assertEqual(ws["K3"].data_type, "s")
            for row_idx in (3, 4, 5):
                b = ws.cell(row=row_idx, column=1).border
                self.assertTrue(bool(b and (b.left.style or b.right.style or b.top.style or b.bottom.style)))

            rules_an = load_rules("android")
            rmap_an = {r.no: r for r in rules_an}
            fds_an = [Finding(no=rules_an[0].no, conclusion=NONCONFORM, process="p1", advice="a1")] + [
                Finding(no=r.no, conclusion=CONFORM, process="ok", advice="无") for r in rules_an[1:]
            ]
            xa = os.path.join(td, "an.xlsx")
            XlsxBuilder("android").build(xa, fds_an, rmap_an, "示例应用")
            wsa = load_workbook(xa, data_only=False)["Sheet1"]
            self.assertEqual(wsa.max_row, 3)

    def test_docx_writes_update_fields_on_android_and_miniapp(self):
        for plat in ("android", "miniapp"):
            rules = load_rules(plat)
            rmap = {r.no: r for r in rules}
            fds = [Finding(no=r.no, conclusion=CONFORM, process="ok", advice="无") for r in rules]
            with tempfile.TemporaryDirectory() as td:
                dp = os.path.join(td, f"{plat}.docx")
                ReportBuilder(plat).build(dp, fds, rmap, {"name": "示例应用"}, "示例应用")
                d = docx.Document(dp)
                upd = d.settings.element.find(qn("w:updateFields"))
                self.assertIsNotNone(upd, f"{plat} should set updateFields")
                self.assertEqual(upd.get(qn("w:val")), "true")

    def test_links_do_not_hit_children_rule_on_weixin_and_separate_app_vs_sdk_broken(self):
        rules = load_rules("weixin")
        findings = [Finding(no=r.no, conclusion=CONFORM, process="ok", advice="无", auto=True) for r in rules]
        by_no = {f.no: f for f in findings}
        report = {
            "enabled": True,
            "counts": {"totalFound": 1, "probed": 1, "broken": 1},
            "items": [{
                "url": "https://example.com/old-policy",
                "finalUrl": "https://example.com/old-policy",
                "role": "app_policy",
                "source": "policy_text",
                "subject": "历史政策页",
                "status": "broken",
                "statusLabel": "无法访问",
                "httpStatus": 404,
                "isHttps": True,
            }],
        }
        matched = links_mod.match_links_to_rules(rules, report)
        self.assertIn("5.1.1.2", matched)
        self.assertNotIn("5.1.1.3", matched)

        touched = links_mod.apply_link_notes(findings, rules, report, ai_used=False)
        self.assertIn("5.1.1.2", touched)
        self.assertNotIn("5.1.1.3", touched)
        self.assertEqual(by_no["5.1.1.3"].conclusion, CONFORM)
        # app_policy 404 should NOT downgrade SDK list disclosure rule
        from privacy_compliance import sdk as sdk_mod
        sdk_list_rules = [r.no for r in rules if sdk_mod.is_sdk_list_rule(r)]
        for sno in sdk_list_rules:
            self.assertEqual(by_no[sno].conclusion, CONFORM)
            self.assertNotIn("【链接核验】", by_no[sno].process)

    def test_enrich_locate_exact_offset_across_blank_lines(self):
        prefix = "\n\n\n".join("第一章 导言段落%d：" % i + ("甲乙丙丁" * 15) for i in range(40))
        target = "\n\n\n第八章 信息存储与保护\n【存储】   我们仅在达成本政策所述目的所需的最短期限内保留您的个人信息。"
        full = prefix + target
        paras = [x.strip() for x in full.splitlines() if x.strip()]
        secs, heads = _split_sections(paras, False, [])
        pol = Policy(path="", name="test", full_text=full, paragraphs=paras,
                     sections=secs, headings=heads, n_chars=len(_norm(full)))
        heading, excerpt = enrich._locate(pol, "【存储】 我们仅在达成本政策所述目的所需的最短期限内")
        self.assertEqual(heading, "第八章 信息存储与保护")
        self.assertIn("最短期限", excerpt)


@unittest.skipUnless(shutil.which("node"), "node not available")
class TestFrontendBootPersistence(unittest.TestCase):
    def test_boot_preserves_local_storage_and_supports_keyless_ollama(self):
        app_js = str(REPO / "webui" / "static" / "app.js")
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const appSrc = fs.readFileSync(process.argv[1], "utf8");

function makeEnv(ls) {
  const els = {};
  const getEl = (id) => {
    if (!els[id]) {
      els[id] = {
        id, value: "", checked: id === "probeLinks" || id === "useAi",
        textContent: "", innerHTML: "", className: "", disabled: false,
        options: [], style: {},
        classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
        appendChild(c) { if (c && c.value !== undefined) this.options.push(c); return c; },
        replaceChildren() {}, addEventListener() {}, dispatchEvent() {}, setAttribute() {},
        scrollIntoView() {},
      };
    }
    return els[id];
  };
  const ctx = {
    console, setTimeout: () => 1, clearTimeout: () => {},
    TextEncoder, TextDecoder, Uint8Array, DataView, Blob, AbortController, URL,
    Event: class { constructor(t) { this.type = t; } },
    addEventListener() {}, scrollTo() {},
    localStorage: {
      getItem: (k) => (k in ls ? ls[k] : null),
      setItem: (k, v) => { ls[k] = String(v); },
    },
    fetch: async (url, opts) => ({
      status: 200,
      async json() {
        if (url.endsWith("/health")) {
          return {
            ok: true, version: "2.0.3-beta", python: "3.12.14", outDir: "/tmp/out",
            providers: {
              deepseek: { label: "DeepSeek", baseUrl: "https://api.deepseek.com", default: "deepseek-chat", models: ["deepseek-chat", "deepseek-reasoner"] },
              ollama: { label: "本地 Ollama", baseUrl: "http://127.0.0.1:11434/v1", default: "qwen2.5:7b", models: ["qwen2.5:7b"], requiresKey: false },
              custom: { label: "自定义", baseUrl: "", default: "", models: [] },
            },
          };
        }
        if (url.endsWith("/probe")) return { ok: true, checks: [] };
        if (url.endsWith("/beta")) return { ok: true, enabled: true };
        if (url.endsWith("/analyze")) {
          ctx._lastAnalyze = JSON.parse(opts.body);
          return { ok: true, platform: "weixin", standard: "strict", rows: [], worklist: [], worklistStats: {}, policy: { chars: 10 }, ai: { used: false } };
        }
        return { ok: true };
      },
    }),
    document: {
      getElementById: getEl,
      createElement: () => getEl("_anon_" + Math.random()),
      addEventListener: (ev, fn) => { if (ev === "DOMContentLoaded") ctx._onReady = fn; },
    },
    window: null, navigator: {},
  };
  ctx.window = ctx;
  ctx.els = els;
  vm.createContext(ctx);
  vm.runInContext(appSrc, ctx);
  return ctx;
}

(async () => {
  const ls = {
    "pc-model-settings": JSON.stringify({
      provider: "deepseek",
      baseUrl: "https://my-gateway.example.com/v1",
      apiKey: "dummy-saved-key",
      model: "deepseek-reasoner",
      betaUseAi: true,
      probeLinks: false,
    }),
  };
  const r1 = makeEnv(ls);
  await r1._onReady();
  const r2 = makeEnv(ls);
  await r2._onReady();
  assert.strictEqual(r2.els.apiKey.value, "dummy-saved-key");
  assert.strictEqual(r2.els.baseUrl.value, "https://my-gateway.example.com/v1");
  assert.strictEqual(r2.els.model.value, "deepseek-reasoner");
  assert.strictEqual(r2.els.betaUseAi.checked, true);
  assert.strictEqual(r2.els.probeLinks.checked, false);

  // Verify keyless ollama sends useAi=true when apiKey is blank
  const ls2 = {
    "pc-model-settings": JSON.stringify({
      provider: "ollama",
      baseUrl: "http://127.0.0.1:11434/v1",
      apiKey: "",
      model: "qwen2.5:7b",
      betaUseAi: true,
      probeLinks: true,
    }),
  };
  const r3 = makeEnv(ls2);
  await r3._onReady();
  r3.document.getElementById("policyText").value = "测试政策正文";
  r3.document.getElementById("productName").value = "测试对象";
  r3.document.getElementById("platform").value = "weixin";
  r3.document.getElementById("standard").value = "strict";
  r3.document.getElementById("useAi").checked = true;
  await r3.document.getElementById("btnAnalyze").onclick();
  assert.strictEqual(r3._lastAnalyze.useAi, true);
  console.log("OK");
})().catch((e) => { console.error(e); process.exit(1); });
"""
        proc = subprocess.run(["node", "-e", script, app_js], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
