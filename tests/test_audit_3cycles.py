# -*- coding: utf-8 -*-
"""3-Cycle Post-Stage-2 (v2.0.4-beta) Bug Audit & Fix Regression Tests."""
from __future__ import annotations

import http.client
import json
import socket
import subprocess
import sys
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import ai_judge as pkg_ai_judge  # noqa: E402
from privacy_compliance import ai as ai_mod  # noqa: E402
from privacy_compliance import engine as engine_mod  # noqa: E402
from privacy_compliance.policy import Policy, _norm, _split_sections  # noqa: E402
from webui import server as web_server  # noqa: E402


def _make_policy(text: str = "示例隐私政策正文。\n发布日期：2026年12月01日\n我们收集手机号用于登录。") -> Policy:
    p = Policy(path="", name="audit_test")
    p.full_text = text
    p.n_chars = len(_norm(text))
    p.paragraphs = [x.strip() for x in text.splitlines() if x.strip()]
    p.sections, p.headings = _split_sections(p.paragraphs, False, [])
    return p


class TestCycle1Fixes(unittest.TestCase):
    def test_c1_1_thread_safe_caches_and_partial_batch_dedup(self):
        # 16 threads hammering both LRU caches simultaneously
        ai_mod._CACHE.clear()
        pkg_ai_judge._CACHE.clear()
        errors = []

        def worker(tid: int):
            try:
                for i in range(60):
                    k = f"k-{tid % 4}-{i % 15}"
                    ai_mod._cache_put(k, {"v": i, "tid": tid})
                    got = ai_mod._cache_get(k)
                    if got is not None:
                        got["mutated"] = True
                        self.assertNotIn("mutated", ai_mod._cache_get(k) or {})
                    pkg_ai_judge._cache_merge("shared", {f"r{tid}_{i}": {"conclusion": "符合"}})
                    _ = pkg_ai_judge._cache_get("shared")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(16)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        self.assertEqual(errors, [])

        # Partial-batch cache dedup in ai_judge.adjudicate
        pkg_ai_judge._CACHE.clear()
        pkg = {"format": "apk", "bundleId": "org.example.c1", "versionName": "1.0", "size": 10}
        rules_by_no = {r.no: r for r in engine_mod.load_rules("android")}
        findings = [
            {"no": "5.1.3.1", "title": "t1", "suggested": "需实测", "confidence": "high", "evidence": ["e1"]},
            {"no": "5.1.3.2", "title": "t2", "suggested": "需实测", "confidence": "high", "evidence": ["e2"]},
            {"no": "5.1.3.3", "title": "t3", "suggested": "需实测", "confidence": "high", "evidence": ["e3"]},
        ]
        brief = pkg_ai_judge.default_report_standard("android")
        enriched_t = []
        for f in findings:
            r = rules_by_no.get(f["no"])
            g = dict(f)
            if r is not None:
                g["requirement"] = getattr(r, "requirement", "") or ""
                g["standard"] = getattr(r, "standard", "") or ""
                g["title"] = g.get("title") or getattr(r, "title", "")
            enriched_t.append(g)
        import hashlib as _hl
        target_digest = _hl.sha1(json.dumps(
            [(f.get("no"), f.get("suggested"), f.get("confidence"), (f.get("evidence") or [])[:4]) for f in enriched_t],
            ensure_ascii=False,
        ).encode("utf-8")).hexdigest()[:8]
        key = pkg_ai_judge._cache_key(
            pkg, "android", "mock-c1", "strict", brief, "", "",
            base_url="http://127.0.0.1:1/v1", target_digest=target_digest,
        )
        pkg_ai_judge._cache_put(key, {
            "5.1.3.1": {"conclusion": "符合", "reason": "cached", "evidence": "", "advice": "无", "confidence": 0.9, "by": "ai"}
        })
        seen_nos = []

        class _FakeClient:
            def chat(self, msgs, **kw):
                txt = msgs[-1]["content"]
                for no in ("5.1.3.1", "5.1.3.2", "5.1.3.3"):
                    if f"【{no}】" in txt:
                        seen_nos.append(no)
                return json.dumps({
                    "items": [
                        {"no": "5.1.3.2", "conclusion": "符合", "reason": "r", "evidence": "e2", "advice": "无", "confidence": 0.8},
                        {"no": "5.1.3.3", "conclusion": "待核实", "reason": "r", "evidence": "e3", "advice": "测", "confidence": 0.7},
                    ]
                })

        with mock.patch.object(pkg_ai_judge, "_client", return_value=_FakeClient()):
            pkg_ai_judge.adjudicate(
                pkg, "android", findings, rules_by_no, api_key="",
                base_url="http://127.0.0.1:1/v1", model="mock-c1", batch_size=2,
            )
        self.assertNotIn("5.1.3.1", seen_nos)
        self.assertCountEqual(seen_nos, ["5.1.3.2", "5.1.3.3"])
        cached_after = pkg_ai_judge._cache_get(key)
        self.assertEqual(set(cached_after.keys()), {"5.1.3.1", "5.1.3.2", "5.1.3.3"})

        # total_steps == 0 case (all manual rules) must report total >= 1
        prog_calls = []
        manual_rules = [r for r in engine_mod.load_rules("weixin") if getattr(r, "mode", "") == "manual"][:2]
        ai_mod.adjudicate(
            _make_policy(), manual_rules, api_key="",
            base_url="http://127.0.0.1:1/v1", model="mock-c1",
            progress=lambda d, t, m: prog_calls.append((d, t, m)),
        )
        self.assertTrue(prog_calls)
        self.assertGreaterEqual(prog_calls[0][1], 1)

    def test_c1_2_strip_think_orphan_close_and_valid_json_guard(self):
        # vLLM/SGLang prompt-prefixed orphan </think>
        cleaned, had = ai_mod._strip_think_blocks('draft {"no":"bad"}</think>\n{"items":[{"no":"1"}]}')
        self.assertTrue(had)
        self.assertEqual(cleaned, '{"items":[{"no":"1"}]}')

        # <thinking>...</thinking> tags
        cleaned2, had2 = ai_mod._strip_think_blocks('<thinking>step1</thinking>{"ok":true}')
        self.assertTrue(had2)
        self.assertEqual(cleaned2, '{"ok":true}')

        # Valid JSON containing literal </think> inside evidence MUST NOT be mangled
        valid = json.dumps({"items": [{"no": "1", "evidence": "包含 </think> 字面量示例"}]}, ensure_ascii=False)
        cleaned3, had3 = ai_mod._strip_think_blocks(valid)
        self.assertFalse(had3)
        self.assertEqual(cleaned3, valid)

    def test_c1_3_node_attach_stderr_progress_utf8_split(self):
        script = r"""
const fs = require("fs");
const EventEmitter = require("events");
const { StringDecoder } = require("node:string_decoder");
const src = fs.readFileSync("index.js", "utf8");
const m = src.match(/function attachStderrProgress[\s\S]*?\n\}/);
if (!m) throw new Error("attachStderrProgress not found");
const fn = new Function("StringDecoder", m[0] + "; return attachStderrProgress;")(StringDecoder);
const child = { stderr: new EventEmitter() };
const events = [];
const errChunks = [];
const flush = fn(child, (e) => events.push(e), errChunks);
const full = Buffer.from('@@PROGRESS@@{"text":"正在研判"}\n', "utf8");
// Split right in the middle of the 3-byte UTF-8 char "正" (0xE6 0xAD 0xA3)
const idx = full.indexOf(Buffer.from("正", "utf8"));
child.stderr.emit("data", full.subarray(0, idx + 1));
child.stderr.emit("data", full.subarray(idx + 1, idx + 2));
child.stderr.emit("data", full.subarray(idx + 2));
flush();
if (events.length !== 1 || events[0].text !== "正在研判") {
  throw new Error("UTF-8 split corrupted: " + JSON.stringify(events));
}
console.log("UTF8_SPLIT_OK");
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("UTF8_SPLIT_OK", proc.stdout)

    def test_c1_5_ndjson_stream_disconnect_triggers_cancel_and_head_empty(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        canceled_at = []
        started = threading.Event()

        def slow_cmd(req, progress_cb=None, cancel_event=None):
            progress_cb({"phase": "ai", "done": 0, "total": 1, "percent": 10, "text": "working"})
            started.set()
            t0 = time.monotonic()
            while time.monotonic() - t0 < 4.0:
                if cancel_event is not None and cancel_event.is_set():
                    canceled_at.append(time.monotonic() - t0)
                    return {"ok": False, "code": "cancelled", "cancelled": True}
                time.sleep(0.05)
            return {"ok": True}

        try:
            with mock.patch.object(web_server.privacy_cli, "cmd_analyze", side_effect=slow_cmd):
                # Test TCP close mid-stream cancels promptly
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                body = b"{}"
                req = (
                    b"POST /api/analyze?stream=1 HTTP/1.1\r\n"
                    + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                    + b"Content-Type: application/json\r\n"
                    + b"Accept: application/x-ndjson\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                s.sendall(req)
                self.assertTrue(started.wait(timeout=2.0))
                s.close()
                deadline = time.monotonic() + 2.0
                while not canceled_at and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertTrue(canceled_at, "server did not cancel on client TCP close")
                self.assertLess(canceled_at[0], 1.5)

                # Test HEAD does not hang or emit chunked body
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                try:
                    conn.request("HEAD", "/api/health")
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    self.assertEqual(resp.read(), b"")
                finally:
                    conn.close()
        finally:
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=3)

    def test_c1_6_7_frontend_safari_nonjson_and_beta_isolation(self):
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEl(tag) {
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "", textContent: "", value: "", checked: false, disabled: false,
    style: {}, children: [], attrs: {}, listeners: {}, options: [], files: [],
    classList: {
      _s: new Set(["hidden"]),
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
const getEl = (id) => (els[id] = els[id] || makeEl("div"));
getEl("platform").options = [{ value: "weixin" }, { value: "android" }];
getEl("platform").value = "weixin";
getEl("standard").value = "strict";
getEl("policyText").value = "示例政策正文";
getEl("productName").value = "产品A";

let fetchImpl = async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) });
const winListeners = {};
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, Blob, TextEncoder, TextDecoder, AbortController,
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
  scrollY: 0, innerHeight: 800,
  addEventListener: (k, fn) => { (winListeners[k] = winListeners[k] || []).push(fn); },
  fetch: (u, i) => fetchImpl(u, i),
};
sandbox.window = sandbox;
vm.createContext(sandbox);
const appSrc = fs.readFileSync("webui/static/app.js", "utf8");
vm.runInContext(
  appSrc.replace('document.addEventListener("DOMContentLoaded", boot);', 'globalThis.__api = { state, betaParse, analyze, newProject };'),
  sandbox
);
const { state, betaParse, analyze, newProject } = sandbox.__api;

(async () => {
  // 1) Safari-style SyntaxError on HTTP 413 in betaParse
  getEl("betaFile").files = [{ name: "big.apk", size: 1024 }];
  fetchImpl = async () => ({
    ok: false, status: 413,
    headers: { get: () => "text/html" },
    json: async () => { throw new SyntaxError("The string did not match the expected pattern."); },
  });
  await betaParse();
  assert.ok(getEl("betaResult").textContent.includes("超过服务端上限"), "expected 413 hint, got: " + getEl("betaResult").textContent);

  // 2) Safari-style SyntaxError on HTTP 502 in analyze
  fetchImpl = async () => ({
    ok: false, status: 502,
    headers: { get: () => "text/html" },
    json: async () => { throw new SyntaxError("The string did not match the expected pattern."); },
  });
  await analyze();
  assert.ok(getEl("toast").textContent.includes("HTTP 502"), "expected 502 toast, got: " + getEl("toast").textContent);

  // 3) betaParse blocked while analyze is busy
  state.busy = "analyze";
  await betaParse();
  assert.ok(getEl("toast").textContent.includes("正在执行合规检测"), "expected busy block toast");
  state.busy = "";

  // 4) newProject() mid-betaParse aborts stream and prevents artifact / package leak
  let aborted = false;
  let releaseBeta;
  fetchImpl = async (u, init) => new Promise((resolve) => {
    init.signal.addEventListener("abort", () => { aborted = true; });
    releaseBeta = () => resolve({
      ok: true, status: 200,
      headers: { get: () => "application/json" },
      json: async () => ({ ok: true, format: "apk", platform: "android", manifest: { package: "org.leak.app" }, findings: [] }),
    });
  });
  const pendingBeta = betaParse();
  await new Promise((r) => setTimeout(r, 15));
  assert.strictEqual(state.busy, "beta");
  newProject();
  assert.strictEqual(aborted, true, "newProject should abort active betaParse");
  releaseBeta();
  await pendingBeta;
  assert.strictEqual(state.artifact, null, "stale betaParse leaked state.artifact into newProject");
  assert.strictEqual(getEl("i_package").value, "", "stale betaParse leaked i_package into newProject");
  console.log("FRONTEND_C1_OK");
})();
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("FRONTEND_C1_OK", proc.stdout)


class TestCycle2Fixes(unittest.TestCase):
    def test_c2_1_reasoning_model_test_connection_budget(self):
        from http.server import BaseHTTPRequestHandler
        seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                seen.append(payload)
                budget = payload.get("max_completion_tokens") or payload.get("max_tokens") or 0
                if budget < 1024:
                    out = json.dumps({
                        "choices": [{"message": {"content": "", "reasoning_content": "thinking..."}, "finish_reason": "length"}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": budget},
                    }).encode("utf-8")
                else:
                    out = json.dumps({
                        "choices": [{"message": {"content": "连接正常"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 10, "completion_tokens": 20},
                    }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/v1"
            res = ai_mod.test_connection("sk-test", base_url=url, model="deepseek-reasoner", timeout=10)
            self.assertTrue(res["ok"])
            self.assertEqual(res["reply"], "连接正常")
            self.assertEqual(seen[-1]["max_tokens"], 2048)

            sys.path.insert(0, str(ROOT / "scripts"))
            import privacy_cli
            res2 = privacy_cli.cmd_test_model({"apiKey": "sk-test", "baseUrl": url, "model": "o3-mini"})
            self.assertTrue(res2["ok"])
            self.assertEqual(seen[-1]["max_tokens"], 2048)
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)

    def test_c2_2_base_url_endpoint_normalization_and_keyless_list_models(self):
        from http.server import BaseHTTPRequestHandler
        from privacy_compliance import providers

        self.assertEqual(providers.normalize_base_url("https://api.deepseek.com/v1/chat/completions/"), "https://api.deepseek.com/v1")
        self.assertEqual(providers.normalize_base_url("https://api.openai.com/v1/models"), "https://api.openai.com/v1")
        self.assertEqual(providers.normalize_base_url("https://example.org/v1/completions"), "https://example.org/v1")
        self.assertEqual(ai_mod.resolve_model("https://api.deepseek.com/v1", ""), "deepseek-chat")
        self.assertEqual(ai_mod.resolve_model("https://api.deepseek.com/v1/chat/completions", ""), "deepseek-chat")

        with mock.patch("urllib.request.urlopen") as m_open:
            got = ai_mod.list_models("", base_url="https://api.deepseek.com")
            self.assertFalse(got["ok"])
            self.assertEqual(got["error"], "未提供 API Key")
            m_open.assert_not_called()

        seen_paths = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                seen_paths.append(self.path)
                out = json.dumps({"data": [{"id": "m1"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_POST(self):
                seen_paths.append(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                out = json.dumps({"choices": [{"message": {"content": '{"ok":true}'}, "finish_reason": "stop"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            base = f"http://127.0.0.1:{srv.server_address[1]}/v1"
            lm = ai_mod.list_models("sk-test", base_url=base + "/models", timeout=5)
            self.assertTrue(lm["ok"])
            self.assertEqual(lm["models"], ["m1"])
            c = ai_mod.DeepSeekClient("sk-test", base_url=base + "/chat/completions", model="m1", timeout=5)
            self.assertEqual(c.chat([{"role": "user", "content": "hi"}]), '{"ok":true}')
            self.assertEqual(seen_paths, ["/v1/models", "/v1/chat/completions"])
        finally:
            srv.shutdown()
            srv.server_close()
            th.join(timeout=3)

    def test_c2_3_cross_check_refresh_on_policy_change_and_deferred_ai(self):
        import base64
        import io
        import zipfile
        sys.path.insert(0, str(ROOT / "scripts"))
        import privacy_cli

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
            zf.writestr("lib/arm64-v8a/libAMapSDK_MAP_v10.so", b"\x7fELF")
        apk_b64 = base64.b64encode(buf.getvalue()).decode("ascii")

        policy_a = "本应用隐私政策。我们收集手机号用于登录，不涉及其他第三方。"
        policy_b = "本应用隐私政策。我们接入了高德地图 SDK（阿里巴巴 / 高德），用于提供地图定位服务。"

        art = privacy_cli.cmd_artifact_parse({
            "dataBase64": apk_b64, "name": "test.apk",
            "platform": "android", "policy": policy_a, "useAi": False,
        })
        self.assertTrue(art["crossChecked"])
        self.assertFalse(art["aiCrossChecked"])
        ev_a = " ".join(
            str(e) for f in art["findings"] if f.get("kind") in ("sdk", "cross")
            for e in (f.get("evidence") or [])
        )
        self.assertIn("高德", ev_a)
        self.assertIn("政策全文未出现", ev_a)

        # Re-running cmd_analyze with Policy B on the same artifact MUST re-evaluate static findings
        an_b = privacy_cli.cmd_analyze({
            "text": policy_b, "platform": "android", "artifact": art, "useAi": False,
        })
        self.assertTrue(an_b["ok"])
        cross_b = [
            " ".join(str(e) for e in ((r.get("pkg") or {}).get("evidence") or []))
            for r in an_b["rows"] if r.get("pkg")
        ]
        self.assertFalse(any("政策全文未出现" in s for s in cross_b), f"stale cross finding leaked: {cross_b}")

        # Frontend VM: deferred /artifact/ai when betaUseAi was off, and policy edit marks artifact dirty
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEl(tag) {
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "", textContent: "", value: "", checked: false, disabled: false,
    style: {}, children: [], attrs: {}, listeners: {}, options: [], files: [],
    classList: {
      _s: new Set(["hidden"]),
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
const getEl = (id) => (els[id] = els[id] || makeEl("div"));
getEl("platform").options = [{ value: "android" }];
getEl("platform").value = "android";
getEl("standard").value = "strict";
getEl("policyText").value = "政策A正文";
getEl("productName").value = "产品A";
getEl("useAi").checked = true;
getEl("apiKey").value = "sk-test";

const calls = [];
const sandbox = {
  console, setTimeout, clearTimeout, setInterval, clearInterval,
  URL, Blob, TextEncoder, TextDecoder, AbortController,
  Event: class Event { constructor(t) { this.type = t; } },
  MutationObserver: class MO { observe() {} },
  requestAnimationFrame: (fn) => fn(),
  localStorage: { _d: {}, getItem(k) { return this._d[k] || null; }, setItem(k, v) { this._d[k] = v; } },
  document: {
    documentElement: makeEl("html"),
    body: { scrollHeight: 1000 },
    getElementById: getEl,
    createElement: makeEl,
    addEventListener: () => {},
  },
  location: { origin: "http://127.0.0.1:8765" },
  scrollY: 0, innerHeight: 800,
  addEventListener: () => {},
  fetch: async (u) => {
    calls.push(String(u));
    if (String(u).endsWith("/artifact/ai")) {
      return {
        ok: true, status: 200,
        headers: { get: () => "application/json" },
        json: async () => ({ ok: true, findings: [], crossChecked: true, ai: { used: true } }),
      };
    }
    return {
      ok: true, status: 200,
      headers: { get: () => "application/json" },
      json: async () => ({ ok: true, platform: "android", standard: "strict", rows: [], policy: {} }),
    };
  },
};
sandbox.window = sandbox;
vm.createContext(sandbox);
const appSrc = fs.readFileSync("webui/static/app.js", "utf8");
vm.runInContext(
  appSrc.replace('document.addEventListener("DOMContentLoaded", boot);', 'globalThis.__api = { state, analyze, boot };'),
  sandbox
);
const { state, analyze, boot } = sandbox.__api;

(async () => {
  await boot();
  // Case A: crossChecked=true from static parse, but aiCrossChecked=false
  calls.length = 0;
  state.artifact = { format: "apk", platform: "android", findings: [], crossChecked: true, aiCrossChecked: false };
  await analyze();
  assert.ok(calls.some((u) => u.endsWith("/artifact/ai")), "expected deferred /artifact/ai call");
  assert.strictEqual(state.artifact.aiCrossChecked, true);

  // Case B: editing policyText marks artifact dirty -> next analyze re-runs /artifact/ai
  calls.length = 0;
  getEl("policyText").value = "政策B正文（新增高德定位 SDK）";
  getEl("policyText").dispatchEvent({ type: "input" });
  assert.strictEqual(state.artifact.crossChecked, false);
  await analyze();
  assert.ok(calls.some((u) => u.endsWith("/artifact/ai")), "expected /artifact/ai after policy edit");
  console.log("C2_3_VM_OK");
})();
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("C2_3_VM_OK", proc.stdout)

    def test_c2_4_frontend_readfile_rejects_bad_ext_and_surfaces_parse_error(self):
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEl(tag) {
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "", textContent: "", value: "", checked: false, disabled: false,
    style: {}, children: [], attrs: {}, listeners: {}, options: [], files: [],
    classList: {
      _s: new Set(["hidden"]),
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
    dispatchEvent(ev) { for (const fn of (this.listeners[ev.type] || [])) fn(ev); },
    querySelectorAll() { return []; },
  };
}
const els = {};
const getEl = (id) => (els[id] = els[id] || makeEl("div"));
getEl("policyText").value = "已有政策内容";

class FakeFileReader {
  readAsDataURL(f) {
    this.result = "data:application/pdf;base64,JVBERi0x";
    if (this.onload) this.onload();
  }
}

const sandbox = {
  console, setTimeout, clearTimeout, AbortController,
  FileReader: FakeFileReader,
  Uint8Array, atob: (s) => Buffer.from(s, "base64").toString("binary"),
  localStorage: { _d: {}, getItem(k) { return this._d[k] || null; }, setItem(k, v) { this._d[k] = v; } },
  document: { getElementById: getEl, createElement: makeEl, addEventListener: () => {} },
  location: { origin: "http://127.0.0.1:8765" },
  addEventListener: () => {},
  fetch: async (u) => {
    if (String(u).endsWith("/policy")) {
      return { ok: true, status: 400, json: async () => ({ ok: false, error: "PDF 已加密" }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  },
};
sandbox.window = sandbox;
vm.createContext(sandbox);
const appSrc = fs.readFileSync("webui/static/app.js", "utf8");
vm.runInContext(
  appSrc.replace('document.addEventListener("DOMContentLoaded", boot);', 'globalThis.__api = { state, readFile };'),
  sandbox
);
const { state, readFile } = sandbox.__api;

(async () => {
  state.policy = { fileName: "old.txt", text: "已有政策内容" };
  readFile({ name: "bad.doc", size: 1200 });
  assert.strictEqual(getEl("policyText").value, "已有政策内容");
  assert.strictEqual(state.policy.fileName, "old.txt");
  assert.ok(getEl("toast").textContent.includes("不支持的文件格式"));

  readFile({ name: "broken.pdf", size: 2048 });
  await new Promise((r) => setTimeout(r, 20));
  assert.strictEqual(state.policy, null);
  assert.strictEqual(getEl("fileName").textContent, "");
  assert.ok(getEl("toast").textContent.includes("PDF 已加密"), "got: " + getEl("toast").textContent);
  console.log("C2_4_OK");
})();
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("C2_4_OK", proc.stdout)

    def test_c2_5_node_artifact_stream_201mb_returns_413_not_truncated(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as tmp_home:
            script = r"""
import { Readable } from "node:stream";
import assert from "node:assert/strict";
import { apply } from "./index.js";

const routes = new Map();
const ctx = {
  logger: { warn() {}, info() {}, error() {} },
  effect(fn) { fn(); },
  webServer: { register(r) { routes.set(r.path, r.handler); return () => {}; } },
  tools: { register() { return () => {}; } },
};
apply(ctx, {});
const handler = routes.get("/api/dsh-privacy-compliance/artifact/parse-stream");
assert.ok(handler, "parse-stream route missing");

const opts = Buffer.from(JSON.stringify({ name: "big.apk" }), "utf8");
const head = Buffer.alloc(4);
head.writeUInt32BE(opts.length, 0);
const prefix = Buffer.concat([head, opts]);
const declared = prefix.length + 601 * 1024 * 1024;

const req = Readable.from([prefix]);
req.method = "POST";
req.url = "/api/dsh-privacy-compliance/artifact/parse-stream";
req.socket = { remoteAddress: "127.0.0.1" };
req.headers = { host: "127.0.0.1:8765", "content-length": String(declared) };

let statusCode = 0;
let rawBody = "";
const res = {
  writeHead(code) { statusCode = code; },
  end(data) { rawBody += String(data || ""); },
};

await handler(req, res);
const parsed = JSON.parse(rawBody);
assert.strictEqual(statusCode, 413, `expected 413, got ${statusCode}: ${rawBody}`);
assert.strictEqual(parsed.code, "too-large");
console.log("C2_5_413_OK");
"""
            env = dict(os.environ)
            env["HOME"] = tmp_home
            env["BETA_PACKAGE_ANALYSIS_ENABLED"] = "1"
            proc = subprocess.run(
                ["node", "--input-type=module", "-e", script],
                cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("C2_5_413_OK", proc.stdout)

    def test_c2_6_concurrent_project_save_and_patch_race_free(self):
        import tempfile
        from privacy_compliance import projects as store
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(store, "DIR", td):
                pid = "concurrent_pid_01"
                store.save({"id": pid, "name": "init", "platform": "weixin", "overrides": {}})
                errors = []

                def worker(tid: int):
                    try:
                        for i in range(15):
                            store.patch(pid, {
                                "overrides": {f"5.1.{tid}.{i}": {"conclusion": "符合"}},
                                "productName": f"prod_{tid}_{i}",
                            })
                    except Exception as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=worker, args=(t,)) for t in range(16)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join()
                self.assertEqual(errors, [])
                rec = store.load(pid)
                self.assertIsInstance(rec, dict)
                self.assertEqual(len(rec["overrides"]), 16 * 15)
                leftover = [fn for fn in Path(td).iterdir() if fn.name.endswith(".tmp")]
                self.assertEqual(leftover, [])

    def test_c2_7_override_nonconform_to_conform_clears_stale_advice(self):
        import tempfile
        import docx
        from privacy_compliance.docx_writer import ReportBuilder
        sys.path.insert(0, str(ROOT / "scripts"))
        import privacy_cli

        # CLI cmd_analyze + DOCX export
        rules = engine_mod.load_rules("weixin")
        r_target = next(r for r in rules if r.no == "5.1.1.1")
        an = privacy_cli.cmd_analyze({
            "text": "极短政策正文。",
            "platform": "weixin",
            "overrides": {r_target.no: {"conclusion": "符合"}},
        })
        row = next(r for r in an["rows"] if r["no"] == r_target.no)
        self.assertEqual(row["conclusion"], "符合")
        self.assertEqual(row["advice"], "无")

        with tempfile.TemporaryDirectory() as td:
            out_docx = str(Path(td) / "c2_7.docx")
            fds = [
                engine_mod.Finding(
                    no=r["no"], conclusion=r["conclusion"], process=r["process"],
                    advice=r["advice"], evidence=r["evidence"], auto=r["auto"], note=r["note"],
                )
                for r in an["rows"]
            ]
            ReportBuilder("weixin").build(out_docx, fds, {r.no: r for r in rules}, {"name": "测试"}, "测试")
            doc = docx.Document(out_docx)
            # Confirm the overridden item table advice cell is "无"
            found_无 = False
            for tbl in doc.tables:
                if len(tbl.rows) == 5 and len(tbl.columns) == 2 and tbl.rows[0].cells[0].text.strip() == "要求" and r_target.requirement[:10] in tbl.rows[0].cells[1].text:
                    self.assertEqual(tbl.rows[4].cells[1].text.strip(), "无")
                    found_无 = True
                    break
            self.assertTrue(found_无, "target item table not found in generated docx")

        # Frontend VM effectiveRows(): clears stale advice on 符合/不适用, restores when flipped back, preserves custom ov.advice
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");
const sandbox = {
  console, setTimeout, clearTimeout,
  document: { getElementById: () => ({ value: "" }), createElement: () => ({}), addEventListener: () => {} },
  location: { origin: "http://127.0.0.1:8765" },
  addEventListener: () => {},
};
sandbox.window = sandbox;
vm.createContext(sandbox);
const appSrc = fs.readFileSync("webui/static/app.js", "utf8");
vm.runInContext(
  appSrc.replace('document.addEventListener("DOMContentLoaded", boot);', 'globalThis.__api = { state, effectiveRows };'),
  sandbox
);
const { state, effectiveRows } = sandbox.__api;
state.result = {
  rows: [{ no: "5.1.1.1", conclusion: "不符合", advice: "应补充相关说明。" }],
};
state.overrides = { "5.1.1.1": { conclusion: "符合" } };
assert.strictEqual(effectiveRows()[0].advice, "无");
state.overrides = { "5.1.1.1": { conclusion: "不适用" } };
assert.strictEqual(effectiveRows()[0].advice, "无");
state.overrides = { "5.1.1.1": { conclusion: "符合", advice: "人工保留说明" } };
assert.strictEqual(effectiveRows()[0].advice, "人工保留说明");
state.overrides = { "5.1.1.1": { conclusion: "不符合" } };
assert.strictEqual(effectiveRows()[0].advice, "应补充相关说明。");
console.log("C2_7_VM_OK");
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("C2_7_VM_OK", proc.stdout)


class TestCycle3Fixes(unittest.TestCase):
    def test_c3_1_numbered_sdk_url_lines_and_heading_links_extracted(self):
        from privacy_compliance import links as links_mod
        from privacy_compliance.policy import Section
        sys.path.insert(0, str(ROOT / "scripts"))
        import privacy_cli

        txt = """四、第三方 SDK 目录
1、极光推送SDK：https://www.jiguang.cn/license/privacy
2、友盟统计SDK：https://www.umeng.com/page/policy
3、高德定位SDK：[隐私政策](https://lbs.amap.com/pages/privacy/)
"""
        p = privacy_cli._policy_from_text(txt)
        extracted = links_mod.extract_policy_links(p)
        urls = {it["url"] for it in extracted}
        self.assertIn("https://www.jiguang.cn/license/privacy", urls)
        self.assertIn("https://www.umeng.com/page/policy", urls)
        self.assertIn("https://lbs.amap.com/pages/privacy/", urls)

        # URL inside explicit Section.heading must also be extracted
        p2 = _make_policy("正文说明。")
        p2.sections = [Section(heading="附录 https://example.org/sdk-list", text="")]
        extracted2 = links_mod.extract_policy_links(p2)
        self.assertIn("https://example.org/sdk-list", {it["url"] for it in extracted2})

    def test_c3_2_ipa_filters_unsafe_zip_entry_names(self):
        import io
        import plistlib
        import zipfile
        from beta_package_analysis.ipa import parse_ipa

        buf = io.BytesIO()
        plist_bytes = plistlib.dumps({
            "CFBundleIdentifier": "org.example.safeipa",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "1",
        })
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("Payload/Demo.app/Info.plist", plist_bytes)
            zf.writestr("../../evil.txt", b"bad")
            zf.writestr("Payload/Demo.app/Frameworks/../../../bad.framework/bad", b"bad")
            zf.writestr("Payload/Demo.app/Frameworks/GoodSDK.framework/GoodSDK", b"ok")
        res = parse_ipa(buf.getvalue(), "demo.ipa")
        self.assertEqual(res["bundleId"], "org.example.safeipa")
        self.assertFalse(any(".." in e for e in res["entries"]))
        self.assertIn("GoodSDK", res["frameworks"])
        self.assertNotIn("bad", res["frameworks"])

    def test_c3_3_miniapp_and_xcprivacy_policy_cross_check_and_app_alias(self):
        from beta_package_analysis import judge as judge_mod

        apk_amap = {"format": "apk", "nativeLibs": ["lib/arm64-v8a/libAMapSDK_MAP_v10.so"]}
        self.assertTrue(any(s["id"] == "com.amap.api" for s in judge_mod._detect_sdks(apk_amap, "app")))

        wx_pkg = {
            "format": "wxapkg",
            "capabilities": [{"api": "wx.getLocation", "infoType": "位置信息", "desc": "定位", "count": 2, "declared": True}],
            "thirdParty": [{"signature": "amap", "name": "高德地图", "count": 3}],
            "policyPages": ["pages/privacy/index.wxml"],
        }
        f_miss = judge_mod.evaluate(wx_pkg, "miniapp", policy="本小程序仅收集手机号用于登录。")
        f_sdk_miss = next(f for f in f_miss if f["no"] == "5.1.3.3")
        self.assertEqual(f_sdk_miss["suggested"], "倾向不符合")
        self.assertTrue(any("政策全文未出现" in e for e in f_sdk_miss["evidence"]))
        f_info_miss = next(f for f in f_miss if f["no"] == "5.1.3.1")
        self.assertEqual(f_info_miss["kind"], "cross")
        self.assertTrue(any("小程序接口 wx.getLocation" in e for e in f_info_miss["evidence"]))

        f_hit = judge_mod.evaluate(wx_pkg, "miniapp", policy="本小程序收集位置信息，并接入高德地图提供导航。")
        f_sdk_hit = next(f for f in f_hit if f["no"] == "5.1.3.3")
        self.assertEqual(f_sdk_hit["suggested"], "倾向符合")
        self.assertFalse(any(f["no"] == "5.1.3.1" and f["kind"] == "cross" for f in f_hit))

        ios_pkg = {
            "format": "ipa",
            "privacyCollected": [{"categories": ["精确位置"]}],
            "usage": [],
            "thirdPartyFrameworks": [],
        }
        f_ios = judge_mod.evaluate(ios_pkg, "ios", policy="本应用仅收集电子邮箱。")
        f_ios_cross = next(f for f in f_ios if f["no"] == "5.1.3.1" and f["kind"] == "cross")
        self.assertTrue(any("iOS 隐私清单 精确位置" in e for e in f_ios_cross["evidence"]))

    def test_c3_4_server_artifact_stream_rejects_truncated_body_with_400(self):
        import struct
        from privacy_compliance import flag as flag_mod

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            with mock.patch.object(flag_mod, "is_enabled", return_value={"enabled": True, "source": "state", "degraded": False}):
                opts = json.dumps({"name": "trunc.apk"}).encode("utf-8")
                head = struct.pack(">I", len(opts)) + opts
                declared = len(head) + 1024
                sock = socket.create_connection(("127.0.0.1", port), timeout=5)
                try:
                    req = (
                        b"POST /api/artifact/parse-stream HTTP/1.1\r\n"
                        + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                        + b"Content-Type: application/octet-stream\r\n"
                        + f"Content-Length: {declared}\r\n\r\n".encode("ascii")
                        + head
                        + (b"X" * 50)
                    )
                    sock.sendall(req)
                    sock.shutdown(socket.SHUT_WR)
                    raw = b""
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        raw += chunk
                finally:
                    sock.close()
            header_txt, _, body_bytes = raw.partition(b"\r\n\r\n")
            self.assertIn(b" 400 ", header_txt.splitlines()[0])
            payload = json.loads(body_bytes.decode("utf-8"))
            self.assertFalse(payload["ok"])
            self.assertEqual(payload["code"], "truncated")
        finally:
            httpd.shutdown()
            httpd.server_close()
            th.join(timeout=3)

    def test_c3_5_frontend_env_dom_safe_and_client_hex3_theme(self):
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

function makeEl(tag) {
  return {
    tagName: String(tag || "DIV").toUpperCase(),
    className: "", textContent: "", value: "", checked: false, disabled: false,
    style: {}, children: [], attrs: {}, listeners: {}, options: [], files: [],
    classList: {
      _s: new Set(["hidden"]),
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
    querySelectorAll() { return []; },
    set innerHTML(v) { if (v !== "") throw new Error("unexpected raw innerHTML: " + v); this.children = []; },
    get innerHTML() { return ""; },
  };
}
const els = {};
const getEl = (id) => (els[id] = els[id] || makeEl("div"));
const xssOutDir = "<img src=x onerror=boom>";
const sandbox = {
  console, setTimeout, clearTimeout,
  localStorage: { _d: {}, getItem(k) { return this._d[k] || null; }, setItem(k, v) { this._d[k] = v; } },
  document: { getElementById: getEl, createElement: makeEl, addEventListener: () => {} },
  location: { origin: "http://127.0.0.1:8765" },
  addEventListener: () => {},
  fetch: async (u) => {
    if (String(u).endsWith("/health")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, python: "3.12", outDir: xssOutDir, providers: {} }) };
    }
    if (String(u).endsWith("/bad")) {
      return { ok: false, status: 502, json: async () => { throw new SyntaxError("bad"); } };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true, checks: [] }) };
  },
};
sandbox.window = sandbox;
vm.createContext(sandbox);
const appSrc = fs.readFileSync("webui/static/app.js", "utf8");
vm.runInContext(
  appSrc.replace('document.addEventListener("DOMContentLoaded", boot);', 'globalThis.__api = { boot, getJson };'),
  sandbox
);
(async () => {
  await sandbox.__api.boot();
  const bEl = getEl("env").children.find((c) => c.tagName === "B");
  assert.ok(bEl && bEl.textContent === xssOutDir, "expected safe text node for outDir");
  let badErr = "";
  try { await sandbox.__api.getJson("/bad"); } catch (e) { badErr = e.message; }
  assert.ok(badErr.includes("HTTP 502"), "got: " + badErr);

  // Check client.js hostIsDark with #rgb and float rgba()
  const cSrc = fs.readFileSync("client.js", "utf8");
  const m = cSrc.match(/function hostIsDark\(\)[\s\S]*?\n    \}/);
  assert.ok(m, "hostIsDark not found");
  const evalDark = (val) => {
    const fn = new Function("getComputedStyle", "document", m[0] + "; return hostIsDark();");
    return fn(() => ({ getPropertyValue: () => val }), { documentElement: {} });
  };
  assert.strictEqual(evalDark("#fff"), false);
  assert.strictEqual(evalDark("#111"), true);
  assert.strictEqual(evalDark("rgb(20.5, 22.0, 25.0)"), true);
  assert.strictEqual(evalDark("rgb(245.5, 245.5, 245.5)"), false);
  console.log("C3_5_OK");
})();
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("C3_5_OK", proc.stdout)

    def test_c3_6_scan_sensitive_single_file_and_missing_path(self):
        import tempfile
        scanner = str(ROOT / "scripts" / "scan_sensitive.py")
        with tempfile.TemporaryDirectory() as td:
            leak = Path(td) / "leak.txt"
            dummy_tok = "sk-" + ("A" * 24)
            leak.write_text("cfg=" + dummy_tok + "\n", encoding="utf-8")
            p1 = subprocess.run([sys.executable, scanner, str(leak)], capture_output=True, text=True, timeout=10)
            self.assertEqual(p1.returncode, 1, p1.stdout + p1.stderr)
            self.assertIn("api-key", p1.stdout)

            missing = Path(td) / "does_not_exist.txt"
            p2 = subprocess.run([sys.executable, scanner, str(missing)], capture_output=True, text=True, timeout=10)
            self.assertEqual(p2.returncode, 2, p2.stdout + p2.stderr)

    def test_c3_7_concurrent_flag_set_enabled_and_launcher_check(self):
        import tempfile
        from privacy_compliance import flag as flag_mod

        with tempfile.TemporaryDirectory() as td:
            state_file = str(Path(td) / "beta.json")
            with mock.patch.object(flag_mod, "STATE_DIR", td), mock.patch.object(flag_mod, "STATE_FILE", state_file):
                errors = []

                def worker(tid: int):
                    try:
                        for i in range(20):
                            res = flag_mod.set_enabled((tid + i) % 2 == 0)
                            self.assertIn("enabled", res)
                    except Exception as exc:
                        errors.append(exc)

                threads = [threading.Thread(target=worker, args=(t,)) for t in range(12)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join()
                self.assertEqual(errors, [])
                leftover = [fn for fn in Path(td).iterdir() if fn.name.endswith(".tmp")]
                self.assertEqual(leftover, [])

        chk = subprocess.run(
            [sys.executable, str(ROOT / "launcher.py"), "--check"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
        for plat in ("weixin", "gzghao", "zhifubao", "miniapp", "harmony", "android", "ios"):
            self.assertIn(plat, chk.stdout)


if __name__ == "__main__":
    unittest.main()
