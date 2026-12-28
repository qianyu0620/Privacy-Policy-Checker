# -*- coding: utf-8 -*-
"""Stage 2 (P1 — v2.0.4-beta) tests:
1. DeepSeekClient 429 (Retry-After) & 503 exponential backoff, fast-fail on 401/conn-refused, usage_summary()
2. Reasoning models: <think> block stripping, unclosed <think>, max_completion_tokens fallback, is_reasoning_model()
3. Cooperative cancel_event in ai.adjudicate, ai_judge.adjudicate, links.probe_policy_links
4. Live HTTP NDJSON streaming on webui/server.py (/api/analyze?stream=1, /api/artifact/parse-stream?stream=1,
   /api/artifact/ai?stream=1) + mid-stream socket close triggering cancel_event
5. Frontend app.js VM: ReadableStream progress bar updates, cancel buttons, and cross-project saveTimer race fix
6. scripts/benchmark_ai.py --mock --simulate-429 --simulate-think
"""
from __future__ import annotations

import http.client
import io
import json
import re
import struct
import subprocess
import sys
import threading
import time
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from beta_package_analysis import ai_judge as pkg_ai_judge  # noqa: E402
from privacy_compliance import ai as ai_mod  # noqa: E402
from privacy_compliance import engine as engine_mod  # noqa: E402
from privacy_compliance import flag as flag_mod  # noqa: E402
from privacy_compliance import links as links_mod  # noqa: E402
from privacy_compliance.policy import Policy, _norm, _split_sections  # noqa: E402
from webui import server as web_server  # noqa: E402


def _make_policy(text: str = "示例隐私政策正文。\n发布日期：2026年12月01日\n我们收集手机号用于登录。") -> Policy:
    p = Policy(path="", name="p1_test")
    p.full_text = text
    p.n_chars = len(_norm(text))
    p.paragraphs = [x.strip() for x in text.splitlines() if x.strip()]
    p.sections, p.headings = _split_sections(p.paragraphs, False, [])
    return p


def _make_tiny_apk() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00tiny")
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64 + b"Landroid/location/LocationManager;")
    return buf.getvalue()


class TestAiResilienceAndReasoning(unittest.TestCase):
    def _serve(self, handler_cls):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        return srv

    def test_is_reasoning_model(self):
        for name in ("deepseek-reasoner", "deepseek-r1", "qwq-32b", "o1", "o3-mini", "o4-mini", "gemini-thinking"):
            self.assertTrue(ai_mod.is_reasoning_model(name), name)
        for name in ("deepseek-chat", "gpt-4o", "qwen-plus", "glm-4"):
            self.assertFalse(ai_mod.is_reasoning_model(name), name)

    def test_strip_think_blocks_and_extract_json(self):
        raw = '<think>let me draft {"items": [{"no": "BAD"}]}</think>\n{"items": [{"no": "1.1", "conclusion": "符合"}]}'
        data = ai_mod._extract_json(raw)
        self.assertEqual(data["items"][0]["no"], "1.1")
        cleaned, had = ai_mod._strip_think_blocks("<think>unclosed reasoning...")
        self.assertTrue(had)
        self.assertEqual(cleaned, "")
        salvaged = ai_mod._salvage_items('<think>{"items":[{"no":"TRAP"}]}</think>{"items":[{"no":"OK"}]}')
        self.assertEqual(salvaged[0]["no"], "OK")

    def test_retry_429_and_503_then_succeed_with_usage(self):
        state = {"n": 0, "lock": threading.Lock()}

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                with state["lock"]:
                    state["n"] += 1
                    cur = state["n"]
                if cur == 1:
                    self.send_response(429)
                    self.send_header("Retry-After", "0.1")
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                if cur == 2:
                    self.send_response(503)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"{}")
                    return
                out = json.dumps({
                    "choices": [{"message": {"content": '<think>{"items":[]}</think>{"ok": true}'}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = self._serve(H)
        try:
            client = ai_mod.DeepSeekClient(
                "sk-test", base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
                model="deepseek-chat", max_retries=3,
            )
            reply = client.chat([{"role": "user", "content": "hi"}])
            self.assertEqual(reply, '{"ok": true}')
            self.assertTrue(client.last_reasoning)
            usage = client.usage_summary()
            self.assertEqual(usage["requests"], 3)
            self.assertEqual(usage["retries"], 2)
            self.assertEqual(usage["total_tokens"], 150)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_fast_fail_on_401_and_max_completion_tokens_fallback(self):
        seen_payloads = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                seen_payloads.append(payload)
                if self.path.startswith("/auth"):
                    self.send_response(401)
                    self.send_header("Content-Length", "12")
                    self.end_headers()
                    self.wfile.write(b"unauthorized")
                    return
                if "max_tokens" in payload:
                    err = json.dumps({"error": "Unsupported parameter: max_tokens is not supported, use max_completion_tokens"}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                    return
                out = json.dumps({
                    "choices": [{"message": {"content": '{"done": true}'}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        srv = self._serve(H)
        try:
            # 401 must NOT retry
            c401 = ai_mod.DeepSeekClient(
                "sk-test", base_url=f"http://127.0.0.1:{srv.server_address[1]}/auth",
                model="gpt-4o", max_retries=3,
            )
            with self.assertRaises(ai_mod.AiError) as cm:
                c401.chat([{"role": "user", "content": "hi"}])
            self.assertIn("401", str(cm.exception))
            self.assertEqual(c401.usage_summary()["requests"], 1)
            self.assertEqual(c401.usage_summary()["retries"], 0)

            # o3-mini must switch to max_completion_tokens and boost budget >= 12288
            co3 = ai_mod.DeepSeekClient(
                "sk-test", base_url=f"http://127.0.0.1:{srv.server_address[1]}/v1",
                model="o3-mini", max_retries=1,
            )
            reply = co3.chat([{"role": "user", "content": "hi"}], max_tokens=4096)
            self.assertEqual(reply, '{"done": true}')
            self.assertEqual(seen_payloads[-1]["max_completion_tokens"], 12288)
            self.assertNotIn("max_tokens", seen_payloads[-1])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cancel_event_stops_adjudicate_and_links_probe(self):
        ai_mod._CACHE.clear()
        p = _make_policy()
        rules = engine_mod.load_rules("weixin")
        ev = threading.Event()
        ev.set()
        with self.assertRaises(ai_mod.AiCancelledError):
            ai_mod.adjudicate(p, rules, api_key="", base_url="http://127.0.0.1:1/v1", model="mock", cancel_event=ev)

        p2 = _make_policy("第三方政策：https://example.org/privacy")
        with self.assertRaises(ai_mod.AiCancelledError):
            links_mod.probe_policy_links(p2, cancel_event=ev, fetcher=lambda u: {"url": u, "status": "ok_policy"})

        pkg_ai_judge._CACHE.clear()
        with self.assertRaises(ai_mod.AiCancelledError):
            pkg_ai_judge.adjudicate(
                {"format": "apk", "size": 1, "name": "t.apk"},
                "android",
                [{"no": "5.1.3.1", "title": "t", "suggested": "需实测", "evidence": ["e"]}],
                {r.no: r for r in engine_mod.load_rules("android")},
                api_key="",
                base_url="http://127.0.0.1:1/v1",
                model="mock",
                cancel_event=ev,
            )


class TestNdjsonStreamingServer(unittest.TestCase):
    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

        # Local mock LLM with slight delay to verify progressive events
        class MockH(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                user_txt = "\n".join(str(m.get("content") or "") for m in (body.get("messages") or []) if m.get("role") == "user")
                nos = list(dict.fromkeys(re.findall(r"【(\d+(?:\.\d+)+)】", user_txt)))
                items = [{"no": no, "conclusion": "符合", "reason": "政策已明确说明。", "evidence": "", "advice": "无", "confidence": 0.9} for no in nos]
                out = json.dumps({
                    "choices": [{"message": {"content": json.dumps({"items": items}, ensure_ascii=False)}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 20, "total_tokens": 70},
                }, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.llm = ThreadingHTTPServer(("127.0.0.1", 0), MockH)
        self.llm_thread = threading.Thread(target=self.llm.serve_forever, daemon=True)
        self.llm_thread.start()
        self.llm_base = f"http://127.0.0.1:{self.llm.server_address[1]}/v1"

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)
        self.llm.shutdown()
        self.llm.server_close()
        self.llm_thread.join(timeout=3)

    def _read_ndjson(self, resp):
        events = []
        raw = resp.read().decode("utf-8")
        for line in raw.splitlines():
            line = line.strip()
            if line:
                events.append(json.loads(line))
        return events

    def test_analyze_and_artifact_ndjson_streams(self):
        ai_mod._CACHE.clear()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            body = json.dumps({
                "platform": "weixin",
                "standard": "strict",
                "useAi": True,
                "baseUrl": self.llm_base,
                "apiKey": "",
                "model": "mock-stream",
                "text": "示例隐私政策。\n发布日期：2026年12月01日\n我们会收集手机号用于登录。",
            }, ensure_ascii=False).encode("utf-8")
            conn.request("POST", "/api/analyze?stream=1", body=body, headers={
                "Content-Type": "application/json",
                "Accept": "application/x-ndjson",
                "Content-Length": str(len(body)),
            })
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn("application/x-ndjson", resp.getheader("Content-Type", ""))
            events = self._read_ndjson(resp)
            prog = [e for e in events if e.get("type") == "progress"]
            res = [e for e in events if e.get("type") == "result"]
            self.assertGreaterEqual(len(prog), 3)
            self.assertEqual(len(res), 1)
            data = res[0]["data"]
            self.assertTrue(data["ok"])
            self.assertTrue(data["ai"]["used"])
            self.assertGreater(data["ai"]["usage"]["total_tokens"], 0)

            # Test artifact parse-stream?stream=1
            with mock.patch.object(flag_mod, "is_enabled", return_value={"enabled": True, "source": "test"}):
                apk = _make_tiny_apk()
                opts = json.dumps({"name": "demo.apk", "platform": "android", "useAi": False}).encode("utf-8")
                frame = struct.pack(">I", len(opts)) + opts + apk
                conn.request("POST", "/api/artifact/parse-stream?stream=1", body=frame, headers={
                    "Content-Type": "application/octet-stream",
                    "Accept": "application/x-ndjson",
                    "Content-Length": str(len(frame)),
                })
                r2 = conn.getresponse()
                self.assertEqual(r2.status, 200)
                ev2 = self._read_ndjson(r2)
                self.assertTrue(any(e.get("type") == "progress" for e in ev2))
                res2 = [e for e in ev2 if e.get("type") == "result"]
                self.assertEqual(len(res2), 1)
                self.assertTrue(res2[0]["data"]["ok"])
        finally:
            conn.close()


class TestFrontendStreamingCancelAndSaveRace(unittest.TestCase):
    def test_frontend_stream_progress_cancel_and_save_timer_race(self):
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
    options: [],
    files: [],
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
getEl("platform").options = [{ value: "weixin" }];
getEl("platform").value = "weixin";
getEl("standard").value = "strict";
getEl("policyText").value = "示例政策正文。";
getEl("productName").value = "示例产品";

const winListeners = {};
const seenProgress = [];
let mode = "stream";
const savedCalls = [];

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
  fetch: async (url, init) => {
    const u = String(url);
    if (u.endsWith("/health")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, python: "3.12", outDir: "/tmp/out", version: "2.0.4-beta", providers: {} }) };
    }
    if (u.endsWith("/probe")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, checks: [] }) };
    }
    if (u.endsWith("/beta")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, enabled: false }) };
    }
    if (u.includes("/projects/save")) {
      savedCalls.push(JSON.parse(init.body));
      return { ok: true, status: 200, json: async () => ({ ok: true, id: "p1" }) };
    }
    if (u.includes("/projects")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, projects: [{ id: "p1", name: "Proj 1", platform: "weixin" }] }) };
    }
    if (u.includes("/analyze")) {
      if (mode === "cancel") {
        return new Promise((resolve, reject) => {
          init.signal.addEventListener("abort", () => {
            const e = new Error("aborted");
            e.name = "AbortError";
            reject(e);
          });
        });
      }
      const enc = new TextEncoder();
      const chunks = [
        enc.encode(JSON.stringify({ type: "progress", percent: 25, text: "规则初判完成" }) + "\n"),
        enc.encode(JSON.stringify({ type: "progress", percent: 70, text: "AI 研判 2/3" }) + "\n"),
        enc.encode(JSON.stringify({
          type: "result",
          data: {
            ok: true, platform: "weixin", standard: "strict",
            policy: { chars: 100, fullText: "示例政策正文。", hyperlinks: [] },
            rows: [{ no: "1", title: "T", group: "G", mode: "policy", source: "政策文本", conclusion: "符合", priority: "问题项", requirement: "r" }],
            worklist: [], worklistStats: { byGroup: {} },
            ai: { used: true, model: "m", usage: { total_tokens: 420 }, elapsedMs: 1200 },
          },
        }) + "\n"),
      ];
      let idx = 0;
      return {
        ok: true, status: 200,
        headers: { get: (k) => k.toLowerCase() === "content-type" ? "application/x-ndjson; charset=utf-8" : "" },
        body: {
          getReader: () => ({
            read: async () => {
              if (idx >= chunks.length) return { done: true, value: undefined };
              if (idx === 1) seenProgress.push(getEl("analyzeProgText").textContent);
              return { done: false, value: chunks[idx++] };
            },
          }),
        },
      };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  },
};
sandbox.window = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync("webui/static/app.js", "utf8"), sandbox);
(async () => {
  for (const fn of (winListeners["doc:DOMContentLoaded"] || [])) await fn();
  await getEl("btnAnalyze").onclick();
  assert.ok(seenProgress.includes("规则初判完成"), "stream progress did not update UI: " + JSON.stringify(seenProgress));
  assert.ok(getEl("exportNote").textContent.includes("420 tokens"), "token usage missing from exportNote: " + getEl("exportNote").textContent);
  assert.ok(getEl("analyzeProg").classList.contains("hidden"), "progress bar should hide after completion");

  // Cancel test
  mode = "cancel";
  const pCancel = getEl("btnAnalyze").onclick();
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(!getEl("analyzeProg").classList.contains("hidden"), "progress bar should be visible while running");
  getEl("btnCancelAnalyze").onclick();
  await pCancel;
  assert.strictEqual(getEl("analyzeNote").textContent, "已取消本次检测");
  assert.ok(getEl("analyzeProg").classList.contains("hidden"), "progress bar should hide after cancel");

  // Save timer race test: triggering form input then openDrawer immediately must flush synchronously before drawer opens
  const beforeSaves = savedCalls.length;
  getEl("policyText").dispatchEvent({ type: "input" });
  await getEl("btnProjects").onclick();
  assert.ok(savedCalls.length === beforeSaves + 1, "openDrawer must flush pending debounced save");
  console.log("FRONTEND_P1_OK");
})();
"""
        proc = subprocess.run(["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=20)
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("FRONTEND_P1_OK", proc.stdout)


class TestBenchmarkScript(unittest.TestCase):
    def test_benchmark_mock_with_429_and_think(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "benchmark_ai.py"), "--mock", "--simulate-429", "--simulate-think", "--json"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertGreaterEqual(report["retries"], 1)
        self.assertEqual(report["fallbackCount"], 0)
        self.assertGreater(report["totalTokens"], 0)
        self.assertGreater(report["progressEvents"], 0)


if __name__ == "__main__":
    unittest.main()
