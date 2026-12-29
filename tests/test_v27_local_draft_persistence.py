# -*- coding: utf-8 -*-
"""v2.7 实时本地草稿持久化与刷新/重开自动恢复回归测试。"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from privacy_compliance import projects

REPO_ROOT = Path(__file__).resolve().parent.parent


class V27LocalDraftPersistenceTests(unittest.TestCase):
    def test_project_schema_allows_sdk_url_and_beta_wxid_but_forbids_api_key(self):
        self.assertIn("sdkUrl", projects.FIELDS)
        self.assertIn("betaWxid", projects.FIELDS)
        self.assertNotIn("apiKey", projects.FIELDS)

        tmp = tempfile.mkdtemp(prefix="pc-v27-proj-")
        old_dir = projects.DIR
        projects.DIR = tmp
        try:
            saved = projects.save({
                "name": "草稿试点",
                "productName": "示例应用",
                "platform": "android",
                "standard": "lenient",
                "sdkUrl": "https://example.com/sdk-list",
                "sdkText": "示例SDK",
                "betaWxid": "wx1234567890",
                "policyText": "示例隐私政策",
                "apiKey": "sk-MUST-NOT-BE-STORED",
            })
            loaded = projects.load(saved["id"])
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded.get("sdkUrl"), "https://example.com/sdk-list")
            self.assertEqual(loaded.get("betaWxid"), "wx1234567890")
            self.assertNotIn("apiKey", loaded)
        finally:
            projects.DIR = old_dir
            shutil.rmtree(tmp, ignore_errors=True)

    def test_frontend_local_draft_save_restore_quota_and_new_project_clear(self):
        app_js = str(REPO_ROOT / "webui" / "static" / "app.js")
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const appSrc = fs.readFileSync(process.argv[1], "utf8");

function makeEnv(store, { serverProject = null, failOnceOnBigDraft = false } = {}) {
  const els = {};
  let readyCb = null;
  let bigFailed = false;
  const timers = new Map();
  let nextTimer = 1;
  const listeners = {};
  const winListeners = {};
  const beaconCalls = [];

  function mkEl(id) {
    const evs = {};
    const cls = new Set();
    return {
      id,
      value: id === "platform" ? "weixin" : id === "standard" ? "strict" : id === "i_svc" ? "auto" : "",
      textContent: "",
      innerHTML: "",
      checked: id === "useAi" || id === "probeLinks" || id === "includePkgAppendix",
      disabled: false,
      style: {},
      children: [],
      options: id === "platform"
        ? [{ value: "weixin" }, { value: "android" }, { value: "ios" }]
        : [],
      className: "",
      classList: {
        add(c) { cls.add(c); },
        remove(c) { cls.delete(c); },
        contains(c) { return cls.has(c); },
        toggle(c, f) { if (f === undefined) { cls.has(c) ? cls.delete(c) : cls.add(c); } else if (f) cls.add(c); else cls.delete(c); },
      },
      setAttribute() {},
      removeAttribute() {},
      addEventListener(type, fn) { (evs[type] = evs[type] || []).push(fn); },
      dispatchEvent(ev) { (evs[ev.type] || []).forEach((fn) => fn(ev)); },
      trigger(type) {
        (evs[type] || []).forEach((fn) => fn({ type, target: this }));
        if (type === "input" && typeof this.oninput === "function") this.oninput({ type, target: this });
        if (type === "change" && typeof this.onchange === "function") this.onchange({ type, target: this });
      },
      appendChild(n) { this.children.push(n); return n; },
      replaceChildren(...ns) { this.children = ns; },
      scrollIntoView() {},
      focus() {},
    };
  }

  const document = {
    visibilityState: "visible",
    addEventListener(t, fn) {
      if (t === "DOMContentLoaded") readyCb = fn;
      (listeners[t] = listeners[t] || []).push(fn);
    },
    createElement: (tag) => mkEl(tag),
    getElementById(id) {
      if (!els[id]) els[id] = mkEl(id);
      return els[id];
    },
  };

  const localStorage = {
    getItem(k) { return Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null; },
    setItem(k, v) {
      if (failOnceOnBigDraft && k === "pc-workspace-draft-v1" && String(v).length > 500 && !bigFailed) {
        bigFailed = true;
        throw new Error("QuotaExceededError");
      }
      store[k] = String(v);
    },
    removeItem(k) { delete store[k]; },
  };

  const ctx = {
    document,
    localStorage,
    console,
    URL,
    Blob,
    Event: class { constructor(t) { this.type = t; } },
    setTimeout(fn) { const id = nextTimer++; timers.set(id, fn); return id; },
    clearTimeout(id) { timers.delete(id); },
    setInterval() { return 1; },
    clearInterval() {},
    navigator: { sendBeacon(u, b) { beaconCalls.push({ u, b }); return true; } },
    addEventListener(t, fn) { (winListeners[t] = winListeners[t] || []).push(fn); },
    scrollTo() {},
    location: { origin: "http://127.0.0.1:8765" },
    fetch: async (u) => {
      const s = String(u);
      if (s.endsWith("/health")) {
        return {
          status: 200,
          json: async () => ({
            ok: true,
            version: "2.7.0",
            python: "3.12",
            outDir: "/tmp/out",
            providers: {
              deepseek: { label: "DeepSeek", baseUrl: "https://api.deepseek.com", default: "deepseek-chat", models: ["deepseek-chat"] },
              ollama: { label: "Ollama", baseUrl: "http://127.0.0.1:11434/v1", default: "qwen2.5:7b", requiresKey: false, models: ["qwen2.5:7b"] },
            },
          }),
        };
      }
      if (s.endsWith("/probe")) return { status: 200, json: async () => ({ ok: true, checks: [] }) };
      if (s.endsWith("/beta")) return { status: 200, json: async () => ({ ok: true, enabled: false }) };
      if (s.includes("/projects?id=")) {
        if (serverProject) return { status: 200, json: async () => ({ ok: true, project: serverProject }) };
        return { status: 404, json: async () => ({ ok: false, error: "not found" }) };
      }
      return { status: 200, json: async () => ({ ok: true }) };
    },
  };
  ctx.window = ctx;
  ctx.parent = ctx;
  vm.createContext(ctx);
  vm.runInContext(
    appSrc.replace(
      'document.addEventListener("DOMContentLoaded", boot);',
      'globalThis.__api={state,boot,saveLocalDraft,newProject,flushOnUnload,clearLocalDraft};',
    ),
    ctx,
  );
  return {
    els,
    api: ctx.__api,
    flushTimers() {
      const fns = Array.from(timers.values());
      timers.clear();
      fns.forEach((fn) => fn());
    },
    beaconCalls,
  };
}

(async () => {
  // 1) Local draft saves inputs & all UI options in real time and restores cleanly after reload
  const store = {};
  const e1 = makeEnv(store);
  await e1.api.boot();

  e1.els.projectName.value = "试点项目A";
  e1.els.projectName.trigger("input");
  e1.els.productName.value = "示例金融应用";
  e1.els.productName.trigger("input");
  e1.els.platform.value = "android";
  e1.els.platform.trigger("change");
  e1.els.standard.value = "lenient";
  e1.els.standard.trigger("change");
  e1.els.i_type.value = "综合金融";
  e1.els.i_type.trigger("input");
  e1.els.i_svc.value = "nonstandard";
  e1.els.i_svc.trigger("change");
  e1.els.i_sdk_url.value = "https://example.com/sdk";
  e1.els.i_sdk_url.trigger("input");
  e1.els.i_sdk.value = "示例推送SDK";
  e1.els.i_sdk.trigger("input");
  e1.els.betaWxid.value = "wx1122334455";
  e1.els.betaWxid.trigger("input");
  e1.els.policyText.value = "示例隐私政策正文。更新日期：2026年12月01日。";
  e1.els.policyText.trigger("input");
  e1.els.useAi.checked = false;
  e1.els.useAi.trigger("change");
  e1.els.probeLinks.checked = false;
  e1.els.probeLinks.trigger("change");
  e1.els.betaUseAi.checked = true;
  e1.els.betaUseAi.trigger("change");
  e1.els.includePkgAppendix.checked = false;
  e1.els.includePkgAppendix.trigger("change");
  e1.els.provider.value = "ollama";
  e1.els.provider.trigger("change");
  e1.els.model.value = "custom-local-model";
  e1.els.model.trigger("input");
  e1.api.flushOnUnload();

  assert.ok(store["pc-workspace-draft-v1"], "local draft must be saved");
  assert.ok(!store["pc-workspace-draft-v1"].includes("sk-"), "draft must not store apiKey");

  // Reload into fresh env
  const e2 = makeEnv(store);
  await e2.api.boot();
  assert.strictEqual(e2.els.projectName.value, "试点项目A");
  assert.strictEqual(e2.els.productName.value, "示例金融应用");
  assert.strictEqual(e2.els.platform.value, "android");
  assert.strictEqual(e2.els.standard.value, "lenient");
  assert.strictEqual(e2.els.i_type.value, "综合金融");
  assert.strictEqual(e2.els.i_svc.value, "nonstandard");
  assert.strictEqual(e2.els.i_sdk_url.value, "https://example.com/sdk");
  assert.strictEqual(e2.els.i_sdk.value, "示例推送SDK");
  assert.strictEqual(e2.els.betaWxid.value, "wx1122334455");
  assert.strictEqual(e2.els.policyText.value, "示例隐私政策正文。更新日期：2026年12月01日。");
  assert.strictEqual(e2.els.useAi.checked, false);
  assert.strictEqual(e2.els.probeLinks.checked, false);
  assert.strictEqual(e2.els.betaUseAi.checked, true);
  assert.strictEqual(e2.els.includePkgAppendix.checked, false);
  assert.strictEqual(e2.els.provider.value, "ollama");
  assert.strictEqual(e2.els.model.value, "custom-local-model");
  assert.strictEqual(e2.els.saveFlag.textContent, "已恢复本地草稿");

  // 2) newProject() clears LS_DRAFT so next reload stays cleanly empty
  e2.api.newProject();
  assert.strictEqual(store["pc-workspace-draft-v1"], undefined);
  const e3 = makeEnv(store);
  await e3.api.boot();
  assert.strictEqual(e3.els.projectName.value, "");
  assert.strictEqual(e3.els.policyText.value, "");
  assert.strictEqual(e3.els.platform.value, "weixin");

  // 3) QuotaExceededError fallback drops oversized policyText but preserves metadata + projectId
  const qStore = {};
  const eq = makeEnv(qStore, { failOnceOnBigDraft: true });
  await eq.api.boot();
  eq.api.state.project.id = "abc123def456";
  eq.els.projectName.value = "大草稿回退";
  eq.els.policyText.value = "正".repeat(1000);
  eq.api.saveLocalDraft({ quiet: true });
  const parsedQ = JSON.parse(qStore["pc-workspace-draft-v1"]);
  assert.strictEqual(parsedQ.projectId, "abc123def456");
  assert.strictEqual(parsedQ.name, "大草稿回退");
  assert.strictEqual(parsedQ.policyOmitted, true);
  assert.strictEqual(parsedQ.policyText, "");

  // 4) Server project restore + newer local draft overlay (keeping server policy when omitted)
  const srvProj = {
    id: "abc123def456",
    name: "服务端旧名",
    productName: "服务端对象",
    platform: "weixin",
    standard: "strict",
    policyText: "服务端完整政策正文",
    policyName: "srv.docx",
    updatedAt: 1000,
    overrides: { "5.1.1.1": { conclusion: "符合" } },
  };
  const mStore = {
    "pc-workspace-draft-v1": JSON.stringify({
      v: 1,
      savedAt: 5000,
      projectId: "abc123def456",
      name: "本地较新项目名",
      productName: "本地较新对象",
      platform: "android",
      standard: "lenient",
      policyText: "",
      policyOmitted: true,
    }),
  };
  const em = makeEnv(mStore, { serverProject: srvProj });
  await em.api.boot();
  assert.strictEqual(em.els.projectName.value, "本地较新项目名");
  assert.strictEqual(em.els.productName.value, "本地较新对象");
  assert.strictEqual(em.els.platform.value, "android");
  assert.strictEqual(em.els.standard.value, "lenient");
  assert.strictEqual(em.els.policyText.value, "服务端完整政策正文");
  assert.strictEqual(em.api.state.overrides["5.1.1.1"].conclusion, "符合");
  assert.strictEqual(em.els.saveFlag.textContent, "已恢复上次项目");

  console.log("OK");
})().catch((err) => { console.error(err); process.exit(1); });
"""
        proc = subprocess.run(["node", "-e", script, app_js], capture_output=True, text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)


if __name__ == "__main__":
    unittest.main()
