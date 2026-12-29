# -*- coding: utf-8 -*-
"""v2.8 项目库按天分组、多选、批量删除与批量移动回归测试。"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from privacy_compliance import projects

REPO_ROOT = Path(__file__).resolve().parent.parent


class ProjectLibraryBatchBackendTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pc-v28-proj-")
        self.old_dir = projects.DIR
        projects.DIR = self.tmp

    def tearDown(self):
        projects.DIR = self.old_dir
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_group_date_and_folder_validation_and_patch_preserve(self):
        saved = projects.save({
            "name": "测试项目A",
            "platform": "android",
            "groupDate": "2026-12-20",
            "folder": "  待复核 \t 批次1  ",
            "apiKey": "sk-MUST-NOT-STORE",
        })
        self.assertEqual(saved["groupDate"], "2026-12-20")
        self.assertEqual(saved["folder"], "待复核 批次1")
        self.assertNotIn("apiKey", saved)

        # patch without groupDate/folder must preserve them
        patched = projects.patch(saved["id"], {"policyText": "更新后的政策"})
        self.assertEqual(patched["groupDate"], "2026-12-20")
        self.assertEqual(patched["folder"], "待复核 批次1")
        self.assertEqual(patched["policyText"], "更新后的政策")

        # list_projects exposes groupDate/folder
        listing = projects.list_projects()
        self.assertEqual(len(listing), 1)
        self.assertEqual(listing[0]["groupDate"], "2026-12-20")
        self.assertEqual(listing[0]["folder"], "待复核 批次1")

        # validation errors
        for bad_date in ("2026/12/20", "2026-13-01", "2026-02-30", "today", 12345):
            with self.assertRaises(ValueError):
                projects.save({"name": "bad", "groupDate": bad_date})
        with self.assertRaises(ValueError):
            projects.save({"name": "bad-folder", "folder": "长" * 41})

        # control chars normalized away
        ctrl = projects.save({"name": "ctrl", "folder": "一\x00二\n三"})
        self.assertEqual(ctrl["folder"], "一 二 三")

    def test_batch_move_preserves_timestamps_and_atomic_validation(self):
        a = projects.save({"name": "A", "platform": "weixin"})
        b = projects.save({"name": "B", "platform": "ios"})
        orig_a_ts = (a["createdAt"], a["updatedAt"])
        orig_b_ts = (b["createdAt"], b["updatedAt"])

        # invalid input fails before mutating any file
        with self.assertRaises(ValueError):
            projects.batch_move([a["id"], b["id"]], group_date=None, folder=None)
        with self.assertRaises(ValueError):
            projects.batch_move([a["id"], b["id"]], group_date="2026-99-99")
        self.assertEqual(projects.load(a["id"]).get("groupDate", ""), "")

        # move date only
        r1 = projects.batch_move([a["id"], a["id"], "nonexist01", "../bad"], group_date="2026-12-01")
        self.assertEqual(r1["count"], 1)
        self.assertEqual(r1["moved"], [a["id"]])
        self.assertEqual(r1["notFound"], ["nonexist01"])
        self.assertEqual(r1["failed"], ["../bad"])
        la = projects.load(a["id"])
        self.assertEqual(la["groupDate"], "2026-12-01")
        self.assertEqual((la["createdAt"], la["updatedAt"]), orig_a_ts)

        # move folder only (keeps groupDate)
        r2 = projects.batch_move([a["id"], b["id"]], folder="已归档")
        self.assertEqual(r2["count"], 2)
        la = projects.load(a["id"])
        lb = projects.load(b["id"])
        self.assertEqual(la["groupDate"], "2026-12-01")
        self.assertEqual(la["folder"], "已归档")
        self.assertEqual(lb["folder"], "已归档")
        self.assertEqual((la["createdAt"], la["updatedAt"]), orig_a_ts)
        self.assertEqual((lb["createdAt"], lb["updatedAt"]), orig_b_ts)

        # clear both
        r3 = projects.batch_move([a["id"]], group_date="", folder="")
        self.assertEqual(r3["count"], 1)
        la = projects.load(a["id"])
        self.assertEqual(la["groupDate"], "")
        self.assertEqual(la["folder"], "")

    def test_batch_delete(self):
        a = projects.save({"name": "A"})
        b = projects.save({"name": "B"})
        c = projects.save({"name": "C"})
        res = projects.batch_delete([a["id"], b["id"], b["id"], "missing123", "../evil"])
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["deleted"], [a["id"], b["id"]])
        self.assertEqual(res["notFound"], ["missing123"])
        self.assertEqual(res["failed"], ["../evil"])
        self.assertIsNone(projects.load(a["id"]))
        self.assertIsNone(projects.load(b["id"]))
        self.assertIsNotNone(projects.load(c["id"]))

    def test_http_routes_batch_move_and_delete(self):
        import sys
        scripts_dir = str(REPO_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        from webui import server as web_server

        a = projects.save({"name": "HTTP-A", "platform": "android"})
        b = projects.save({"name": "HTTP-B", "platform": "ios"})

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), web_server.Handler)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{port}"

        def post(path, body):
            req = urllib.request.Request(
                base + path,
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read().decode("utf-8"))

        try:
            # bad empty ids -> 400
            st, js = post("/api/projects/batch-move", {"ids": [], "folder": "x"})
            self.assertEqual(st, 400)
            self.assertFalse(js["ok"])

            st, js = post("/api/projects/batch-move", {"ids": [a["id"]], "groupDate": "not-a-date"})
            self.assertEqual(st, 400)
            self.assertFalse(js["ok"])

            # valid move
            st, js = post("/api/projects/batch-move", {
                "ids": [a["id"], b["id"]],
                "groupDate": "2026-12-25",
                "folder": "已归档",
            })
            self.assertEqual(st, 200)
            self.assertTrue(js["ok"])
            self.assertEqual(js["count"], 2)

            # list reflects moved fields
            with urllib.request.urlopen(base + "/api/projects", timeout=5) as resp:
                listed = json.loads(resp.read().decode("utf-8"))
            by_id = {p["id"]: p for p in listed["projects"]}
            self.assertEqual(by_id[a["id"]]["groupDate"], "2026-12-25")
            self.assertEqual(by_id[a["id"]]["folder"], "已归档")

            # batch delete empty -> 400
            st, js = post("/api/projects/batch-delete", {"ids": []})
            self.assertEqual(st, 400)

            # valid batch delete
            st, js = post("/api/projects/batch-delete", {"ids": [a["id"], b["id"]]})
            self.assertEqual(st, 200)
            self.assertEqual(js["count"], 2)
            self.assertEqual(projects.list_projects(), [])
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_frontend_day_grouping_multiselect_batch_move_and_delete(self):
        app_js = str(REPO_ROOT / "webui" / "static" / "app.js")
        script = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const appSrc = fs.readFileSync(process.argv[1], "utf8");

const now = new Date();
const pad = (n) => String(n).padStart(2, "0");
const keyOf = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const todayKey = keyOf(now);
const yest = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 14, 0, 0);
const yestKey = keyOf(yest);
const oldD = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 4, 10, 0, 0);
const oldKey = keyOf(oldD);

let db = [
  { id: "proj00000001", name: "今天项目1", platform: "weixin", standard: "strict", updatedAt: now.getTime() - 1000, createdAt: now.getTime() - 1000, groupDate: "", folder: "" },
  { id: "proj00000002", name: "昨天项目A", platform: "android", standard: "strict", updatedAt: yest.getTime(), createdAt: yest.getTime(), groupDate: "", folder: "待复核" },
  { id: "proj00000003", name: "昨天项目B", platform: "ios", standard: "lenient", updatedAt: yest.getTime() - 5000, createdAt: yest.getTime() - 5000, groupDate: "", folder: "" },
  { id: "proj00000004", name: "四天前项目", platform: "harmony", standard: "strict", updatedAt: oldD.getTime(), createdAt: oldD.getTime(), groupDate: "", folder: "" },
];

const els = {};
const listeners = {};
let readyCb = null;
const confirmCalls = [];
const fetchCalls = [];
const store = {};

function mkEl(tagOrId) {
  const evs = {};
  const attrs = {};
  const cls = new Set();
  const node = {
    tagName: String(tagOrId).toUpperCase(),
    id: tagOrId,
    value: tagOrId === "platform" ? "weixin" : tagOrId === "standard" ? "strict" : tagOrId === "i_svc" ? "auto" : "",
    textContent: "",
    _innerHTML: "",
    checked: tagOrId === "useAi" || tagOrId === "probeLinks" || tagOrId === "includePkgAppendix",
    indeterminate: false,
    disabled: false,
    type: "",
    dataset: {},
    style: {},
    children: [],
    options: tagOrId === "platform" ? [{ value: "weixin" }, { value: "android" }, { value: "ios" }] : [],
    className: "",
    classList: {
      add(c) { String(c).split(/\s+/).filter(Boolean).forEach((x) => cls.add(x)); },
      remove(c) { String(c).split(/\s+/).filter(Boolean).forEach((x) => cls.delete(x)); },
      contains(c) { return cls.has(c); },
      toggle(c, f) {
        if (f === undefined) { cls.has(c) ? cls.delete(c) : cls.add(c); }
        else if (f) cls.add(c); else cls.delete(c);
      },
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k]; },
    removeAttribute(k) { delete attrs[k]; },
    addEventListener(type, fn) { (evs[type] = evs[type] || []).push(fn); },
    dispatchEvent(ev) { (evs[ev.type] || []).forEach((fn) => fn(ev)); },
    appendChild(n) { this.children.push(n); return n; },
    replaceChildren(...ns) { this.children = ns; },
    scrollIntoView() {},
    focus() {},
  };
  Object.defineProperty(node, "innerHTML", {
    get() { return this._innerHTML; },
    set(v) { this._innerHTML = v; if (v === "") this.children = []; },
  });
  Object.defineProperty(node, "className", {
    get() { return Array.from(cls).join(" "); },
    set(v) { cls.clear(); String(v || "").split(/\s+/).filter(Boolean).forEach((x) => cls.add(x)); },
  });
  return node;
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
  getItem: (k) => (Object.prototype.hasOwnProperty.call(store, k) ? store[k] : null),
  setItem: (k, v) => { store[k] = String(v); },
  removeItem: (k) => { delete store[k]; },
};

const ctx = {
  document,
  localStorage,
  window: {
    location: { protocol: "http:", host: "127.0.0.1:8765", pathname: "/" },
    addEventListener() {},
    scrollTo() {},
  },
  navigator: { sendBeacon: () => true },
  console,
  setTimeout: (fn) => { return 1; },
  clearTimeout: () => {},
  Date,
  Math,
  JSON,
  Map,
  Set,
  Array,
  Object,
  Number,
  String,
  Boolean,
  RegExp,
  Error,
  Event: class Event { constructor(t) { this.type = t; } },
  Blob: class Blob {},
  encodeURIComponent,
  confirm: (msg) => { confirmCalls.push(msg); return true; },
  fetch: async (url, opts = {}) => {
    fetchCalls.push({ url, method: opts.method || "GET", body: opts.body ? JSON.parse(opts.body) : null });
    if (url.endsWith("/health")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, version: "2.7.0", providers: { deepseek: { label: "DeepSeek", baseUrl: "https://api.deepseek.com", models: ["deepseek-chat"] } } }) };
    }
    if (url.endsWith("/beta")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, enabled: false }) };
    }
    if (url.includes("/check-update")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, checked: false, hasUpdate: false, currentVersion: "2.7.0", latestVersion: "" }) };
    }
    if (url.endsWith("/projects") && (!opts.method || opts.method === "GET")) {
      return { ok: true, status: 200, json: async () => ({ ok: true, dir: "/tmp/proj", projects: db.slice() }) };
    }
    if (url.endsWith("/projects/batch-move")) {
      const b = JSON.parse(opts.body);
      let count = 0;
      db.forEach((p) => {
        if (b.ids.includes(p.id)) {
          if ("groupDate" in b) p.groupDate = b.groupDate;
          if ("folder" in b) p.folder = b.folder;
          count += 1;
        }
      });
      return { ok: true, status: 200, json: async () => ({ ok: true, moved: b.ids, count, notFound: [], failed: [] }) };
    }
    if (url.endsWith("/projects/batch-delete")) {
      const b = JSON.parse(opts.body);
      db = db.filter((p) => !b.ids.includes(p.id));
      return { ok: true, status: 200, json: async () => ({ ok: true, deleted: b.ids, count: b.ids.length, notFound: [], failed: [] }) };
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  },
};

vm.runInNewContext(appSrc, ctx);

(async () => {
  assert(readyCb, "DOMContentLoaded handler missing");
  await readyCb();
  // Open drawer
  await els.btnProjects.onclick();
  assert(!els.drawer.classList.contains("hidden"), "drawer should open");

  // 1. Verify 3 day groups ordered desc: today, yesterday, old
  const plist = els.plist;
  assert.strictEqual(plist.children.length, 3, "expected 3 day groups");
  assert.strictEqual(plist.children[0].getAttribute("data-day"), todayKey);
  assert.strictEqual(plist.children[1].getAttribute("data-day"), yestKey);
  assert.strictEqual(plist.children[2].getAttribute("data-day"), oldKey);
  const t0 = plist.children[0].children[0].children[1].children[1].textContent;
  const t1 = plist.children[1].children[0].children[1].children[1].textContent;
  assert(t0.startsWith("今天 · "), "first day title should say 今天: " + t0);
  assert(t1.startsWith("昨天 · "), "second day title should say 昨天: " + t1);
  assert.strictEqual(els.projTotalBadge.textContent, "4");

  // 2. Folder bar shows 全部 / 未分组 / 待复核
  assert(!els.pfolderBar.classList.contains("hidden"), "folder bar should be visible");
  assert.strictEqual(els.pfolderBar.children.length, 3);

  // 3. Collapse yesterday group
  const yestToggle = plist.children[1].children[0].children[1];
  yestToggle.onclick();
  assert(els.plist.children[1].classList.contains("collapsed"), "yesterday group should collapse");

  // 4. Enter batch mode and select all projects in yesterday group via day checkbox
  els.btnBatchMode.onclick();
  assert(els.drawer.classList.contains("batch-mode"));
  assert(!els.pbatchBar.classList.contains("hidden"));
  const yestDayChk = els.plist.children[1].children[0].children[0];
  yestDayChk.checked = true;
  yestDayChk.onchange();
  assert.strictEqual(els.pbatchCount.textContent, "已选 2 项");
  assert.strictEqual(els.chkSelectAllProj.indeterminate, true, "global select-all should be indeterminate");
  assert.strictEqual(els.btnBatchDelete.disabled, false);
  assert.strictEqual(els.btnBatchMoveToggle.disabled, false);

  // 5. Uncheck one project in yesterday -> day checkbox becomes indeterminate
  const rowA = els.plist.children[1].children[1].children[0];
  const rowAChk = rowA.children[0].children[0];
  rowAChk.checked = false;
  rowAChk.onchange();
  assert.strictEqual(els.pbatchCount.textContent, "已选 1 项");
  assert.strictEqual(els.plist.children[1].children[0].children[0].indeterminate, true, "day checkbox should be indeterminate");

  // 6. Move selected project (yesterday B) to today + custom folder "已归档"
  els.btnBatchMoveToggle.onclick();
  assert(!els.pmovePanel.classList.contains("hidden"));
  // Esc closes move panel first without closing drawer
  (listeners.keydown || []).forEach((fn) => fn({ key: "Escape" }));
  assert(els.pmovePanel.classList.contains("hidden"), "Esc should close move panel first");
  assert(!els.drawer.classList.contains("hidden"), "drawer should remain open after first Esc");

  // Reopen move panel and perform move
  els.btnBatchMoveToggle.onclick();
  els.btnMoveToday.onclick();
  els.pmoveFolderSel.value = "__new__";
  els.pmoveFolderSel.onchange();
  els.pmoveFolderCustom.value = "已归档";
  await els.btnConfirmBatchMove.onclick();
  const moveReq = fetchCalls.find((c) => c.url.endsWith("/projects/batch-move"));
  assert(moveReq, "batch-move request should be sent");
  assert.deepStrictEqual(moveReq.body, { ids: ["proj00000003"], groupDate: todayKey, folder: "已归档" });
  // Today now has 2 projects
  assert.strictEqual(els.plist.children[0].getAttribute("data-day"), todayKey);
  assert.strictEqual(els.plist.children[0].children[1].children.length, 2, "today group should now have 2 projects");

  // 7. Filter by 已归档 chip -> only 1 project visible
  const archivedChip = els.pfolderBar.children.find((c) => c.textContent.startsWith("已归档"));
  assert(archivedChip, "已归档 chip should exist");
  archivedChip.onclick();
  assert.strictEqual(els.plist.children.length, 1);
  assert.strictEqual(els.plist.children[0].children[1].children.length, 1);

  // 8. Select all visible (1) and batch delete
  els.chkSelectAllProj.checked = true;
  els.chkSelectAllProj.onchange({ target: els.chkSelectAllProj });
  assert.strictEqual(els.pbatchCount.textContent, "已选 1 项");
  await els.btnBatchDelete.onclick();
  const delReq = fetchCalls.find((c) => c.url.endsWith("/projects/batch-delete"));
  assert(delReq, "batch-delete request should be sent");
  assert.deepStrictEqual(delReq.body, { ids: ["proj00000003"] });
  assert.strictEqual(confirmCalls.length, 1);
  assert.strictEqual(db.length, 3);

  console.log("FRONTEND_BATCH_VM_OK");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        proc = subprocess.run(
            ["node", "-e", script, app_js],
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("FRONTEND_BATCH_VM_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
