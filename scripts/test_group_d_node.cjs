// Wave 1C (Group D) Node & frontend VM regression tests.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { Readable } = require("node:stream");
const vm = require("node:vm");
const { pathToFileURL } = require("node:url");

const REPO_ROOT = path.resolve(__dirname, "..");

function mockRes() {
  let status = 200;
  let headers = {};
  const chunks = [];
  const res = {
    writableEnded: false,
    writeHead(st, hdrs = {}) {
      status = st;
      headers = { ...hdrs };
    },
    write(chunk) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
    },
    end(chunk) {
      if (chunk !== undefined) res.write(chunk);
      res.writableEnded = true;
    },
    once() {},
    off() {},
    getStatus: () => status,
    getHeaders: () => headers,
    getBodyText: () => Buffer.concat(chunks).toString("utf8"),
    getJson() {
      return JSON.parse(res.getBodyText() || "{}");
    },
  };
  return res;
}

function mockReq({ method = "GET", url = "/", headers = {}, body = null, remoteAddress = "127.0.0.1" } = {}) {
  const buf = body === null
    ? Buffer.alloc(0)
    : (Buffer.isBuffer(body) ? body : Buffer.from(typeof body === "string" ? body : JSON.stringify(body)));
  const req = Readable.from(buf.length ? [buf] : []);
  req.method = method;
  req.url = url;
  req.headers = { host: "127.0.0.1:8765", ...headers };
  req.socket = { remoteAddress };
  return req;
}

async function testIndexJs() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pc-node-test-"));
  const oldStateDir = process.env.PRIVACY_STATE_DIR;
  const oldProjDir = process.env.PRIVACY_PROJECT_DIR;
  process.env.PRIVACY_STATE_DIR = tmpDir;
  process.env.PRIVACY_PROJECT_DIR = path.join(tmpDir, "projects");

  try {
    const mod = await import(pathToFileURL(path.join(REPO_ROOT, "index.js")).href);
    const routes = new Map();
    const tools = new Map();
    const effects = [];
    const ctx = {
      logger: { warn() {}, info() {}, error() {} },
      webServer: {
        register(route) {
          routes.set(route.path, route.handler);
          return () => {};
        },
      },
      tools: {
        register(tool) {
          tools.set(tool.name, tool);
          return () => {};
        },
      },
      effect(fn) {
        effects.push(fn());
      },
    };
    const pyBin = process.env.PRIVACY_PYTHON || "python3";
    mod.apply(ctx, { projectRoot: REPO_ROOT, python: pyBin, outDir: path.join(tmpDir, "out") });

    const P = "/api/dsh-privacy-compliance";

    // 1) Method guards: GET on POST-only routes returns 405
    for (const p of ["/analyze", "/export", "/policy", "/upload", "/test-model", "/models", "/fetch-url", "/probe-links", "/projects/save", "/projects/delete", "/templates/save", "/templates/delete", "/templates/base-save", "/templates/base-delete", "/templates/upload-file", "/templates/reset-file", "/artifact/parse", "/artifact/ai"]) {
      const res = mockRes();
      await routes.get(P + p)(mockReq({ method: "GET", url: P + p }), res);
      assert.equal(res.getStatus(), 405, `expected 405 for GET ${p}, got ${res.getStatus()}`);
    }

    // 2) Host userinfo smuggling & Origin mismatch rejected 403; full IPv6 loopback accepted
    {
      const r1 = mockRes();
      await routes.get(P + "/beta")(mockReq({ method: "GET", headers: { host: "localhost@evil.com" } }), r1);
      assert.equal(r1.getStatus(), 403);

      const r2 = mockRes();
      await routes.get(P + "/beta")(mockReq({ method: "GET", headers: { host: "127.0.0.1:8765", origin: "http://evil.example:8765" } }), r2);
      assert.equal(r2.getStatus(), 403);

      const r3 = mockRes();
      await routes.get(P + "/beta")(mockReq({ method: "GET", remoteAddress: "0:0:0:0:0:0:0:1", headers: { host: "[::1]:8765" } }), r3);
      assert.equal(r3.getStatus(), 200);
      assert.equal(r3.getHeaders()["x-content-type-options"], "nosniff");
    }

    // 3) Malicious body.python / body.projectRoot / body.outDir ignored on HTTP routes
    {
      const r = mockRes();
      await routes.get(P + "/projects/save")(mockReq({
        method: "POST",
        url: P + "/projects/save",
        headers: { "content-type": "application/json" },
        body: {
          python: "/nonexistent/evil-python",
          projectRoot: "/nonexistent/evil-root",
          outDir: "/nonexistent/evil-out",
          name: "安全测试项目",
          platform: "weixin",
          policyText: "示例隐私政策正文",
        },
      }), r);
      assert.equal(r.getStatus(), 200, r.getBodyText());
      const saved = r.getJson();
      assert.equal(saved.ok, true);
      assert.ok(saved.id);
    }

    // 4) POST /beta with {} returns 200 (parity with server.py)
    {
      const r = mockRes();
      await routes.get(P + "/beta")(mockReq({
        method: "POST",
        url: P + "/beta",
        headers: { "content-type": "application/json" },
        body: {},
      }), r);
      assert.equal(r.getStatus(), 200, r.getBodyText());
      assert.equal(r.getJson().ok, true);
    }

    // 4b) GET /templates returns ok + 7 builtins
    {
      const r = mockRes();
      await routes.get(P + "/templates")(mockReq({ method: "GET", url: P + "/templates" }), r);
      assert.equal(r.getStatus(), 200, r.getBodyText());
      const obj = r.getJson();
      assert.equal(obj.ok, true);
      assert.equal(obj.builtins.length, 7);
    }

    // 5) POST /projects saves; GET /projects?id=missing returns 404
    {
      const rSave = mockRes();
      await routes.get(P + "/projects")(mockReq({
        method: "POST",
        url: P + "/projects",
        headers: { "content-type": "application/json" },
        body: { name: "REST项目", platform: "weixin", policyText: "正文" },
      }), rSave);
      assert.equal(rSave.getStatus(), 200, rSave.getBodyText());
      assert.ok(rSave.getJson().id);

      const rMiss = mockRes();
      await routes.get(P + "/projects")(mockReq({
        method: "GET",
        url: P + "/projects?id=nonexistent12",
      }), rMiss);
      assert.equal(rMiss.getStatus(), 404, rMiss.getBodyText());
    }

    // 6) artifact/parse-stream rejects oversized payload even when options + payload share chunk 1
    {
      const rOn = mockRes();
      await routes.get(P + "/beta")(mockReq({
        method: "POST",
        url: P + "/beta",
        headers: { "content-type": "application/json" },
        body: { enabled: true },
      }), rOn);
      assert.equal(rOn.getStatus(), 200);

      const opts = Buffer.from(JSON.stringify({ name: "huge.apk" }), "utf8");
      const head = Buffer.alloc(4);
      head.writeUInt32BE(opts.length, 0);
      const headerBytes = 4 + opts.length;
      const chunk1 = Buffer.concat([head, opts, Buffer.alloc(64)]);
      const declared = headerBytes + 600 * 1024 * 1024 + 1;
      const rHuge = mockRes();
      await routes.get(P + "/artifact/parse-stream")(mockReq({
        method: "POST",
        url: P + "/artifact/parse-stream",
        headers: {
          "content-type": "application/octet-stream",
          "content-length": String(declared),
        },
        body: chunk1,
      }), rHuge);
      assert.equal(rHuge.getStatus(), 413, rHuge.getBodyText());
      assert.equal(rHuge.getJson().code, "too-large");
    }

    // 7) Tools metadata & concise render
    // 6b) Round 2: GET-only routes reject POST with 405; /download checks boundary before existence & handles HEAD
    for (const p of ["/health", "/probe", "/download", "/ui", "/ui/app.js"]) {
      const r405 = mockRes();
      await routes.get(P + p)(mockReq({ method: "POST", url: P + p }), r405);
      assert.equal(r405.getStatus(), 405, `expected 405 for POST ${p}, got ${r405.getStatus()}`);
    }
    {
      const rOut = mockRes();
      await routes.get(P + "/download")(mockReq({ method: "GET", url: P + "/download?path=/nonexistent/outside.docx" }), rOut);
      assert.equal(rOut.getStatus(), 403, "boundary check must run before existence check");

      const rExt = mockRes();
      await routes.get(P + "/download")(mockReq({ method: "GET", url: P + "/download?path=" + encodeURIComponent(path.join(tmpDir, "out", "secret.txt")) }), rExt);
      assert.equal(rExt.getStatus(), 403, "non-docx/xlsx extension must be rejected 403");

      fs.mkdirSync(path.join(tmpDir, "out"), { recursive: true });
      const reportFile = path.join(tmpDir, "out", "demo.docx");
      fs.writeFileSync(reportFile, Buffer.from("PK\x03\x04demo"));
      const rHead = mockRes();
      await routes.get(P + "/download")(mockReq({ method: "HEAD", url: P + "/download?path=" + encodeURIComponent(reportFile) }), rHead);
      assert.equal(rHead.getStatus(), 200);
      assert.equal(rHead.getBodyText(), "", "HEAD /download must return empty body");
    }
    // 6c) Pre-destroyed request during /analyze settles cleanly instead of hanging
    {
      const deadReq = mockReq({ method: "POST", url: P + "/analyze", body: null });
      deadReq.destroy();
      const rDead = mockRes();
      await routes.get(P + "/analyze")(deadReq, rDead);
      assert.equal(rDead.getStatus(), 400);
    }

    const analyzeTool = tools.get("privacy_compliance_analyze");
    for (const k of ["productName", "appType", "serviceType", "sdkText"]) {
      assert.ok(k in analyzeTool.parameters.properties, `missing analyzeTool param: ${k}`);
    }
    const renderedAn = analyzeTool.output.render({}, {
      ok: true,
      platform: "weixin",
      standard: "strict",
      policy: { name: "p", chars: 10 },
      stats: { total: 4, conform: 1, nonconform: 1, pending: 1, na: 1, issue: 1, suggest: 0 },
      rows: [],
    });
    assert.ok(renderedAn[0].text.includes("不适用 1"), renderedAn[0].text);

    const betaTool = tools.get("beta_package_analysis_parse");
    assert.ok("sdkText" in betaTool.parameters.properties);
    assert.ok("probeLinks" in betaTool.parameters.properties);
    const renderedBeta = betaTool.output.render({}, {
      ok: true,
      format: "apk",
      platform: "android",
      manifest: { package: "com.example.demo", versionName: "1.0", permissions: ["CAMERA"] },
      judgeStats: { total: 1, suspectedNonconform: 1 },
      findings: [{ no: "5.1.1.1", title: "测试项", suggested: "倾向不符合", evidence: ["x".repeat(500)] }],
    });
    assert.ok(renderedBeta[0].text.includes("com.example.demo"));
    assert.ok(!renderedBeta[0].text.includes("x".repeat(100)), "beta render must be concise, not raw JSON dump");

    console.log("ok: index.js routes, security guards, streaming size check, and tool render");
  } finally {
    if (oldStateDir === undefined) delete process.env.PRIVACY_STATE_DIR;
    else process.env.PRIVACY_STATE_DIR = oldStateDir;
    if (oldProjDir === undefined) delete process.env.PRIVACY_PROJECT_DIR;
    else process.env.PRIVACY_PROJECT_DIR = oldProjDir;
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function testFrontendVm() {
  const appSrc = fs.readFileSync(path.join(REPO_ROOT, "webui/static/app.js"), "utf8");
  const ids = new Map();
  function mkEl(tag = "div") {
    const classes = new Set();
    const node = {
      tagName: tag.toUpperCase(),
      value: "",
      textContent: "",
      innerHTML: "",
      disabled: false,
      checked: false,
      style: {},
      children: [],
      options: [],
      className: "",
      classList: {
        add(c) { classes.add(c); },
        remove(c) { classes.delete(c); },
        contains(c) { return classes.has(c); },
        toggle(c, f) { if (f === undefined) { classes.has(c) ? classes.delete(c) : classes.add(c); } else if (f) classes.add(c); else classes.delete(c); },
      },
      setAttribute() {},
      removeAttribute() {},
      addEventListener() {},
      dispatchEvent() {},
      appendChild(n) { node.children.push(n); return n; },
      replaceChildren(...ns) { node.children = ns; },
      scrollIntoView() {},
    };
    return node;
  }
  const document = {
    addEventListener() {},
    createElement: mkEl,
    getElementById(id) {
      if (!ids.has(id)) ids.set(id, mkEl());
      return ids.get(id);
    },
  };
  let beaconCount = 0;
  let modelsReply = { models: ["m1", "m2"], defaultModel: "m1", source: "remote" };
  const window = { addEventListener() {}, location: { origin: "http://127.0.0.1:8765" }, scrollTo() {} };
  window.parent = window;
  const ctx = {
    document,
    window,
    URL,
    Blob,
    AbortController,
    console,
    navigator: { sendBeacon() { beaconCount += 1; return true; } },
    setTimeout() { return 1; },
    clearTimeout() {},
    setInterval() { return 1; },
    clearInterval() {},
    Event: class { constructor(t) { this.type = t; } },
    fetch: async (u, init) => {
      if (String(u).endsWith("/models")) return { status: 200, json: async () => modelsReply };
      if (String(u).endsWith("/projects/save")) {
        const body = init && init.body ? JSON.parse(init.body) : {};
        return { status: 200, json: async () => ({ ok: true, id: body.id || "srv123456789" }) };
      }
      if (String(u).endsWith("/projects/delete")) return { status: 200, json: async () => ({ ok: true, deleted: true }) };
      if (String(u).endsWith("/projects")) return { status: 200, json: async () => ({ ok: true, projects: [], dir: "" }) };
      return { status: 200, json: async () => ({ ok: true }) };
    },
    confirm: () => true,
    localStorage: { getItem() { return null; }, setItem() {} },
  };
  vm.runInNewContext(
    appSrc.replace(
      'document.addEventListener("DOMContentLoaded", boot);',
      'globalThis.api={state,renderProjectRow,renderItem,renderTabs,fetchModels,canUseKeylessAi,hasAiAuth,applyProject,flushSave,flushOnUnload,newProject};',
    ),
    ctx,
  );
  const { state, renderProjectRow, renderItem, renderTabs, fetchModels, canUseKeylessAi, hasAiAuth, applyProject, flushSave, flushOnUnload } = ctx.api;
  const $ = (id) => document.getElementById(id);

  // 1) canUseKeylessAi rejects file://localhost; hasAiAuth rejects custom with empty baseUrl
  $("provider").value = "custom";
  $("baseUrl").value = "";
  $("apiKey").value = "sk-" + "A".repeat(24);
  assert.equal(hasAiAuth(), false);
  $("baseUrl").value = "file://localhost/etc/passwd";
  assert.equal(canUseKeylessAi(), false);
  $("baseUrl").value = "http://127.0.0.1:11434/v1";
  assert.equal(canUseKeylessAi(), true);

  // 1b) applyProject normalizes legacy "app" platform to "android"
  $("platform").options = [{ value: "weixin" }, { value: "android" }, { value: "ios" }];
  applyProject({ id: "leg123456789", name: "Legacy", platform: "app", policyText: "正文" });
  assert.equal($("platform").value, "android");

  // 1c) flushSave pre-allocates 12-char hex project id client-side
  state.project = { id: "", name: "" };
  $("policyText").value = "测试政策正文";
  await flushSave("test");
  assert.match(state.project.id, /^[0-9a-f]{12}$/);

  // 2) fetchModels preserves non-empty custom model name, fills when empty
  $("provider").value = "deepseek";
  $("baseUrl").value = "https://api.deepseek.com";
  $("model").value = "my-custom-model";
  await fetchModels();
  assert.equal($("model").value, "my-custom-model");
  $("model").value = "";
  await fetchModels();
  assert.equal($("model").value, "m1");

  // 3) renderTabs resets na filter to all when na count is 0
  state.result = { platform: "weixin", standard: "strict", rows: [{ no: "1", conclusion: "符合", mode: "policy", source: "政策文本" }] };
  state.filter = "na";
  renderTabs();
  assert.equal(state.filter, "all");

  // 4) sel.onchange sets advice="无" when switching 不符合 -> 符合, restores when switching back
  state.result = {
    platform: "weixin",
    standard: "strict",
    rows: [{ no: "5.1.1.1", title: "测试", conclusion: "不符合", advice: "应补充说明", mode: "policy", source: "政策文本" }],
    worklist: [],
  };
  state.expanded = { "5.1.1.1": true };
  state.overrides = {};
  const card = renderItem(state.result.rows[0]);
  const sel = card.children[1].children.flatMap((c) => c.children || []).find((c) => c.tagName === "SELECT");
  assert.ok(sel, "conclusion select not found");
  sel.value = "符合";
  sel.onchange();
  assert.equal(state.overrides["5.1.1.1"].advice, "无");
  const card2 = renderItem(Object.assign({}, state.result.rows[0], state.overrides["5.1.1.1"]));
  const sel2 = card2.children[1].children.flatMap((c) => c.children || []).find((c) => c.tagName === "SELECT");
  sel2.value = "不符合";
  sel2.onchange();
  assert.equal(state.overrides["5.1.1.1"].advice, "应补充说明");

  // 4b) One-click adopt pkg evidence appends to process WITHOUT changing conclusion
  const pkgRow = {
    no: "5.7.3.1", title: "设备信息", conclusion: "待核实", process: "原过程", advice: "无",
    mode: "hybrid", source: "两者结合",
    pkg: { suggested: "需实测", evidence: ["SplashActivity.onCreate → getImei"], aiReason: "建议抓包确认" },
  };
  state.result = { platform: "android", standard: "strict", rows: [pkgRow], worklist: [] };
  state.expanded = { "5.7.3.1": true };
  state.overrides = {};
  const pCard = renderItem(pkgRow);
  const allBtns = [];
  (function walk(n) {
    if (!n) return;
    if (n.tagName === "BUTTON") allBtns.push(n);
    (n.children || []).forEach(walk);
  })(pCard);
  const adoptBtn = allBtns.find((b) => b.textContent === "一键填入测试过程");
  assert.ok(adoptBtn, "adopt button missing");
  adoptBtn.onclick();
  assert.ok(state.overrides["5.7.3.1"].process.includes("【代码侧静态核查线索】"));
  assert.ok(state.overrides["5.7.3.1"].process.includes("SplashActivity.onCreate → getImei"));
  assert.equal(state.overrides["5.7.3.1"].conclusion, undefined, "adopt button must NOT change conclusion");

  // 5) Deleting active project clears workspace so beforeunload sendBeacon does not resurrect it
  state.project = { id: "p-active", name: "Active" };
  $("policyText").value = "敏感政策内容";
  state.policy = { fileName: "p.txt", text: "敏感政策内容" };
  const row = renderProjectRow({ id: "p-active", name: "Active", platform: "weixin", stats: {} });
  const delBtn = row.children[2].children[2];
  await delBtn.onclick({ stopPropagation() {} });
  assert.equal(state.project.id, "");
  assert.equal($("policyText").value, "");
  assert.equal(state.policy, null);
  flushOnUnload();
  assert.equal(beaconCount, 0, "deleted project must not be resurrected by sendBeacon");

  // 6) chrome.js updates .dim / aria-disabled when .hidden toggles at scrollY === 0
  const chromeSrc = fs.readFileSync(path.join(REPO_ROOT, "webui/static/chrome.js"), "utf8");
  let moCb = null;
  const nodes = {
    "card-target": { offsetTop: 0, classList: { contains: () => false } },
    "card-policy": { offsetTop: 200, classList: { contains: () => false } },
    "cardResult": { offsetTop: 400, hidden: true, classList: { contains(c) { return c === "hidden" && this._h; }, _h: true } },
    "cardExport": { offsetTop: 600, hidden: true, classList: { contains(c) { return c === "hidden" && this._h; }, _h: true } },
  };
  const stepLinks = Object.keys(nodes).map((id) => {
    const attrs = {};
    const cls = new Set();
    return {
      getAttribute: (k) => (k === "href" ? "#" + id : attrs[k] ?? null),
      setAttribute: (k, v) => { attrs[k] = v; },
      removeAttribute: (k) => { delete attrs[k]; },
      addEventListener() {},
      classList: {
        toggle(c, f) { f ? cls.add(c) : cls.delete(c); },
        contains(c) { return cls.has(c); },
      },
    };
  });
  const cCtx = {
    document: {
      documentElement: { setAttribute() {} },
      body: { scrollHeight: 1000 },
      getElementById(id) {
        if (id === "steps") return { querySelectorAll: () => stepLinks };
        return nodes[id] || null;
      },
    },
    window: { scrollY: 0, innerHeight: 800, addEventListener() {}, parent: null },
    MutationObserver: class { constructor(cb) { moCb = cb; } observe() {} },
    requestAnimationFrame: (cb) => cb(),
  };
  cCtx.window.parent = cCtx.window;
  vm.runInNewContext(chromeSrc, cCtx);
  assert.equal(stepLinks[2].getAttribute("aria-disabled"), "true");
  nodes.cardResult.classList._h = false;
  moCb();
  assert.equal(stepLinks[2].getAttribute("aria-disabled"), null, "Step 3 must unlock even when scrollY === 0");

  console.log("ok: frontend VM regressions (keyless, fetchModels, na tab, advice sync, active delete, chrome.js mask)");
}

(async () => {
  await testIndexJs();
  await testFrontendVm();
})().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
