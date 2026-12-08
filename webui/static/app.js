/* 隐私合规检测工作台 —— 本地版前端
 *
 * 纯原生 JS，不依赖框架与构建：用户解压即用，不必装 node。
 * 进度落盘在服务端（~/.privacy-compliance/projects），关掉页面/关掉工具都能回来接着做；
 * 浏览器 localStorage 只存模型连接信息，政策原文与结论一律不进浏览器。
 */
(() => {
  "use strict";

  const API = (typeof window !== "undefined" && window.__PC_API_BASE__) || "/api";
  const LS_MODEL = "pc-model-settings"; // 只持久化模型连接信息，不含政策内容
  const AUTOSAVE_MS = 800;             // 打字停顿多久落一次盘

  // 平台 → 展示名/标签样式。新增平台只改这里，避免各处散落 if/else。
const PLATFORM_META = {
  weixin:   { label: "微信服务号",   short: "服务号",  cls: "ok"   },
  gzghao:   { label: "微信公众号",   short: "公众号",  cls: "ok"   },
  zhifubao: { label: "支付宝生活号", short: "生活号",  cls: "warn" },
  miniapp:  { label: "微信小程序",   short: "小程序",  cls: "ok"   },
  harmony:  { label: "鸿蒙元服务",   short: "鸿蒙",    cls: "ok"   },
  app:      { label: "移动应用",     short: "APP",     cls: "warn" },
};
function platformMeta(id) {
  return PLATFORM_META[id] || { label: id || "未知平台", short: id || "?", cls: "gray" };
}

const state = {
    providers: {},
    health: null,
    policy: null,        // { text, fileName, fileBase64 }
    result: null,        // analyze 的返回体
    overrides: {},       // 编号 → { conclusion, process, advice }
    filter: "nonconform",
    keyword: "",
    onlyEdited: false,
    expanded: {},
    exported: null,
    review: null, // { confirmed: false, generatedAdvice: {} }
    busy: "",
    project: { id: "", name: "" },  // 当前项目（自动保存的目标）
    projects: [],                    // 项目栏列表
    saveTimer: null,
    saveSeq: 0,
    expandedOnsite: {},
  };

  const $ = (id) => document.getElementById(id);
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };

  const CONCLUSION = {
    "符合": { tag: "ok", label: "符合" },
    "不符合": { tag: "bad", label: "不符合" },
    "待核实": { tag: "warn", label: "待核实" },
    "不适用": { tag: "gray", label: "不适用" },
  };
  const FILTERS = [
    ["all", "全部"],
    ["nonconform", "不符合"],
    ["manual", "需人工操作"],
    ["review", "带复核"],
    ["conform", "符合"],
    ["na", "不适用"],
  ];

  /* ── 通用 ──────────────────────────────────────────── */

  let toastTimer = null;
  function toast(msg, isErr) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast on" + (isErr ? " err" : "");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.className = "toast"; }, isErr ? 6000 : 3000);
  }

  async function getJson(path) {
    const res = await fetch(API + path, { headers: { Accept: "application/json" } });
    return res.json();
  }

  async function postJson(path, body) {
    const res = await fetch(API + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    let data;
    try { data = await res.json(); }
    catch (err) { throw new Error("服务端返回非 JSON（HTTP " + res.status + "）"); }
    return data;
  }


  /* ── 项目栏 + 自动保存 ─────────────────────────────── */

  let saveState = "idle";   // idle | saving | saved | error

  function setSaveFlag(txt, cls) {
    const n = $("saveFlag");
    if (!n) return;
    n.textContent = txt || "";
    n.className = "saveflag" + (cls ? " " + cls : "");
  }

  function currentFormState() {
    return {
      name: $("projectName").value.trim(),
      productName: $("productName").value.trim(),
      platform: $("platform").value,
      standard: $("standard").value,
      policyText: $("policyText").value,
      policyName: (state.policy && state.policy.fileName) || "",
      policySummary: (state.result && state.result.policy) || null,
      stats: state.result ? counts() : null,
      overrides: state.overrides,
      info: {
        type: $("i_type").value.trim(),
        wechat_id: $("i_wechat_id").value.trim(),
        cert_subject: $("i_cert_subject").value.trim(),
        account_type: $("i_account_type").value.trim(),
      },
      serviceType: $("i_svc").value,
      sdkText: $("i_sdk").value,
    };
  }

  /** 立刻落盘（autosave 的最终动作）。force=false 时内容没变就跳过。 */
  async function flushSave(reason) {
    const form = currentFormState();
    const hasThing = form.policyText || form.policyName || state.result;
    if (!hasThing) return;
    // 还没 id 且有实质内容 → 先建一个项目
    const payload = Object.assign({}, form);
    if (state.project.id) payload.id = state.project.id;
    if (state.exported) payload.exported = true;
    if (state.result && state.result.ai) payload.aiUsed = !!(state.result.ai || {}).used;
    const seq = ++state.saveSeq;
    setSaveFlag("保存中…", "busy");
    try {
      const res = await postJson("/projects/save", payload);
      if (seq !== state.saveSeq) return;    // 有更新的保存请求在路上，忽略本次回执
      if (!res.ok) throw new Error(res.error || "保存失败");
      state.project.id = res.id;
      if (!state.project.name && form.name) state.project.name = form.name;
      const t = new Date();
      setSaveFlag("已保存 " + t.toLocaleTimeString(), "ok");
      saveState = "saved";
    } catch (err) {
      setSaveFlag("保存失败：" + err.message, "bad");
      saveState = "error";
    }
  }

  /** 防抖：输入后 AUTOSAVE_MS 落盘一次。 */
  function scheduleSave(reason) {
    if (["file", "form", "sdk"].includes(reason)) invalidateReview();
    if (state.saveTimer) clearTimeout(state.saveTimer);
    setSaveFlag("待保存…", "busy");
    state.saveTimer = setTimeout(() => {
      state.saveTimer = null;
      flushSave(reason);
    }, AUTOSAVE_MS);
  }

  /** 页面要关/切走时强制落一次（用 keepalive 保证请求发出）。 */
  function flushOnUnload() {
    const form = currentFormState();
    if (!(form.policyText || form.policyName || state.result)) return;
    const payload = Object.assign({}, form, { id: state.project.id || undefined });
    try {
      const body = JSON.stringify(payload);
      if (navigator.sendBeacon) {
        navigator.sendBeacon(API + "/projects/save", new Blob([body], { type: "application/json" }));
      }
    } catch (e) { /* 尽力而为 */ }
  }

  function collectForm() {
    const f = currentFormState();
    return f;
  }

  let viewGeneration = 0, reviewRevision = 0, overridePlatform = "";
  function applyProject(p) {
    ++viewGeneration; ++state.saveSeq; invalidateReview(); overridePlatform = p.platform || "weixin";
    state.project = { id: p.id, name: p.name || "" };
    $("projectName").value = p.name || "";
    $("productName").value = p.productName || "";
    $("platform").value = p.platform || "weixin";
    // 新项目默认宽松；已保存项目若有明确口径则原样恢复
    $("standard").value = p.standard || "lenient";
    $("policyText").value = p.policyText || "";
    const info = p.info || {};
    $("i_type").value = info.type || "";
    $("i_wechat_id").value = info.wechat_id || "";
    $("i_cert_subject").value = info.cert_subject || "";
    $("i_account_type").value = info.account_type || "";
    $("i_svc").value = p.serviceType || "auto";
    $("i_sdk").value = p.sdkText || "";
    state.overrides = p.overrides || {};
    state.exported = null;
    state.result = null;
    state.expanded = {};
    $("cardResult").classList.add("hidden");
    $("cardExport").classList.add("hidden");
    $("fileName").textContent = p.policyName ? p.policyName + "（已存档）" : "";
    state.policy = p.policyName ? { fileName: p.policyName, fileBase64: "", text: p.policyText || "" } : null;
    if (p.policyText) {
      $("analyzeNote").textContent = "已恢复存档，点「开始检测」重新研判";
    }
    setSaveFlag("已载入项目", "ok");
    closeDrawer();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function newProject() {
    ++viewGeneration; ++state.saveSeq; invalidateReview(); overridePlatform = "";
    state.project = { id: "", name: "" };
    state.result = null;
    state.overrides = {};
    state.exported = null;
    state.expanded = {};
    state.policy = null;
    ["projectName", "productName", "policyText", "i_type", "i_wechat_id", "i_cert_subject", "i_account_type",
       "i_sdk", "i_sdk_url"]
      .forEach((id) => { $(id).value = ""; });
    $("fileName").textContent = "";
    $("standard").value = "lenient";
    $("i_svc").value = "auto";
    $("cardResult").classList.add("hidden");
    $("cardExport").classList.add("hidden");
    setSaveFlag("");
    closeDrawer();
    toast("已新建项目");
  }

  function fmtTime(ms) {
    if (!ms) return "";
    const d = new Date(ms);
    const p = (n) => String(n).padStart(2, "0");
    return d.getFullYear() + "-" + p(d.getMonth() + 1) + "-" + p(d.getDate()) +
      " " + p(d.getHours()) + ":" + p(d.getMinutes());
  }

  async function openDrawer() {
    $("drawer").classList.remove("hidden");
    $("mask").classList.remove("hidden");
    await loadProjects();
  }

  function closeDrawer() {
    $("drawer").classList.add("hidden");
    $("mask").classList.add("hidden");
  }

  async function loadProjects() {
    const box = $("plist");
    box.innerHTML = "";
    box.appendChild(el("p", "mini", "读取中…"));
    try {
      const res = await getJson("/projects");
      state.projects = res.projects || [];
      $("projectDir").textContent = res.dir || "";
      box.innerHTML = "";
      if (!state.projects.length) {
        box.appendChild(el("p", "mini", "还没有项目。填好政策开始检测，进度会自动存到这里。"));
        return;
      }
      state.projects.forEach((p) => box.appendChild(renderProjectRow(p)));
    } catch (err) {
      box.innerHTML = "";
      box.appendChild(el("p", "mini bad", "读取项目失败：" + err.message));
    }
  }

  function renderProjectRow(p) {
    const row = el("div", "prow" + (p.id === state.project.id ? " on" : ""));
    const top = el("div", "prow-top");
    top.appendChild(el("span", "prow-name", p.name || p.productName || "未命名项目"));
    top.appendChild(el("span", "tag " + platformMeta(p.platform).cls,
      platformMeta(p.platform).short));
    if (p.standard === "lenient") top.appendChild(el("span", "tag gray", "宽松"));
    row.appendChild(top);

    const st = p.stats || {};
    const meta = el("div", "prow-meta");
    meta.textContent = [
      p.productName || "",
      "不符合 " + (st.nonconform || 0),
      "已改 " + (p.overrides || 0),
      p.policyChars ? p.policyChars + " 字" : "",
    ].filter(Boolean).join(" · ");
    row.appendChild(meta);

    const bot = el("div", "prow-bot");
    bot.appendChild(el("span", "mini", fmtTime(p.updatedAt)));
    const open = el("button", "btn ghost sm", "打开");
    open.onclick = async (e) => {
      e.stopPropagation();
      try {
        const r = await getJson("/projects?id=" + encodeURIComponent(p.id));
        if (!r.ok) throw new Error(r.error || "读取失败");
        applyProject(r.project);
      } catch (err) { toast("打开失败：" + err.message, true); }
    };
    const del = el("button", "btn ghost sm danger", "删除");
    del.onclick = async (e) => {
      e.stopPropagation();
      if (!confirm("删除项目「" + (p.name || p.id) + "」？该操作不可恢复。")) return;
      try {
        await postJson("/projects/delete", { id: p.id });
        if (state.project.id === p.id) state.project = { id: "", name: "" };
        await loadProjects();
      } catch (err) { toast("删除失败：" + err.message, true); }
    };
    bot.appendChild(open);
    bot.appendChild(del);
    row.appendChild(bot);
    row.onclick = () => open.onclick(new Event("click"));
    return row;
  }

  /* ── 模型接入 ──────────────────────────────────────── */

  function loadModelSettings() {
    let saved = {};
    try { saved = JSON.parse(localStorage.getItem(LS_MODEL) || "{}"); } catch (e) { saved = {}; }
    return {
      provider: saved.provider || "deepseek",
      baseUrl: saved.baseUrl || "",
      apiKey: saved.apiKey || "",
      model: saved.model || "",
    };
  }

  function saveModelSettings() {
    localStorage.setItem(LS_MODEL, JSON.stringify({
      provider: $("provider").value,
      baseUrl: $("baseUrl").value,
      apiKey: $("apiKey").value,
      model: $("model").value,
    }));
  }

  function applyProvider(name) {
    const p = state.providers[name];
    if (!p) return;
    $("providerNote").textContent = p.note || "";
    if (name !== "custom") {
      $("baseUrl").value = p.baseUrl || "";
      if (p.models && p.models.length) $("model").value = p.models[0];
    }
    const list = $("modelList");
    list.innerHTML = "";
    (p.models || []).forEach((m) => {
      const o = el("option");
      o.value = m;
      list.appendChild(o);
    });
    saveModelSettings();
  }

  async function testConnection() {
    const out = $("testResult");
    out.className = "mini";
    out.textContent = "正在连接…";
    $("btnTest").disabled = true;
    try {
      const res = await postJson("/test-model", {
        baseUrl: $("baseUrl").value.trim(),
        apiKey: $("apiKey").value.trim(),
        model: $("model").value.trim(),
      });
      if (res.ok) {
        out.className = "mini ok";
        out.textContent = "连接正常 · " + res.model + " 回复：" + (res.reply || "(空)");
      } else {
        out.className = "mini bad";
        out.textContent = "失败：" + (res.error || "未知错误");
      }
    } catch (err) {
      out.className = "mini bad";
      out.textContent = "失败：" + err.message;
    } finally {
      $("btnTest").disabled = false;
    }
  }

  /* ── 导入政策 ──────────────────────────────────────── */

  function readFile(file) {
    if (!file) return;
    const generation = viewGeneration;
    const reader = new FileReader();
    reader.onload = () => {
      if (generation !== viewGeneration) return;
      const text = String(reader.result || "");
      const base64 = text.includes(",") ? text.slice(text.indexOf(",") + 1) : text;
      state.policy = { fileName: file.name, fileBase64: base64, text: "" };
      $("fileName").textContent = file.name + " · " + Math.round(file.size / 1024) + " KB";
      if (/\.(txt|md)$/i.test(file.name)) {
        try {
          const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
          $("policyText").value = new TextDecoder("utf-8").decode(bytes);
        } catch (e) { /* 保留空文本即可 */ }
      } else {
        // docx/pdf 不在前端解，交给后端解析，这里只清空避免误用旧文本
        $("policyText").value = "";
      }
      $("analyzeNote").textContent = "";
      scheduleSave("file");
    };
    reader.readAsDataURL(file);
  }

  /* ── 检测 ──────────────────────────────────────────── */

  async function analyze() {
    if (state.busy) return;
    const text = $("policyText").value.trim();
    const hasFile = state.policy && state.policy.fileBase64;
    if (!text && !hasFile) {
      toast("请先导入政策文件或粘贴正文", true);
      return;
    }
    if (!$("productName").value.trim()) {
      toast("请填检测对象名称（会出现在报告封面与文件名）", true);
      return;
    }
    state.busy = "analyze";
    $("btnAnalyze").disabled = true;
    $("analyzeNote").textContent = "研判中…（97 项，未开 AI 时约 1 秒）";
    const project = state.project;
    const generation = ++viewGeneration;
    invalidateReview();
    $("cardExport").classList.add("hidden");

    const payload = {
      platform: $("platform").value,
      standard: $("standard").value,
      useAi: $("useAi").checked && Boolean($("apiKey").value.trim()),
      apiKey: $("apiKey").value.trim(),
      baseUrl: $("baseUrl").value.trim(),
      model: $("model").value.trim(),
      productName: $("productName").value.trim(),
      name: $("productName").value.trim(),
      // 服务类型决定 5.3.1.4 / 5.3.1.5 哪一项适用（见「需人工操作」互斥项说明）
      appType: $("i_type").value.trim(),
      serviceType: $("i_svc").value,
      // 第三方 SDK 清单：作为 AI 研判上下文，并由规则层逐个核对隐私政策是否披露
      sdkText: $("i_sdk").value,
    };
    if (hasFile && !text) {
      payload.fileBase64 = state.policy.fileBase64;
      payload.fileName = state.policy.fileName;
    } else {
      payload.text = text;
    }

    try {
      const res = await postJson("/analyze", payload);
      if (generation !== viewGeneration || project !== state.project) return;
      if (overridePlatform && overridePlatform !== payload.platform && res.ok) state.overrides = {};
      if (res.ok) overridePlatform = payload.platform;
      if (res.ok === false || res.ok === undefined) {
        toast("检测失败：" + (res.error || "未知错误"), true);
        $("analyzeNote").textContent = res.detail ? String(res.detail).slice(-600) : "";
        return;
      }
      state.result = res;
      state.filter = "nonconform";
      if (!state.project.name) {
        const guess = $("projectName").value.trim() || $("productName").value.trim();
        state.project.name = guess;
        if (!$("projectName").value.trim() && guess) $("projectName").value = guess;
      }
      renderResult();
      await flushSave("analyze");
      $("cardResult").classList.remove("hidden");
      const stamp = $("stampDate");
      if (stamp) {
        const d = new Date();
        stamp.textContent = d.getFullYear() + "." + String(d.getMonth() + 1).padStart(2, "0") + "." + String(d.getDate()).padStart(2, "0");
      }
      $("cardExport").classList.remove("hidden");
      $("cardResult").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (err) {
      toast("检测失败：" + err.message, true);
    } finally {
      state.busy = "";
      $("btnAnalyze").disabled = false;
      $("analyzeNote").textContent = "";
    }
  }

  function effectiveRows() {
    if (!state.result || !state.result.rows) return [];
    return state.result.rows.map((row) => {
      const ov = state.overrides[row.no];
      return ov ? Object.assign({}, row, ov, { edited: true }) : row;
    });
  }

  function counts() {
    const out = { total: 0, nonconform: 0, pending: 0, conform: 0, na: 0, issue: 0, suggest: 0 };
    effectiveRows().forEach((r) => {
      out.total += 1;
      if (r.conclusion === "不符合") {
        out.nonconform += 1;
        if (r.priority === "问题项") out.issue += 1; else out.suggest += 1;
      } else if (r.conclusion === "待核实") out.pending += 1;
      else if (r.conclusion === "不适用") out.na += 1;
      else out.conform += 1;
    });
    return out;
  }

  /* ── 渲染 ──────────────────────────────────────────── */

  function renderResult() {
    const res = state.result;
    const policy = res.policy || {};
    $("resultNote").textContent =
      "展开检测项可查看原文摘录和判定口径。「需人工操作」须补充实测证据；「带复核」须核对初判。" +
      " 平台 " + platformMeta(res.platform).label +
      " · 口径 " + (res.standard === "lenient" ? "宽松（只报硬伤）" : "严格（正式报告）") +
      (policy.n_chars ? " · 政策 " + policy.n_chars + " 字" : "") +
      (res.serviceType === "standard" ? " · 服务类型：常见类型（判 5.3.1.4）" : "") +
      (res.serviceType === "nonstandard" ? " · 服务类型：非常见类型（判 5.3.1.5）" : "") +
      (res.sdk && res.sdk.total ? " · SDK 清单 " + res.sdk.total + " 个，政策未提及 " + res.sdk.missing.length + " 个" : "");

    renderStats();
    renderManual();
    renderTabs();
    renderItems();

    const ai = res.ai || {};
    $("exportNote").textContent = ai.used
      ? "AI 研判已启用（" + (ai.model || "") + "）" + (ai.reason ? " · " + ai.reason : "")
      : "纯规则引擎" + (ai.reason ? " · " + ai.reason : "");
  }

  function renderStats() {
    const c = counts();
    const wrap = $("stats");
    wrap.innerHTML = "";
    // 比例带：四种结论各占一段，宽度就是项数
    const bar = el("div", "vbar");
    [["不符合", c.nonconform, "bad"], ["待核实", c.pending, "warn"],
     ["符合", c.conform, "ok"], ["不适用", c.na, "gray"]].forEach(([k, v, cls]) => {
      if (!v) return;
      const seg = el("span", "seg " + cls);
      seg.style.flexGrow = String(v);
      seg.title = k + " " + v;
      bar.appendChild(seg);
    });
    wrap.appendChild(bar);
    const cards = [
      ["总数", c.total, ""],
      ["不符合", c.nonconform, "bad"],
      ["其中问题项", c.issue, "bad"],
      ["建议项", c.suggest, "warn"],
      ["待核实", c.pending, "warn"],
      ["符合", c.conform, "ok"],
      ["不适用", c.na, "gray"],
    ];
    cards.forEach(([k, v, cls]) => {
      const d = el("div", "stat " + cls);
      d.appendChild(el("div", "k", k));
      d.appendChild(el("div", "v", String(v)));
      wrap.appendChild(d);
    });
  }

  function renderManual() {
    const box = $("manualBox");
    const wl = (state.result.worklist || []).filter((w) => w.needed);
    box.innerHTML = "";
    if (!wl.length) {
      box.classList.add("hidden");
      return;
    }
    box.classList.remove("hidden");
    // 两拨分开列（用户 2026-12-07 定稿）：
    //   需人工操作 —— 默认人工项，工具不下结论，必须本人操作/抓包后补；
    //   带复核     —— 工具已给结论，但要对照实际功能复核后才能写进报告。
    const groups = [
      ["manual", "需人工操作", "工具不下结论，需本人到号内操作、查历史信息或抓包截图后补结论"],
      ["review", "带复核", "已有初判结论，需对照实际功能 / 渠道复核后确认"],
    ];
    groups.forEach(([g, title, desc]) => {
      const items = wl.filter((w) => (w.group || "review") === g);
      if (!items.length) return;
      const byKind = {};
      items.forEach((w) => { (byKind[w.kind] = byKind[w.kind] || []).push(w); });
      const h = el("h3", null,
        title + " " + items.length + " 项：" +
        Object.entries(byKind).map(([k, v]) => k + " " + v.length).join(" · "));
      box.appendChild(h);
      box.appendChild(el("p", "mini", desc));
      const ul = el("ul");
      items.slice(0, 60).forEach((w) => {
        const li = el("li");
        li.appendChild(el("code", null, w.no + " "));
        li.appendChild(document.createTextNode(w.title || ""));
        li.appendChild(el("span", "how", " — " + w.kind + "：" + (w.hint || "")));
        if (w.onsite && w.onsite.kind) li.appendChild(el("span", "tag gray", w.onsite.kind));
        ul.appendChild(li);
      });
      if (items.length > 60) {
        ul.appendChild(el("li", "how", "…… 其余 " + (items.length - 60) + " 项见下方「" + title + "」筛选"));
      }
      box.appendChild(ul);
    });
  }

  function renderTabs() {
    const c = counts();
    const map = {
      all: c.total, nonconform: c.nonconform, pending: c.pending,
      manual: ((state.result.worklistStats || {}).byGroup || {}).manual || 0,
      review: ((state.result.worklistStats || {}).byGroup || {}).review || 0,
      conform: c.conform, na: c.na,
    };
    const wrap = $("tabs");
    wrap.innerHTML = "";
    FILTERS.forEach(([key, label]) => {
      const n = map[key] || 0;
      if (key === "na" && !n) return;
      const b = el("button", "tab" + (state.filter === key ? " on" : ""), label + " " + n);
      b.onclick = () => { state.filter = key; renderTabs(); renderItems(); };
      wrap.appendChild(b);
    });
  }

  function passFilter(row) {
    if (state.onlyEdited && !row.edited) return false;
    const kw = state.keyword.trim().toLowerCase();
    if (kw) {
      const hay = (row.no + " " + row.title + " " + row.group + " " + row.requirement).toLowerCase();
      if (!hay.includes(kw)) return false;
    }
    if (state.filter === "all") return true;
    if (state.filter === "nonconform") return row.conclusion === "不符合";
    if (state.filter === "conform") return row.conclusion === "符合";
    if (state.filter === "na") return row.conclusion === "不适用";
    if (state.filter === "manual" || state.filter === "review") {
      const w = (state.result.worklist || []).find((x) => x.no === row.no);
      return Boolean(w && w.needed && (w.group || "review") === state.filter);
    }
    return true;
  }

  function renderItems() {
    const wrap = $("items");
    wrap.innerHTML = "";
    const rows = effectiveRows().filter(passFilter);
    if (!rows.length) {
      wrap.appendChild(el("p", "mini", "当前筛选下没有条目。"));
      return;
    }
    let lastGroup = null;
    rows.forEach((row) => {
      if (row.group !== lastGroup) {
        wrap.appendChild(el("div", "group-hd", row.group || row.section || ""));
        lastGroup = row.group;
      }
      wrap.appendChild(renderItem(row));
    });
  }

  function renderItem(row) {
    const open = state.expanded[row.no];
    const box = el("div", "item");
    const hd = el("div", "item-hd");
    hd.appendChild(el("span", "item-no", row.no));
    hd.appendChild(el("span", "item-title", row.title));

    const meta = CONCLUSION[row.conclusion] || { tag: "gray", label: row.conclusion || "—" };
    box.classList.add("c-" + meta.tag);
    const tags = el("span", "tags");
    tags.appendChild(el("span", "tag " + meta.tag, meta.label));
    tags.appendChild(el("span", "tag gray", row.priority || ""));
    const w0 = (state.result.worklist || []).find((x) => x.no === row.no);
    if (row.mode === "manual") {
      // 默认人工项：要去号内操作/查历史/截图后补结论；标了 capture 的还得抓包
      tags.appendChild(el("span", "tag warn", row.capture ? "人工 · 需抓包" : "人工操作"));
    } else if (w0 && w0.needed && (w0.group || "review") === "review") {
      tags.appendChild(el("span", "tag gray", "带复核"));
    }
    if (row.edited) tags.appendChild(el("span", "tag edited", "已改"));
    hd.appendChild(tags);
    hd.onclick = () => {
      state.expanded[row.no] = !state.expanded[row.no];
      renderItems();
    };
    box.appendChild(hd);

    if (!open) return box;
    const bd = el("div", "item-bd");

    const kv = (k, v) => {
      const d = el("div", "kv");
      d.appendChild(el("div", "k", k));
      const val = el("div", "v");
      if (Array.isArray(v)) {
        const ul = el("ul");
        v.forEach((x) => ul.appendChild(el("li", null, x)));
        val.appendChild(ul);
      } else {
        val.textContent = v || "—";
      }
      d.appendChild(val);
      return d;
    };

    bd.appendChild(kv("检测要求", row.requirement));
    bd.appendChild(kv("分类 / 来源", (row.category || "") + " · " + (row.source || "")));
    const w = w0;
    if (w && w.needed) {
      bd.appendChild(kv((w.group || "review") === "manual" ? "需人工操作" : "带复核",
        w.kind + "：" + (w.hint || "")));
    }
    const on = row.onsite;
    if (on) {
      const openOn = state.expandedOnsite[row.no];
      const head = el("div", "sublabel onsite-hd",
        "现场校验（" + (on.kind || "界面操作") + "）" + (openOn ? " ▾" : " ▸"));
      head.onclick = () => {
        state.expandedOnsite[row.no] = !state.expandedOnsite[row.no];
        renderItems();
      };
      bd.appendChild(head);
      if (openOn) {
        if (on.where) bd.appendChild(kv("去哪儿", on.where));
        if (on.how && on.how.length) bd.appendChild(kv("怎么走", on.how));
        if (on.look && on.look.length) bd.appendChild(kv("看什么", on.look));
        if (on.shot) bd.appendChild(kv("截什么图", on.shot));
        if (on.format) bd.appendChild(kv("写法", on.format));
      }
    }
    bd.appendChild(kv("政策原文摘录", row.evidence && row.evidence.length ? row.evidence :
      "本项没有可展示的原文摘录。请核对政策全文；没有摘录不等于没有披露。"));
    bd.appendChild(kv("本次判定口径", state.result.standard === "strict"
      ? "严格：除完全未披露和前后矛盾外，也检查披露是否足够具体。"
      : "宽松：重点检查完全未披露或前后矛盾；仅缺少细节不单独报为问题。"));
    // 符合项：告诉操作者截隐私政策的哪一段原文（含小标题）
    if (row.shotHint && row.conclusion !== "不符合") bd.appendChild(kv("截图指引", row.shotHint));
    bd.appendChild(kv("检测标准规范", row.standard));

    // 结论
    const cLabel = el("div", "sublabel", "结论");
    const sel = el("select");
    Object.keys(CONCLUSION).forEach((k) => {
      const o = el("option", null, k);
      o.value = k;
      if (k === row.conclusion) o.selected = true;
      sel.appendChild(o);
    });
    sel.onchange = () => {
      setOverride(row.no, { conclusion: sel.value });
      renderStats(); renderTabs(); renderItems();
    };
    cLabel.appendChild(sel);
    bd.appendChild(cLabel);

    bd.appendChild(el("div", "sublabel", "测试过程（写进报告的正文）"));
    const ta1 = el("textarea");
    ta1.rows = 4;
    ta1.value = row.process || "";
    ta1.oninput = () => setOverride(row.no, { process: ta1.value }, true);
    ta1.onpaste = (ev) => pasteScreenshots(ev, row.no, "processImages");
    bd.appendChild(ta1);

    bd.appendChild(el("div", "sublabel", "整改建议"));
    const ta2 = el("textarea");
    ta2.rows = 3;
    ta2.value = row.advice || "";
    ta2.oninput = () => setOverride(row.no, { advice: ta2.value }, true);
    ta2.onpaste = (ev) => pasteScreenshots(ev, row.no, "adviceImages");
    bd.appendChild(ta2);
    [["processImages", "测试过程截图"], ["adviceImages", "整改建议截图"]].forEach(([field, label]) => {
      const cur = normalizeImages(row[field]);
      bd.appendChild(el("div", "sublabel", label + "（可在对应文本框粘贴或选择文件；最多4张，大图自动压缩）"));
      const inp = document.createElement("input"); inp.type = "file"; inp.accept = "image/png,image/jpeg"; inp.multiple = true;
      inp.onchange = () => { addImages(row.no, field, inp.files); inp.value = ""; }; bd.appendChild(inp);
      const grid = el("div", "image-grid");
      cur.forEach((src, i) => { const wrap = el("div", "image-thumb"); const im = document.createElement("img"); im.src = src; im.alt = label + " " + (i + 1); wrap.appendChild(im); const rm = el("button", "btn sm ghost", "删除"); rm.type = "button"; rm.onclick = () => removeImage(row.no, field, i); wrap.appendChild(rm); grid.appendChild(wrap); });
      bd.appendChild(grid);
    });

    box.appendChild(bd);
    return box;
  }

  const IMAGE_LIMIT = 4, IMAGE_MAX = 512 * 1024, IMAGE_TOTAL = 3 * 1024 * 1024;
  function validImageDataUrl(s) { return typeof s === "string" && /^data:image\/(png|jpe?g);base64,[A-Za-z0-9+/=]+$/i.test(s); }
  function imageBytes(s) { if (!validImageDataUrl(s)) return 0; const b = s.slice(s.indexOf(",") + 1); return Math.floor(b.length * 3 / 4) - (b.endsWith("==") ? 2 : b.endsWith("=") ? 1 : 0); }
  function normalizeImages(arr) {
    const out = [], seen = new Set(); let total = 0;
    (Array.isArray(arr) ? arr : []).forEach((s) => {
      if (!validImageDataUrl(s) || seen.has(s) || out.length >= IMAGE_LIMIT) return;
      const n = imageBytes(s); if (n > IMAGE_MAX || total + n > IMAGE_TOTAL) return;
      seen.add(s); out.push(s); total += n;
    });
    return out;
  }
  function totalStoredImageBytes(exceptNo, exceptField) {
    let n = 0;
    Object.entries(state.overrides || {}).forEach(([k, ov]) => Object.entries(ov || {}).forEach(([f, arr]) => {
      if (k === String(exceptNo) && f === exceptField) return;
      if (f === "processImages" || f === "adviceImages") normalizeImages(arr).forEach((s) => { n += imageBytes(s); });
    }));
    return n;
  }
  async function prepareScreenshot(file) {
    if (!file || !/^image\/(png|jpeg)$/.test(file.type)) throw Error("仅支持 PNG/JPEG 截图");
    if (file.size > 24 * 1024 * 1024) throw Error("原图太大，请先缩小至 24MiB 以下");
    const url = URL.createObjectURL(file);
    const img = new Image();
    try {
      img.src = url;
      await img.decode();
      if (file.size <= IMAGE_MAX) return await new Promise((resolve, reject) => {
        const r = new FileReader(); r.onload = () => resolve(r.result); r.onerror = () => reject(Error("读取失败")); r.readAsDataURL(file);
      });
      const canvas = document.createElement("canvas");
      for (let scale = Math.min(1, 2400 / Math.max(img.width,img.height)); ; scale *= 0.75) {
        canvas.width = Math.max(1, Math.round(img.width * scale)); canvas.height = Math.max(1, Math.round(img.height * scale));
        const ctx = canvas.getContext("2d"); ctx.fillStyle = "white"; ctx.fillRect(0,0,canvas.width,canvas.height); ctx.drawImage(img,0,0,canvas.width,canvas.height);
        const data = canvas.toDataURL("image/jpeg", 0.84);
        if (validImageDataUrl(data) && imageBytes(data) <= IMAGE_MAX) return data;
        if (Math.max(canvas.width,canvas.height) <= 480) throw Error("压缩后仍超过 512KiB");
      }
    } finally { URL.revokeObjectURL(url); }
  }
  function pasteScreenshots(event, no, field) {
    const items = Array.from(event.clipboardData?.items || []).filter(item => item.kind === "file" && item.type.startsWith("image/"));
    if (!items.length) return; // 保留浏览器原生文本粘贴。
    event.preventDefault();
    return addImages(no, field, items.map(item => item.getAsFile()));
  }
  const pendingUploads = new Map();
  async function addImages(no, field, files) {
    const generation = viewGeneration, result = state.result;
    const active = () => generation === viewGeneration && state.result === result && state.busy !== "analyze";
    pendingUploads.set(generation, (pendingUploads.get(generation) || 0) + 1);
    try {
    const rejected = [];
    for (const file of Array.from(files || [])) {
      if (!active()) return;
      try {
        const data = await prepareScreenshot(file);
        if (!active()) return;
        const current = normalizeImages((state.overrides[no] || {})[field]);
        if (!validImageDataUrl(data) || imageBytes(data) > IMAGE_MAX) throw Error("截图格式或大小不符合要求");
        if (current.length >= IMAGE_LIMIT) throw Error("每字段最多 4 张");
        if (current.includes(data)) throw Error("已存在相同截图");
        if (totalStoredImageBytes() + imageBytes(data) > IMAGE_TOTAL) throw Error("项目图片合计不能超过 3MiB");
        setOverride(no, { [field]: current.concat(data) }, true);
        renderItems();
      } catch (err) { rejected.push(err.message); }
    }
    if (active() && rejected.length) toast("未添加 " + rejected.length + " 张：" + [...new Set(rejected)].join("；"), true);
    } finally {
      const remaining = pendingUploads.get(generation) - 1;
      if (remaining) pendingUploads.set(generation, remaining); else pendingUploads.delete(generation);
    }
  }
  function removeImage(no, field, idx) { const base = state.overrides[no] || {}; const a = normalizeImages(base[field] || []); a.splice(idx, 1); setOverride(no, { [field]: a }, true); renderItems(); }

  function setOverride(no, patch, quiet) {
    const base = state.overrides[no] || {};
    state.overrides[no] = Object.assign({}, base, patch);
    invalidateReview();
    scheduleSave("override");
    if (!quiet) { renderStats(); renderTabs(); renderItems(); }
  }

  /* ── 导出 ──────────────────────────────────────────── */

  function invalidateReview() {
    ++reviewRevision;
    state.review = null; state.exported = null;
    $("btnExport").textContent = "复核整改建议";
    $("exportStatus").textContent = ""; $("reviewAdvice").replaceChildren(); renderExportLinks();
  }
  async function doExport(confirm = false) {
    if (state.busy) return;
    if (pendingUploads.has(viewGeneration)) { toast("截图处理中，请稍后复核或导出", true); return; }
    if (confirm && !state.review) return;
    if (!state.result || state.result.standard !== $("standard").value || state.result.platform !== $("platform").value) {
      toast("平台或判定口径已变更，请重新检测后再导出。", true);
      return;
    }
    const revision = reviewRevision;
    state.busy = "export";
    $("btnExport").disabled = true;
    $("exportStatus").textContent = "生成中…";
    try {
      const rows = effectiveRows().map((r) => confirm ? r : ({ no: r.no, conclusion: r.conclusion, process: r.process || "", advice: r.advice || "" }));
      const res = await postJson("/export", !confirm ? { reviewOnly: true, platform: $("platform").value, rows } : {
        platform: $("platform").value,
        standard: $("standard").value,
        productName: $("productName").value.trim(),
        appName: $("productName").value.trim(),
        info: {
          name: $("productName").value.trim(),
          type: $("i_type").value.trim(),
          wechat_id: $("i_wechat_id").value.trim(),
          cert_subject: $("i_cert_subject").value.trim(),
          account_type: $("i_account_type").value.trim(),
        },
        rows: rows,
      });
      if (revision !== reviewRevision) return;
      if (!res.ok) throw Error(res.error || "复核或导出失败");
      if (!confirm) {
        if (!res.generatedAdvice || typeof res.generatedAdvice !== "object" || Array.isArray(res.generatedAdvice) || !Number.isInteger(res.nonconformCount)) throw Error("复核响应格式错误");
        const entries = Object.entries(res.generatedAdvice);
        const validNos = new Set(rows.filter(r => r.conclusion === "不符合").map(r => String(r.no)));
        if (entries.some(([no,a]) => !validNos.has(no) || typeof a !== "string" || !a.trim())) throw Error("复核建议编号或内容错误");
        const list = $("reviewAdvice"); list.replaceChildren();
        for (const [no, advice] of entries) {
          state.overrides[no] = Object.assign({}, state.overrides[no], { advice });
          list.appendChild(el("li", null, no + "：" + advice));
        }
        state.review = true;
        if (entries.length) { renderItems(); renderStats(); renderTabs(); scheduleSave("review"); }
        $("exportStatus").textContent = `不符合 ${res.nonconformCount} 项，${entries.length ? "本次补全 " + entries.length + " 条建议，请查看后确认。" : "没有需要补全的建议，请确认导出。"}`;
        $("btnExport").textContent = "确认导出 Word 和 Excel";
        return;
      }
      if (res.ok === false || !res.docx) {
        $("exportStatus").textContent = "失败：" + (res.error || "未知错误");
        toast("导出失败：" + (res.error || ""), true);
        return;
      }
      state.exported = res;
      $("exportStatus").textContent = "已生成 · " + new Date().toLocaleTimeString();
      renderExportLinks();
      scheduleSave("export");
      toast("报告与汇总表已生成");
    } catch (err) {
      if (revision !== reviewRevision) return;
      $("exportStatus").textContent = "失败：" + err.message;
      toast("导出失败：" + err.message, true);
    } finally {
      state.busy = "";
      $("btnExport").disabled = false;
    }
  }

  function renderExportLinks() {
    const wrap = $("exportLinks");
    wrap.innerHTML = "";
    const res = state.exported;
    if (!res) return;
    const box = el("div", "links");
    [["报告", res.docx], ["汇总表", res.xlsx]].forEach(([label, item]) => {
      if (!item) return;
      const a = el("a", null, "下载" + label + " · " + Math.round(item.size / 1024) + " KB");
      a.href = API + "/download?path=" + encodeURIComponent(item.path);
      a.setAttribute("download", item.name);
      // 嵌在 DSH 面板里时，iframe 内的直接链接下载会被桌面壳拦成空文件；
      // 改为通知外层窗口，由它走「fetch → blob → 桌面保存」这条已验证的路径。
      if (window.parent !== window) {
        a.addEventListener("click", (ev) => {
          ev.preventDefault();
          toast("正在保存：" + item.name);
          window.parent.postMessage(
            { type: "pc-download", url: a.href, name: item.name },
            "*",
          );
        });
      }
      box.appendChild(a);
      box.appendChild(el("div", "path", item.path));
    });
    wrap.appendChild(box);
  }

  /* 外层窗口保存完文件后回话：成功就提示路径，失败就把原因说清楚。 */
  window.addEventListener("message", (ev) => {
    const d = ev.data;
    if (!d || d.type !== "pc-download-done") return;
    if (d.ok) toast("已保存：" + (d.path || d.name));
    else toast("保存失败：" + (d.error || "未知原因"), true);
  });

  /* ── 初始化 ────────────────────────────────────────── */

  async function boot() {
    try {
      const health = await getJson("/health");
      state.health = health;
      state.providers = health.providers || {};
      const sel = $("provider");
      Object.entries(state.providers).forEach(([k, p]) => {
        const o = el("option", null, p.label || k);
        o.value = k;
        sel.appendChild(o);
      });
      const saved = loadModelSettings();
      sel.value = Object.prototype.hasOwnProperty.call(state.providers, saved.provider)
        ? saved.provider
        : "deepseek";
      sel.onchange = () => applyProvider(sel.value);
      applyProvider(sel.value);
      if (saved.apiKey) $("apiKey").value = saved.apiKey;
      if (saved.baseUrl) $("baseUrl").value = saved.baseUrl;
      if (saved.model) $("model").value = saved.model;
      $("baseUrl").onchange = saveModelSettings;
      $("model").onchange = saveModelSettings;
      $("apiKey").onchange = saveModelSettings;

      const verEl = $("appVersion");
      if (verEl) verEl.textContent = health.version ? "v" + health.version : "";
      $("env").innerHTML =
        "环境正常 · Python " + health.python +
        "<br>导出目录 <b>" + health.outDir + "</b>";
    } catch (err) {
      $("env").innerHTML = '<span class="bad">服务未就绪：' + err.message + "</span>";
    }

    try {
      const probe = await getJson("/probe");
      const bad = (probe.checks || []).filter((c) => !c.ok);
      if (bad.length) {
        toast("环境缺件：" + bad.map((c) => c.name).join("、") +
              "（导出会失败，请先 pip install -r requirements.txt）", true);
      }
    } catch (err) { /* 环境自检失败不阻断界面 */ }

    $("btnTest").onclick = testConnection;
    $("btnAnalyze").onclick = analyze;
    $("btnExport").onclick = () => doExport(Boolean(state.review));
    const drop = $("drop");
    drop.onclick = () => $("file").click();
    $("file").onchange = (e) => readFile(e.target.files[0]);
    ["dragover", "dragenter"].forEach((ev) =>
      drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); }));
    ["dragleave", "drop"].forEach((ev) =>
      drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); }));
    drop.addEventListener("drop", (e) => {
      const f = e.dataTransfer.files && e.dataTransfer.files[0];
      readFile(f);
    });

    // 任意表单项变化 → 防抖自动保存（政策正文/项目名/检测对象/元信息/判定档位）
    ["projectName", "productName", "platform", "standard", "policyText",
     "i_type", "i_wechat_id", "i_cert_subject", "i_account_type", "i_svc", "i_sdk"].forEach((id) => {
      const n = $(id);
      if (!n) return;
      n.addEventListener("input", () => scheduleSave("form"));
      n.addEventListener("change", () => scheduleSave("form"));
    });

    $("btn_fetch_sdk").onclick = async () => {
      const url = $("i_sdk_url").value.trim();
      if (!url) { toast("请先填第三方 SDK 清单的网址", true); return; }
      $("btn_fetch_sdk").disabled = true;
      $("analyzeNote").textContent = "抓取清单中…";
      try {
        const res = await postJson("/fetch-url", { url });
        if (res.ok === false || !res.text) throw new Error(res.error || "网页里没有正文");
        $("i_sdk").value = $("i_sdk").value.trim()
          ? $("i_sdk").value.trim() + "\n" + res.text
          : res.text;
        toast("已抓取清单" + (res.title ? "「" + res.title + "」" : "") + "，" + res.chars + " 字，已填入下方");
        scheduleSave("sdk");
      } catch (err) {
        toast("抓取失败：" + err.message, true);
      } finally {
        $("btn_fetch_sdk").disabled = false;
        $("analyzeNote").textContent = "";
      }
    };

    $("btnProjects").onclick = openDrawer;
    $("btnCloseDrawer").onclick = closeDrawer;
    $("mask").onclick = closeDrawer;
    $("btnNewProject").onclick = newProject;
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeDrawer();
    });
    window.addEventListener("beforeunload", flushOnUnload);

    $("search").oninput = (e) => { state.keyword = e.target.value; renderItems(); };
    $("onlyEdited").onchange = (e) => { state.onlyEdited = e.target.checked; renderItems(); };
  }

  document.addEventListener("DOMContentLoaded", boot);
})();
